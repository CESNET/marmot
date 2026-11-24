"""Runs marmot-smtp against a small SMTP server on the loopback, with real TLS.

Usage: smtp_interop_test.py <marmot-smtp> <openssl>

The server uses only the standard library (asyncio and ssl). The certificates are made with the
openssl tool when the test starts: a CA, a certificate for localhost, one for another name and one
that has expired. The helper trusts the CA through --ca-file, as it does for no other purpose.
"""

import asyncio
import base64
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from typing import Self

HELPER = ""  # The path of marmot-smtp.
OPENSSL = ""  # The path of the openssl tool.
CERTS = ""  # The directory of the certificates.

USER = "router@example.com"
PASSWORD = "s3cret"
# What RFC 5321 gives as the name of a client that has no domain: an address literal.
LITERAL = re.compile(r"^\[(\d{1,3}(\.\d{1,3}){3}|IPv6:[0-9A-Fa-f:.]+)\]$")
MESSAGE = "Subject: test\r\n\r\n.a line that starts with a dot\r\nbody\r\n"


def openssl(*args: str) -> None:
    subprocess.run([OPENSSL, *args], check=True, capture_output=True)


def make_authority(name: str) -> None:
    """Makes the CA `name`, files `name`.pem and `name`.key."""
    path = os.path.join(CERTS, name)
    openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        path + ".key",
        "-out",
        path + ".pem",
        "-days",
        "2",
        "-subj",
        "/CN=" + name,
    )


def make_certificate(name: str, authority: str, san: str, *dates: str) -> None:
    """Makes the certificate `name` for the names in `san`, signed by `authority`."""
    path = os.path.join(CERTS, name)
    openssl(
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        path + ".key",
        "-out",
        path + ".csr",
        "-subj",
        "/CN=" + name,
    )
    with open(path + ".ext", "w") as extension:
        extension.write("basicConstraints=CA:FALSE\nsubjectAltName=" + san + "\n")
    ca = os.path.join(CERTS, authority)
    openssl(
        "x509",
        "-req",
        "-in",
        path + ".csr",
        "-CA",
        ca + ".pem",
        "-CAkey",
        ca + ".key",
        "-CAcreateserial",
        "-out",
        path + ".pem",
        "-extfile",
        path + ".ext",
        *dates,
    )


class Server:
    """An SMTP server that records what it is given, on a thread of its own."""

    def __init__(
        self,
        certificate: str = "good",
        implicit: bool = False,
        starttls: bool = True,
        auth: bool = True,
        password: str = PASSWORD,
        rcpt_reply: str = "250 ok",
        injection: str = "",
        close_at: str = "",
    ) -> None:
        self.certificate = certificate
        self.implicit = implicit
        self.starttls = starttls
        self.auth = auth
        self.password = password
        self.rcpt_reply = rcpt_reply
        self.injection = injection  # Sent in the same write as the reply to STARTTLS.
        self.close_at = close_at  # "greeting" or "data": closes the connection there, silently.
        self.messages = []  # (sender, recipients, text) of each accepted message.
        self.plain_auth = 0  # AUTH commands that came before TLS.
        self.auth_attempts = 0  # AUTH commands in all.
        self.port = 0
        self.loop = asyncio.new_event_loop()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(
            os.path.join(CERTS, certificate + ".pem"), os.path.join(CERTS, certificate + ".key")
        )

    def __enter__(self) -> Self:
        ready = threading.Event()

        def run() -> None:
            asyncio.set_event_loop(self.loop)
            self.server = self.loop.run_until_complete(
                asyncio.start_server(
                    self.handle, "127.0.0.1", 0, ssl=self.context if self.implicit else None
                )
            )
            self.port = self.server.sockets[0].getsockname()[1]
            ready.set()
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        assert ready.wait(10), "the server did not start"
        return self

    def __exit__(self, *exc: object) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)
        self.server.close()
        self.loop.close()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        secure = self.implicit
        sender, recipients = None, []

        def say(text: str) -> None:
            writer.write((text + "\r\n").encode())

        try:
            if self.close_at == "greeting":
                return
            say("220 test server")
            while True:
                line = (await reader.readline()).decode(errors="replace").rstrip("\r\n")
                word = line.split(" ")[0].upper()
                if not line:
                    break
                if word == "EHLO" and not LITERAL.match(line[5:]):
                    say("501 5.5.4 the name must be an address literal")
                elif word == "EHLO":
                    say("250-test server")
                    if self.starttls and not secure:
                        say("250-STARTTLS")
                    say("250 AUTH PLAIN LOGIN" if self.auth else "250 SIZE 100000")
                elif word == "STARTTLS":
                    writer.write(("220 go ahead\r\n" + self.injection).encode())
                    await writer.drain()
                    await writer.start_tls(self.context)
                    secure = True
                elif word == "AUTH":
                    self.auth_attempts += 1
                    self.plain_auth += 0 if secure else 1
                    fields = base64.b64decode(line.split(" ")[2]).split(b"\0")
                    ok = fields == [b"", USER.encode(), self.password.encode()]
                    say("235 welcome" if ok else "535 5.7.8 rejected " + line.split(" ")[2])
                elif word == "MAIL":
                    sender, recipients = line[line.index("<") + 1 : line.index(">")], []
                    say("250 ok")
                elif word == "RCPT":
                    if self.rcpt_reply.startswith("250"):
                        recipients.append(line[line.index("<") + 1 : line.index(">")])
                    say(self.rcpt_reply)
                elif word == "DATA":
                    say("354 go on")
                    text = ""
                    while True:
                        data = (await reader.readline()).decode()
                        if data == ".\r\n":
                            break
                        text += data[1:] if data.startswith("..") else data
                    if self.close_at == "data":
                        return
                    self.messages.append((sender, recipients, text))
                    say("250 queued")
                elif word == "QUIT":
                    say("221 bye")
                    break
                else:
                    say("500 what")
                await writer.drain()
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()


def send(
    server: Server | types.SimpleNamespace,
    security: str = "starttls",
    host: str = "localhost",
    ca: str = "ca",
    **changes: object,
) -> dict[str, str]:
    """Runs the helper for one message and returns its answer."""
    request = {
        "server": host,
        "port": server.port,
        "security": security,
        "username": USER,
        "password": PASSWORD,
        "from": USER,
        "to": ["a@example.com", "b@example.com"],
        "message": MESSAGE,
    }
    request.update(changes)
    done = subprocess.run(
        [HELPER, "--ca-file", os.path.join(CERTS, ca + ".pem")],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


class InteropTest(unittest.TestCase):
    def check_delivered(self, server: Server, answer: dict[str, str]) -> None:
        self.assertEqual(answer, {"outcome": "delivered", "error": ""})
        self.assertEqual(server.messages, [(USER, ["a@example.com", "b@example.com"], MESSAGE)])

    def check_refused(
        self,
        server: Server,
        answer: dict[str, str],
        error: str = "TLS certificate not valid for the server name",
    ) -> None:
        self.assertEqual(answer, {"outcome": "retry", "error": error})
        self.assertEqual(server.auth_attempts, 0)
        self.assertEqual(server.messages, [])

    def test_starttls_delivery(self) -> None:
        with Server() as server:
            self.check_delivered(server, send(server))
            self.assertEqual(server.plain_auth, 0)

    def test_implicit_tls_delivery(self) -> None:
        with Server(implicit=True) as server:
            self.check_delivered(server, send(server, "tls"))

    def test_untrusted_authority(self) -> None:
        for security, implicit in (("starttls", False), ("tls", True)):
            with Server(implicit=implicit) as server:
                self.check_refused(
                    server, send(server, security, ca="other"), "TLS certificate not trusted"
                )

    def test_wrong_host_name(self) -> None:
        for security, implicit in (("starttls", False), ("tls", True)):
            with Server("wrong", implicit=implicit) as server:
                self.check_refused(server, send(server, security))

    def test_expired_certificate(self) -> None:
        for security, implicit in (("starttls", False), ("tls", True)):
            with Server("expired", implicit=implicit) as server:
                self.check_refused(server, send(server, security), "TLS certificate not trusted")

    def test_no_trusted_certificate(self) -> None:
        with Server() as server:
            self.check_refused(
                server,
                send(server, ca="missing"),
                "TLS is not available, there are no trusted CA certificates",
            )

    def test_wrong_password_is_dropped(self) -> None:
        with Server(password="other") as server:
            answer = send(server)
            self.assertEqual(
                answer, {"outcome": "dropped", "error": "SMTP authentication rejected (535)"}
            )
            self.assertEqual(server.messages, [])

    def test_temporary_failure_is_retried(self) -> None:
        with Server(rcpt_reply="451 try later") as server:
            self.assertEqual(
                send(server), {"outcome": "retry", "error": "SMTP recipient rejected (451)"}
            )

    def test_missing_extensions_are_dropped(self) -> None:
        with Server(starttls=False) as server:
            self.assertEqual(
                send(server),
                {"outcome": "dropped", "error": "the SMTP server does not offer STARTTLS"},
            )
        with Server(auth=False, implicit=True) as server:
            self.assertEqual(
                send(server, "tls"),
                {"outcome": "dropped", "error": "the SMTP server does not offer AUTH PLAIN"},
            )

    def test_data_after_the_reply_to_starttls(self) -> None:
        with Server(injection="250 AUTH PLAIN\r\n") as server:
            answer = send(server)
            self.assertEqual(answer["outcome"], "retry")
            self.assertEqual(answer["error"], "unexpected data before TLS")
            self.assertEqual(server.auth_attempts, 0)

    def test_connection_refused(self) -> None:
        # A socket that is bound and does not listen refuses connections, and keeps the port taken.
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            answer = send(types.SimpleNamespace(port=taken.getsockname()[1]))
        self.assertEqual(answer, {"outcome": "retry", "error": "cannot connect to the SMTP server"})

    def check_prompt_close(self, close_at: str) -> None:
        with Server(close_at=close_at) as server:
            started = time.monotonic()
            answer = send(server)
            elapsed = time.monotonic() - started
        self.assertEqual(
            answer, {"outcome": "retry", "error": "the SMTP server closed the connection"}
        )
        # The waits are a minute and five, so only an end that is noticed is this fast.
        self.assertLess(elapsed, 5)

    def test_close_before_the_greeting(self) -> None:
        self.check_prompt_close("greeting")

    def test_close_after_the_message_before_the_reply(self) -> None:
        self.check_prompt_close("data")

    def test_garbage_request(self) -> None:
        done = subprocess.run(
            [HELPER], input="not json", capture_output=True, text=True, timeout=60, check=False
        )
        self.assertEqual(
            json.loads(done.stdout),
            {"outcome": "dropped", "error": "the SMTP request is not valid"},
        )


class HelperTest(unittest.TestCase):
    def test_unknown_argument(self) -> None:
        done = subprocess.run(
            [HELPER, "--bogus"], input="{}", capture_output=True, text=True, timeout=60, check=False
        )
        self.assertEqual(done.returncode, 2)
        self.assertEqual(done.stdout, "")

    def test_request_that_is_too_large(self) -> None:
        done = subprocess.run(
            [HELPER], input="x" * 100000, capture_output=True, text=True, timeout=60, check=False
        )
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stdout, "")


def main() -> None:
    global HELPER, OPENSSL, CERTS  # noqa: PLW0603
    HELPER, OPENSSL = sys.argv[1], sys.argv[2]
    del sys.argv[1:3]
    CERTS = tempfile.mkdtemp(prefix="marmot-smtp-")
    try:
        make_authority("ca")
        make_authority("other")
        make_certificate("good", "ca", "DNS:localhost,IP:127.0.0.1")
        make_certificate("wrong", "ca", "DNS:other.example")
        make_certificate(
            "expired",
            "ca",
            "DNS:localhost,IP:127.0.0.1",
            "-not_before",
            "20200101000000Z",
            "-not_after",
            "20200102000000Z",
        )
        unittest.main()
    finally:
        shutil.rmtree(CERTS, ignore_errors=True)


if __name__ == "__main__":
    main()
