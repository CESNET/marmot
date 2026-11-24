#!/usr/bin/env python3
"""Writes the small, deterministic PCAP files that the replay test of the flows module reads.

Run it from anywhere, the files are written next to the script. It uses the standard library
only. Every file starts one second after the previous one, the checksums are correct.

  ssh.pcap               an SSH connection with both banners, the capture sees the handshake
  ssh-server-first.pcap  an SSH connection whose SYN is missing, which gives no service
  ssh-syn-retransmitted.pcap
                         an SSH connection that is seen from the answer of the server on, with
                         a retransmitted SYN of the client, which gives no service
  http.pcap              an open port 80 with a user agent and a refused port
  mdns.pcap              mDNS responses to the group over IPv4 and IPv6 and a unicast exchange
  tls.pcap               the start of a TLS connection with a server name
  http-server-first.pcap
                         an HTTP request whose SYN is missing, which gives no user agent
  tls-server-first.pcap  the start of a TLS connection whose SYN is missing, which gives no name
  scan-vertical.pcap     a device that probes 60 ports of a host, which refuses all of them
  scan-horizontal.pcap   a device that probes port 23 of 35 outside hosts, which do not answer
  ecn.pcap               an SSH connection whose client SYN has the ECN flags
"""

import os
import struct
from collections.abc import Sequence

# The devices of the captures, their MAC addresses end in the same number as their addresses.
CLIENT = ("02:00:00:00:00:10", "192.168.1.10")
SSH_SERVER = ("02:00:00:00:00:20", "192.168.1.20")
SSH_SERVER2 = ("02:00:00:00:00:21", "192.168.1.21")
CLIENT2 = ("02:00:00:00:00:11", "192.168.1.11")
CLIENT3 = ("02:00:00:00:00:12", "192.168.1.12")
SSH_SERVER3 = ("02:00:00:00:00:22", "192.168.1.22")
WEB_SERVER = ("02:00:00:00:00:40", "192.168.1.40")
REFUSING = ("02:00:00:00:00:41", "192.168.1.41")
PRINTER = ("02:00:00:00:00:30", "192.168.1.30")
PRINTER_V6 = "fe80::30"
QUERIER = ("02:00:00:00:00:50", "192.168.1.50")
TLS_SERVER = ("02:00:00:00:00:60", "192.168.1.60")
SCANNER = ("02:00:00:00:00:70", "192.168.1.70")
ECN_CLIENT = ("02:00:00:00:00:51", "192.168.1.51")
ECN_SERVER = ("02:00:00:00:00:52", "192.168.1.52")
ROUTER = ("02:00:00:00:00:01", "192.168.1.1")

SYN, FIN, RST, PSH, ACK = 0x02, 0x01, 0x04, 0x08, 0x10
ECE, CWR = 0x40, 0x80
START = 1700000000


def mac(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def ipv4(text: str) -> bytes:
    return bytes(int(part) for part in text.split("."))


def ipv6(text: str) -> bytes:
    """Returns the 16 bytes of an address of the forms that the captures use."""
    head, _, tail = text.partition("::")
    head_groups = [int(group, 16) for group in head.split(":") if group]
    tail_groups = [int(group, 16) for group in tail.split(":") if group]
    groups = head_groups + [0] * (8 - len(head_groups) - len(tail_groups)) + tail_groups
    return struct.pack("!8H", *groups)


def checksum(data: bytes) -> int:
    """Returns the Internet checksum of @p data."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def pseudo_header(src: bytes, dst: bytes, proto: int, length: int) -> bytes:
    if len(src) == 4:
        return src + dst + struct.pack("!BBH", 0, proto, length)
    return src + dst + struct.pack("!IBBBB", length, 0, 0, 0, proto)


# The options of the SYN of a Linux client: mss, sack permitted, timestamps, nop, window scale.
# They make the SYN 60 bytes long, which is what the fingerprint of Linux looks for.
SYN_OPTIONS = b"\x02\x04\x05\xb4" + b"\x04\x02" + b"\x08\x0a" + bytes(8) + b"\x01" + b"\x03\x03\x07"


def tcp_segment(
    src: bytes,
    dst: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    options = SYN_OPTIONS if flags & (SYN | ACK) == SYN else b""
    offset = (20 + len(options)) // 4
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset << 4, flags, 64240, 0, 0)
    segment = header + options + payload
    total = checksum(pseudo_header(src, dst, 6, len(segment)) + segment)
    return segment[:16] + struct.pack("!H", total) + segment[18:]


def udp_datagram(src: bytes, dst: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    datagram = struct.pack("!HHHH", sport, dport, length, 0) + payload
    total = checksum(pseudo_header(src, dst, 17, length) + datagram) or 0xFFFF
    return datagram[:6] + struct.pack("!H", total) + datagram[8:]


def ip_packet(src: bytes, dst: bytes, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    """Wraps @p payload in an IPv4 or IPv6 header, by the length of the addresses."""
    if len(src) == 4:
        header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), 0, 0x4000, ttl, proto, 0)
        header += src + dst
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        return header + payload
    header = struct.pack("!IHBB", 6 << 28, len(payload), proto, ttl) + src + dst
    return header + payload


def frame(dst_mac: str, src_mac: str, packet: bytes) -> bytes:
    ethertype = 0x0800 if packet[0] >> 4 == 4 else 0x86DD
    return mac(dst_mac) + mac(src_mac) + struct.pack("!H", ethertype) + packet


class Capture:
    """The packets of one file, one millisecond apart."""

    def __init__(self, offset: int) -> None:
        self.packets = []
        self.second = START + offset

    def add(self, data: bytes) -> None:
        micros = 1000 * len(self.packets)
        self.packets.append(struct.pack("<IIII", self.second, micros, len(data), len(data)) + data)

    def write(self, name: str) -> None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
        header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        with open(path, "wb") as out:
            out.write(header + b"".join(self.packets))


class Connection:
    """A TCP connection over IPv4 between a client and a server, the capture keeps the order."""

    def __init__(
        self,
        capture: Capture,
        client: tuple[str, str],
        server: tuple[str, str],
        client_port: int,
        server_port: int,
    ) -> None:
        self.capture = capture
        self.client, self.server = client, server
        self.ports = (client_port, server_port)
        self.seq = {"c": 1000, "s": 5000}

    def send(self, side: str, flags: int, payload: bytes = b"") -> None:
        """Adds a segment from the client ("c") or the server ("s")."""
        mine, other = ("c", "s") if side == "c" else ("s", "c")
        src, dst = (self.client, self.server) if side == "c" else (self.server, self.client)
        sport, dport = self.ports if side == "c" else self.ports[::-1]
        ack = self.seq[other] if flags & ACK else 0
        segment = tcp_segment(
            ipv4(src[1]), ipv4(dst[1]), sport, dport, self.seq[mine], ack, flags, payload
        )
        packet = ip_packet(ipv4(src[1]), ipv4(dst[1]), 6, segment)
        self.capture.add(frame(dst[0], src[0], packet))
        self.seq[mine] += len(payload) + (1 if flags & (SYN | FIN) else 0)


def kex_bytes(seed: int) -> bytes:
    """Returns 64 bytes of something that looks like a key exchange and is always the same."""
    return bytes((seed * 31 + i * 7) % 256 for i in range(64))


def ssh_banners(connection: Connection) -> None:
    connection.send("s", PSH | ACK, b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
    connection.send("c", ACK)
    connection.send("c", PSH | ACK, b"SSH-2.0-OpenSSH_9.6\r\n")
    connection.send("s", ACK)
    connection.send("c", PSH | ACK, kex_bytes(1))
    connection.send("s", PSH | ACK, kex_bytes(2))
    connection.send("c", FIN | ACK)
    connection.send("s", FIN | ACK)
    connection.send("c", ACK)


def make_ssh() -> None:
    capture = Capture(0)
    connection = Connection(capture, CLIENT, SSH_SERVER, 51000, 22)
    connection.send("c", SYN)
    connection.send("s", SYN | ACK)
    connection.send("c", ACK)
    ssh_banners(connection)
    capture.write("ssh.pcap")


def make_ssh_server_first() -> None:
    # The capture starts with the answer of the server, as one does that began late. The flow has
    # no SYN of the client, so the server is not certain.
    capture = Capture(1)
    connection = Connection(capture, CLIENT2, SSH_SERVER2, 52000, 22)
    connection.seq["c"] = 1001
    connection.send("s", SYN | ACK)
    connection.send("c", ACK)
    ssh_banners(connection)
    capture.write("ssh-server-first.pcap")


def make_ssh_syn_retransmitted() -> None:
    # The capture misses the SYN of the client and starts with the SYN+ACK of the server, then the
    # client repeats its SYN, as a client that got no answer in time does. Both sides then show
    # SYN and ACK, but the flow starts with the server, so the client port must not be a service.
    capture = Capture(4)
    connection = Connection(capture, CLIENT3, SSH_SERVER3, 51000, 22)
    connection.seq["c"] = 1001
    connection.send("s", SYN | ACK)
    connection.seq["c"] = 1000
    connection.send("c", SYN)
    connection.seq["s"] = 5000
    connection.send("s", SYN | ACK)
    connection.send("c", ACK)
    ssh_banners(connection)
    capture.write("ssh-syn-retransmitted.pcap")


def make_http() -> None:
    capture = Capture(2)
    web = Connection(capture, CLIENT, WEB_SERVER, 53000, 80)
    web.send("c", SYN)
    web.send("s", SYN | ACK)
    web.send("c", ACK)
    web.send(
        "c",
        PSH | ACK,
        b"GET / HTTP/1.1\r\nHost: 192.168.1.40\r\nUser-Agent: marmot-test/1.0\r\n\r\n",
    )
    web.send("s", PSH | ACK, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    web.send("c", FIN | ACK)
    web.send("s", FIN | ACK)
    web.send("c", ACK)
    refused = Connection(capture, CLIENT, REFUSING, 53001, 8081)
    refused.send("c", SYN)
    refused.send("s", RST | ACK)
    capture.write("http.pcap")


def client_hello(server_name: str) -> bytes:
    """Returns a TLS 1.2 ClientHello record that asks for @p server_name."""
    name = server_name.encode()
    entry = struct.pack("!BH", 0, len(name)) + name
    sni = struct.pack("!H", len(entry)) + entry
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    body = struct.pack("!H", 0x0303) + bytes(range(32)) + b"\0"
    body += struct.pack("!HH", 2, 0x1301) + b"\x01\x00"
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def make_tls() -> None:
    capture = Capture(5)
    tls = Connection(capture, CLIENT, TLS_SERVER, 54000, 443)
    tls.send("c", SYN)
    tls.send("s", SYN | ACK)
    tls.send("c", ACK)
    tls.send("c", PSH | ACK, client_hello("tls.example.org"))
    tls.send("s", ACK)
    tls.send("c", FIN | ACK)
    tls.send("s", FIN | ACK)
    tls.send("c", ACK)
    capture.write("tls.pcap")


def make_http_server_first() -> None:
    # The capture starts with the answer of the server, so the server is the source of the flow
    # and the user agent of the client must not be credited to it.
    capture = Capture(9)
    web = Connection(capture, CLIENT2, WEB_SERVER, 53100, 80)
    web.seq["c"] = 1001
    web.send("s", SYN | ACK)
    web.send("c", ACK)
    web.send(
        "c",
        PSH | ACK,
        b"GET / HTTP/1.1\r\nHost: 192.168.1.40\r\nUser-Agent: marmot-test/1.0\r\n\r\n",
    )
    web.send("s", PSH | ACK, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    web.send("c", FIN | ACK)
    web.send("s", FIN | ACK)
    web.send("c", ACK)
    capture.write("http-server-first.pcap")


def make_tls_server_first() -> None:
    # As above, the server name of the client hello must not be attached to the client.
    capture = Capture(10)
    tls = Connection(capture, CLIENT2, TLS_SERVER, 54100, 443)
    tls.seq["c"] = 1001
    tls.send("s", SYN | ACK)
    tls.send("c", ACK)
    tls.send("c", PSH | ACK, client_hello("tls.example.org"))
    tls.send("s", ACK)
    tls.send("c", FIN | ACK)
    tls.send("s", FIN | ACK)
    tls.send("c", ACK)
    capture.write("tls-server-first.pcap")


def make_scan_vertical() -> None:
    capture = Capture(6)
    for i in range(60):
        probe = Connection(capture, SCANNER, REFUSING, 50000 + i, 1000 + i)
        probe.send("c", SYN)
        probe.send("s", RST | ACK)
    capture.write("scan-vertical.pcap")


def make_scan_horizontal() -> None:
    capture = Capture(7)
    for i in range(1, 36):
        # The hosts are outside, so the frames go to the router. Nobody answers.
        probe = Connection(capture, SCANNER, (ROUTER[0], f"198.51.100.{i}"), 50000 + i, 23)
        probe.send("c", SYN)
    capture.write("scan-horizontal.pcap")


def make_ecn() -> None:
    # The client asks for ECN, as clients of Apple do, so the flags of its SYN are 0xC2.
    capture = Capture(8)
    connection = Connection(capture, ECN_CLIENT, ECN_SERVER, 55000, 22)
    connection.send("c", SYN | ECE | CWR)
    connection.send("s", SYN | ACK | ECE)
    connection.send("c", ACK)
    ssh_banners(connection)
    capture.write("ecn.pcap")


def dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        raw = label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def dns_record(name: str, rtype: int, rdata: bytes, ttl: int = 120) -> bytes:
    return dns_name(name) + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def dns_message(
    flags: int,
    questions: Sequence[tuple[str, int]] = (),
    answers: Sequence[bytes] = (),
    additional: Sequence[bytes] = (),
) -> bytes:
    out = struct.pack("!HHHHHH", 0, flags, len(questions), len(answers), 0, len(additional))
    for name, rtype in questions:
        out += dns_name(name) + struct.pack("!HH", rtype, 1)
    return out + b"".join(answers) + b"".join(additional)


def printer_response(address_record: bytes) -> bytes:
    """Returns the response of the printer to the question for _ipp._tcp.local."""
    instance = "Office Printer._ipp._tcp.local"
    srv = struct.pack("!HHH", 0, 0, 631) + dns_name("office-printer.local")
    txt = b"".join(bytes([len(item)]) + item for item in (b"rp=ipp/print", b"ty=Office Printer"))
    return dns_message(
        0x8400,
        answers=[dns_record("_ipp._tcp.local", 12, dns_name(instance))],
        additional=[
            dns_record(instance, 33, srv),
            dns_record(instance, 16, txt),
            address_record,
        ],
    )


def make_mdns() -> None:
    capture = Capture(3)
    a_record = dns_record("office-printer.local", 1, ipv4(PRINTER[1]))
    aaaa_record = dns_record("office-printer.local", 28, ipv6(PRINTER_V6))

    # To the group over IPv4, with the TTL of 255 that mDNS requires.
    src, dst = ipv4(PRINTER[1]), ipv4("224.0.0.251")
    payload = udp_datagram(src, dst, 5353, 5353, printer_response(a_record))
    capture.add(frame("01:00:5e:00:00:fb", PRINTER[0], ip_packet(src, dst, 17, payload, 255)))

    # The same over IPv6.
    src, dst = ipv6(PRINTER_V6), ipv6("ff02::fb")
    payload = udp_datagram(src, dst, 5353, 5353, printer_response(aaaa_record))
    capture.add(frame("33:33:00:00:00:fb", PRINTER[0], ip_packet(src, dst, 17, payload, 255)))

    # A legacy query from another port and the unicast answer to it, which name nobody.
    question = dns_message(0, questions=[("_ipp._tcp.local", 12)])
    src, dst = ipv4(QUERIER[1]), ipv4(PRINTER[1])
    payload = udp_datagram(src, dst, 40000, 5353, question)
    capture.add(frame(PRINTER[0], QUERIER[0], ip_packet(src, dst, 17, payload)))
    src, dst = ipv4(PRINTER[1]), ipv4(QUERIER[1])
    payload = udp_datagram(src, dst, 5353, 40000, printer_response(a_record))
    capture.add(frame(QUERIER[0], PRINTER[0], ip_packet(src, dst, 17, payload)))
    capture.write("mdns.pcap")


if __name__ == "__main__":
    make_ssh()
    make_ssh_server_first()
    make_ssh_syn_retransmitted()
    make_http()
    make_mdns()
    make_tls()
    make_http_server_first()
    make_tls_server_first()
    make_scan_vertical()
    make_scan_horizontal()
    make_ecn()
