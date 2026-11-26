"""Tests the helpers of the blocklist test on the host: `python3 -m unittest test_blocklist`."""

import socket
import struct
import tempfile
import unittest
from pathlib import Path

import traffic
from test_search import bench_module

MACS = {"lan": "02:aa:00:00:00:01", "wan": "02:aa:00:00:00:02", "gen_wan": "02:aa:00:00:00:03"}


def in_range(address: str, first: str, bits: int) -> bool:
    value, start = (struct.unpack("!I", socket.inet_aton(a))[0] for a in (address, first))
    return value >> (32 - bits) == start >> (32 - bits)


class ExpectedEntriesTest(unittest.TestCase):
    def test_drops_duplicates_and_contained_prefixes_only(self) -> None:
        text = """; a header
# another
1.2.3.0/24 ; SBL1
1.2.3.0/24 ; again
1.2.3.128/25
1.2.3.7
1.2.4.0/24
1.2.5.0/24	# neighbours of the one above, not merged
  9.9.9.9/32
not an address
2001:db8::/32 ; SBL2
2001:db8:1::/48
2001:db8:1::/48
"""
        # 1.2.3.0/24, 1.2.4.0/24, 1.2.5.0/24, 9.9.9.9/32, 2001:db8::/32.
        self.assertEqual(bench_module.expected_entries(text), 5)

    def test_clears_host_bits_before_comparing(self) -> None:
        self.assertEqual(bench_module.expected_entries("1.2.3.4/24\n1.2.3.9/24\n"), 1)

    def test_empty(self) -> None:
        self.assertEqual(bench_module.expected_entries("# nothing\n\n"), 0)


class SnapshotTest(unittest.TestCase):
    def make(self, directory: str, sources: str) -> None:
        for name in ("drop.txt", "drop_v6.txt"):
            Path(directory, name).write_text("1.2.3.0/24\n")
        Path(directory, "sources.txt").write_text(sources)

    def test_reads_the_files_and_their_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.make(
                directory, "drop.txt http://a 2026-11-26\n\ndrop_v6.txt http://b 2026-11-26\n"
            )
            files, provenance = bench_module.read_snapshot(directory)
        self.assertEqual(sorted(files), ["drop.txt", "drop_v6.txt"])
        self.assertEqual(provenance["drop_v6.txt"]["url"], "http://b")
        self.assertEqual(provenance["drop.txt"]["bytes"], 11)

    def test_stops_on_a_malformed_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for sources in ("drop.txt http://a\n", "drop.txt http://a 2026-11-26\n"):
                self.make(directory, sources)
                with self.assertRaises(SystemExit):
                    bench_module.read_snapshot(directory)
            Path(directory, "drop.txt").unlink()
            with self.assertRaises(SystemExit):
                bench_module.read_snapshot(directory)


class SyntheticListTest(unittest.TestCase):
    def test_distinct_outside_the_special_ranges(self) -> None:
        lines = traffic.synthetic_list(16384, 1).decode().splitlines()
        self.assertEqual(len(lines), 16384)
        self.assertEqual(len(set(lines)), 16384)
        self.assertNotEqual(lines, sorted(lines))
        for line in lines:
            for first, bits in traffic.EXCLUDED_RANGES:
                self.assertFalse(in_range(line, first, bits), line)

    def test_depends_on_the_seed(self) -> None:
        self.assertEqual(traffic.synthetic_list(100, 1), traffic.synthetic_list(100, 1))
        self.assertNotEqual(traffic.synthetic_list(100, 1), traffic.synthetic_list(100, 2))


class FixtureTest(unittest.TestCase):
    def test_two_flows_of_twenty_datagrams(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory, "fixture.pcap"))
            traffic.write_blocklist(path, MACS, 1)
            data = Path(path).read_bytes()
        position, flows = 24, {}
        while position < len(data):
            size = struct.unpack_from("<I", data, position + 8)[0]
            frame = data[position + 16 : position + 16 + size]
            position += 16 + size
            self.assertEqual(frame[:6], traffic.mac_bytes(MACS["lan"]))
            ip, udp = frame[14:34], frame[34:]
            self.assertEqual(traffic.checksum(ip), 0)
            pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(udp))
            self.assertEqual(traffic.checksum(pseudo + udp), 0)
            key = (frame[6:12], ip[12:16], ip[16:20], udp[:4])
            flows[key] = flows.get(key, 0) + 1
        self.assertEqual(
            sorted(flows.values()), [traffic.BLOCKLIST_DATAGRAMS, traffic.BLOCKLIST_DATAGRAMS]
        )
        peers = {socket.inet_ntoa(key[2]) for key in flows}
        self.assertEqual(peers, {traffic.LISTED_PEER, traffic.UNLISTED_PEER})
        for i, (mac, sip, _, _) in enumerate(sorted(flows)):
            self.assertEqual(mac, traffic.mac_bytes(traffic.host_mac(i)))
            self.assertEqual(sip, socket.inet_aton(traffic.host_ip(i)))


if __name__ == "__main__":
    unittest.main()
