
import unittest

from scapy.all import (
    Ether,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    IPv6ExtHdrFragment,
)

from traffic_analysis.flow_extractor import (
    extract_flows_from_packets,
)


class TestFlowEdgeCases(unittest.TestCase):

    def test_ipv6_tcp(self):
        packet = (
            Ether()
            / IPv6(
                src="2001:db8::1",
                dst="2001:db8::2",
            )
            / TCP(sport=12345, dport=443, flags="S")
        )
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["version"], 6)
        self.assertEqual(result["flows"][0]["protocol"], 6)

    def test_ipv6_udp(self):
        packet = (
            Ether()
            / IPv6(
                src="2001:db8::1",
                dst="2001:db8::2",
            )
            / UDP(sport=53000, dport=53)
        )
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["version"], 6)
        self.assertEqual(result["flows"][0]["protocol"], 17)

    def test_ipv4_icmp(self):
        packet = (
            Ether()
            / IP(src="192.168.1.10", dst="192.168.1.20")
            / ICMP(type=8, code=0)
        )
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["protocol"], 1)
        self.assertEqual(result["flows"][0]["icmp_types"], [8])
        self.assertEqual(result["flows"][0]["icmp_codes"], [0])

    def test_ipv4_fragment_is_skipped(self):
        packet = (
            Ether()
            / IP(
                src="192.168.1.10",
                dst="192.168.1.20",
                flags="MF",
                frag=0,
            )
            / UDP(sport=12345, dport=53)
        )
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        self.assertEqual(len(result["flows"]), 0)
        self.assertEqual(
            result["statistics"]["skipped_fragments"], 1
        )

    def test_ipv6_fragment_is_skipped(self):
        packet = (
            Ether()
            / IPv6(
                src="2001:db8::1",
                dst="2001:db8::2",
            )
            / IPv6ExtHdrFragment()
            / UDP(sport=12345, dport=53)
        )
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        self.assertEqual(len(result["flows"]), 0)
        self.assertEqual(
            result["statistics"]["skipped_fragments"], 1
        )

    def test_exact_timeout_boundary(self):
        packets = []

        for timestamp in [1.0, 11.0]:
            packet = (
                Ether()
                / IP(src="192.168.1.10", dst="192.168.1.20")
                / TCP(sport=12345, dport=443)
            )
            packet.time = timestamp
            packets.append(packet)

        result = extract_flows_from_packets(
            packets,
            inactivity_timeout=10.0,
        )

        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["packet_count"], 2)

    def test_timeout_exceeded(self):
        packets = []

        for timestamp in [1.0, 11.001]:
            packet = (
                Ether()
                / IP(src="192.168.1.10", dst="192.168.1.20")
                / TCP(sport=12345, dport=443)
            )
            packet.time = timestamp
            packets.append(packet)

        result = extract_flows_from_packets(
            packets,
            inactivity_timeout=10.0,
        )

        self.assertEqual(len(result["flows"]), 2)

    def test_ip_byte_calculation(self):
        packet = (
            Ether()
            / IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=12345, dport=443)
        )
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        # IPv4 header (20) + TCP header (20) = 40 bytes.
        self.assertEqual(result["flows"][0]["total_bytes"], 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)
