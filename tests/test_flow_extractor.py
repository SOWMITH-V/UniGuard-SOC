
import unittest
import tempfile
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, ARP, wrpcap

from traffic_analysis.flow_extractor import (
    extract_flows_from_packets,
    extract_flows_from_pcap,
)


def make_tcp_packet(src, dst, sport, dport, timestamp, flags="S"):
    packet = (
        Ether()
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags=flags)
    )
    packet.time = timestamp
    return packet


def make_udp_packet(src, dst, sport, dport, timestamp):
    packet = (
        Ether()
        / IP(src=src, dst=dst)
        / UDP(sport=sport, dport=dport)
    )
    packet.time = timestamp
    return packet


class TestUnidirectionalFlowExtractor(unittest.TestCase):

    def test_reverse_direction_is_separate(self):
        packets = [
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 1.0, "S"
            ),
            make_tcp_packet(
                "192.168.1.20", "192.168.1.10",
                443, 12345, 2.0, "SA"
            ),
        ]

        result = extract_flows_from_packets(packets)

        self.assertEqual(len(result["flows"]), 2)
        self.assertEqual(result["flows"][0]["src_ip"], "192.168.1.10")
        self.assertEqual(result["flows"][1]["src_ip"], "192.168.1.20")

    def test_same_direction_packets_are_aggregated(self):
        packets = [
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 1.0, "S"
            ),
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 2.0, "A"
            ),
        ]

        result = extract_flows_from_packets(packets)

        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["packet_count"], 2)
        self.assertEqual(result["flows"][0]["tcp_flag_counts"]["S"], 1)
        self.assertEqual(result["flows"][0]["tcp_flag_counts"]["A"], 1)

    def test_different_protocols_are_separate(self):
        packets = [
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 1.0
            ),
            make_udp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 2.0
            ),
        ]

        result = extract_flows_from_packets(packets)

        self.assertEqual(len(result["flows"]), 2)
        self.assertEqual(
            {flow["protocol"] for flow in result["flows"]},
            {6, 17},
        )

    def test_inactivity_timeout_creates_new_flow(self):
        packets = [
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 1.0
            ),
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 5.0
            ),
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 20.0
            ),
        ]

        result = extract_flows_from_packets(
            packets,
            inactivity_timeout=10,
        )

        self.assertEqual(len(result["flows"]), 2)
        self.assertEqual(result["flows"][0]["packet_count"], 2)
        self.assertEqual(result["flows"][1]["packet_count"], 1)

    def test_zero_duration_is_handled(self):
        packets = [
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 1.0
            ),
            make_tcp_packet(
                "192.168.1.10", "192.168.1.20",
                12345, 443, 1.0
            ),
        ]

        result = extract_flows_from_packets(packets)

        flow = result["flows"][0]

        self.assertEqual(flow["duration"], 0)
        self.assertIsNone(flow["packet_rate"])
        self.assertIsNone(flow["byte_rate"])

    def test_non_ip_packet_is_skipped(self):
        packet = Ether() / ARP()
        packet.time = 1.0

        result = extract_flows_from_packets([packet])

        self.assertEqual(len(result["flows"]), 0)
        self.assertEqual(
            result["statistics"]["skipped_non_ip"], 1
        )

    def test_existing_pcap_file(self):
        pcap_path = Path("test_traffic.pcap")

        self.assertTrue(pcap_path.is_file())

        result = extract_flows_from_pcap(pcap_path)

        self.assertEqual(
            result["statistics"]["total_packets"], 3
        )
        self.assertEqual(
            result["statistics"]["processed_packets"], 3
        )

        # The existing capture contains two opposite-direction
        # TCP packets and one separate UDP packet.
        self.assertEqual(len(result["flows"]), 3)

    def test_negative_timeout_is_rejected(self):
        with self.assertRaises(ValueError):
            extract_flows_from_packets(
                [],
                inactivity_timeout=-1,
            )

    def test_missing_pcap_is_rejected(self):
        with self.assertRaises(FileNotFoundError):
            extract_flows_from_pcap(
                "file_that_does_not_exist.pcap"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
