
import unittest

from scapy.all import IP, TCP, UDP

from traffic_analysis.flow_extractor import extract_flows_from_packets
from machine_learning.feature_extractor import (
    FEATURE_COLUMNS,
    extract_feature_rows,
)


class TestFeaturePipeline(unittest.TestCase):

    def test_tcp_packet_to_feature_pipeline(self):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=12345, dport=443, flags="S")
        )
        packet.time = 1.0

        flow_result = extract_flows_from_packets([packet])
        feature_rows = extract_feature_rows(flow_result["flows"])

        self.assertEqual(len(feature_rows), 1)

        features = feature_rows[0]

        self.assertEqual(tuple(features.keys()), FEATURE_COLUMNS)
        self.assertEqual(features["ip_version"], 4)
        self.assertEqual(features["protocol"], 6)
        self.assertEqual(features["src_port"], 12345)
        self.assertEqual(features["dst_port"], 443)
        self.assertEqual(features["packet_count"], 1)
        self.assertEqual(features["total_bytes"], 40)
        self.assertEqual(features["tcp_syn_count"], 1)

        self.assertNotIn("src_ip", features)
        self.assertNotIn("dst_ip", features)
        self.assertNotIn("flow_id", features)

    def test_udp_packet_to_feature_pipeline(self):
        packet = (
            IP(src="192.168.1.11", dst="192.168.1.30")
            / UDP(sport=53000, dport=53)
        )
        packet.time = 2.0

        flow_result = extract_flows_from_packets([packet])
        feature_rows = extract_feature_rows(flow_result["flows"])

        self.assertEqual(len(feature_rows), 1)

        features = feature_rows[0]

        self.assertEqual(features["protocol"], 17)
        self.assertEqual(features["src_port"], 53000)
        self.assertEqual(features["dst_port"], 53)
        self.assertEqual(features["packet_count"], 1)
        self.assertEqual(features["total_bytes"], 28)

        self.assertEqual(features["tcp_syn_count"], 0)
        self.assertEqual(features["icmp_packet_count"], 0)

    def test_reverse_directions_remain_separate(self):
        forward = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=12345, dport=443, flags="S")
        )
        reverse = (
            IP(src="192.168.1.20", dst="192.168.1.10")
            / TCP(sport=443, dport=12345, flags="SA")
        )

        forward.time = 1.0
        reverse.time = 1.1

        flow_result = extract_flows_from_packets([forward, reverse])
        feature_rows = extract_feature_rows(flow_result["flows"])

        self.assertEqual(len(feature_rows), 2)
        self.assertEqual(feature_rows[0]["tcp_syn_count"], 1)
        self.assertEqual(feature_rows[0]["tcp_ack_count"], 0)
        self.assertEqual(feature_rows[1]["tcp_syn_count"], 1)
        self.assertEqual(feature_rows[1]["tcp_ack_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
