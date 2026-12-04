
import unittest

from machine_learning.feature_extractor import (
    FEATURE_COLUMNS,
    extract_features,
    extract_feature_rows,
)


class TestFeatureExtractor(unittest.TestCase):

    def setUp(self):
        self.flow = {
            "version": 4,
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.20",
            "src_port": 12345,
            "dst_port": 443,
            "protocol": 6,
            "packet_count": 2,
            "total_bytes": 80,
            "packet_rate": 2.0,
            "byte_rate": 80.0,
            "duration": 1.0,
            "packet_size_mean": 40.0,
            "packet_size_min": 40,
            "packet_size_max": 40,
            "packet_size_std": 0.0,
            "iat_mean": 1.0,
            "iat_std": 0.0,
            "iat_min": 1.0,
            "iat_max": 1.0,
            "tcp_syn_count": 1,
            "tcp_ack_count": 1,
            "tcp_fin_count": 0,
            "tcp_rst_count": 0,
            "tcp_psh_count": 0,
            "tcp_urg_count": 0,
            "icmp_packet_count": 0,
            "icmp_echo_request_count": 0,
            "icmp_echo_reply_count": 0,
            "flow_id": "flow_000001",
            "first_seen": 100.0,
            "last_seen": 101.0,
        }

    def test_feature_values(self):
        result = extract_features(self.flow)

        self.assertEqual(result["ip_version"], 4)
        self.assertEqual(result["protocol"], 6)
        self.assertEqual(result["packet_count"], 2)
        self.assertEqual(result["total_bytes"], 80)
        self.assertEqual(result["tcp_syn_count"], 1)
        self.assertEqual(result["tcp_ack_count"], 1)

    def test_feature_columns_are_consistent(self):
        result = extract_features(self.flow)

        self.assertEqual(tuple(result.keys()), FEATURE_COLUMNS)

    def test_sensitive_metadata_is_excluded(self):
        result = extract_features(self.flow)

        self.assertNotIn("src_ip", result)
        self.assertNotIn("dst_ip", result)
        self.assertNotIn("flow_id", result)
        self.assertNotIn("first_seen", result)
        self.assertNotIn("last_seen", result)

    def test_missing_counters_default_to_zero(self):
        flow = {
            "version": 4,
            "protocol": 17,
            "packet_count": 1,
            "total_bytes": 28,
        }

        result = extract_features(flow)

        self.assertEqual(result["tcp_syn_count"], 0)
        self.assertEqual(result["icmp_packet_count"], 0)

    def test_missing_timing_features_remain_none(self):
        flow = {
            "version": 4,
            "protocol": 6,
            "packet_count": 1,
            "total_bytes": 40,
        }

        result = extract_features(flow)

        self.assertIsNone(result["duration"])
        self.assertIsNone(result["packet_rate"])
        self.assertIsNone(result["iat_mean"])

    def test_feature_extraction_does_not_modify_input(self):
        original = self.flow.copy()

        extract_features(self.flow)

        self.assertEqual(self.flow, original)

    def test_multiple_flows(self):
        second_flow = self.flow.copy()
        second_flow["version"] = 6

        results = extract_feature_rows([self.flow, second_flow])

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["ip_version"], 4)
        self.assertEqual(results[1]["ip_version"], 6)

    def test_invalid_flow_type(self):
        with self.assertRaises(TypeError):
            extract_features("invalid")

    def test_invalid_numeric_value(self):
        flow = self.flow.copy()
        flow["packet_count"] = "invalid"

        with self.assertRaises(ValueError):
            extract_features(flow)

    def test_non_finite_value(self):
        flow = self.flow.copy()
        flow["duration"] = float("inf")

        with self.assertRaises(ValueError):
            extract_features(flow)


if __name__ == "__main__":
    unittest.main(verbosity=2)
