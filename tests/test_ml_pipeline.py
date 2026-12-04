"""Unit and integration tests for dataset preparation, model training, and detection."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from machine_learning.dataset_loader import (
    analyze_dataset,
    build_dataset_from_labeled_pcaps,
    clean_dataset,
    generate_synthetic_benchmark_dataset,
    load_aligned_csv,
    load_flows_from_pcap_for_dataset,
    load_public_csv_with_mapping,
    split_dataset,
)
from machine_learning.detector import ThreatDetector
from machine_learning.feature_extractor import (
    FEATURE_COLUMNS,
    FEATURE_CONTRACT_VERSION,
)
from machine_learning.model_trainer import train_and_evaluate
from traffic_analysis.flow_extractor import extract_flows_from_pcap


class TestDatasetLoader(unittest.TestCase):

    def test_generate_and_analyze_synthetic_benchmark(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=10)
        summary = analyze_dataset(df)

        self.assertEqual(summary["total_rows"], 40)
        self.assertEqual(summary["feature_count"], len(FEATURE_COLUMNS))
        self.assertEqual(
            summary["data_origins"].get("synthetic_benchmark"), 40
        )
        self.assertEqual(set(summary["class_distribution"].keys()), {
            "benign",
            "ddos",
            "port_scan",
            "data_exfiltration",
        })

    def test_clean_dataset_removes_infinities_and_duplicates(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=6)
        dup_row = df.iloc[[0]].copy()
        inf_row = df.iloc[[1]].copy()
        inf_row["packet_rate"] = float("inf")

        dirty = pd.concat([df, dup_row, inf_row], ignore_index=True)
        cleaned = clean_dataset(dirty)

        self.assertEqual(len(cleaned), len(df))

    def test_grouped_split_prevents_group_leakage(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=16)
        train_df, test_df = split_dataset(
            df, label_column="label", group_column="group_id", test_size=0.25
        )

        train_groups = set(train_df["group_id"].unique())
        test_groups = set(test_df["group_id"].unique())
        self.assertEqual(len(train_groups & test_groups), 0)

    def test_load_aligned_csv_strips_metadata_leakage(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=5)
        df["src_ip"] = "10.0.0.1"
        df["flow_id"] = "flow_000001"

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "aligned.csv"
            df.to_csv(csv_path, index=False)

            loaded = load_aligned_csv(csv_path)
            self.assertNotIn("src_ip", loaded.columns)
            self.assertNotIn("flow_id", loaded.columns)
            for col in FEATURE_COLUMNS:
                self.assertIn(col, loaded.columns)

    def test_load_flows_from_existing_pcap(self):
        pcap_path = Path("test_traffic.pcap")
        if not pcap_path.is_file():
            self.skipTest("test_traffic.pcap not present in repository root.")

        df = load_flows_from_pcap_for_dataset(
            pcap_path, label="benign", group_id="pcap_sample"
        )
        self.assertGreater(len(df), 0)
        self.assertEqual(df["data_origin"].iloc[0], "pcap_capture")


class TestModelTrainerAndDetector(unittest.TestCase):

    def test_train_evaluate_persist_and_detect_end_to_end(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=25)

        with tempfile.TemporaryDirectory() as tmpdir:
            metadata = train_and_evaluate(
                df,
                models_dir=tmpdir,
                model_version="v_test_001",
            )

            self.assertEqual(metadata["model_version"], "v_test_001")
            self.assertIn("random_forest", metadata["comparison_results"])
            self.assertIn("decision_tree", metadata["comparison_results"])
            self.assertIn("isolation_forest", metadata["comparison_results"])

            best = metadata["comparison_results"][metadata["best_model_name"]]
            self.assertGreaterEqual(best["accuracy"], 0.85)
            self.assertIsNotNone(best["false_positive_rate"])
            self.assertIsNotNone(best["false_negative_rate"])
            self.assertGreater(best["inference_latency_ms_per_flow"], 0.0)

            latest_json = Path(tmpdir) / "latest_model.json"
            self.assertTrue(latest_json.is_file())
            parsed = json.loads(latest_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["model_version"], "v_test_001")
            self.assertEqual(
                parsed["feature_contract_version"], FEATURE_CONTRACT_VERSION
            )
            self.assertFalse(Path(parsed["bundle_path"]).is_absolute())
            self.assertTrue(parsed["is_synthetic_only"])
            self.assertEqual(len(parsed["model_file_hash"]), 64)

            detector = ThreatDetector.from_latest(models_dir=tmpdir)

            # Score real unidirectional flows from test_traffic.pcap if present.
            pcap_path = Path("test_traffic.pcap")
            if pcap_path.is_file():
                flows = extract_flows_from_pcap(pcap_path)["flows"]
                predictions = detector.predict_flows(flows)
                self.assertEqual(len(predictions), len(flows))
                for pred in predictions:
                    self.assertIn("effective_prediction", pred)
                    self.assertIn("anomaly_detected", pred)
                    self.assertIn("explanations", pred)
                    self.assertGreater(len(pred["explanations"]), 0)

    def test_detector_rejects_corrupted_bundle(self):
        with self.assertRaises(ValueError):
            ThreatDetector({"model_version": "bad"})

    def test_detector_handles_empty_flow_list(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=10)
        with tempfile.TemporaryDirectory() as tmpdir:
            train_and_evaluate(df, models_dir=tmpdir, model_version="v_empty")
            detector = ThreatDetector.from_latest(models_dir=tmpdir)
            self.assertEqual(detector.predict_flows([]), [])

    def test_detector_rejects_tampered_model_bundle_hash(self):
        df = generate_synthetic_benchmark_dataset(samples_per_class=10)
        with tempfile.TemporaryDirectory() as tmpdir:
            meta = train_and_evaluate(
                df, models_dir=tmpdir, model_version="v_hash"
            )
            bundle_file = Path(tmpdir) / meta["bundle_filename"]
            with bundle_file.open("ab") as fh:
                fh.write(b"tamper")
            with self.assertRaises(ValueError):
                ThreatDetector.from_latest(models_dir=tmpdir)

    def test_public_csv_mapping_and_pcap_dataset_builder(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "unsw_sample.csv"
            pd.DataFrame(
                [
                    {
                        "proto": "tcp",
                        "sport": 50001,
                        "dsport": 80,
                        "spkts": 10,
                        "sbytes": 1200,
                        "dur": 1.5,
                        "attack_cat": "Normal",
                        "srcip": "10.0.0.1",
                    },
                    {
                        "proto": "udp",
                        "sport": 50002,
                        "dsport": 53,
                        "spkts": 150,
                        "sbytes": 9000,
                        "dur": 0.5,
                        "attack_cat": "DoS",
                        "srcip": "10.0.0.2",
                    },
                ]
            ).to_csv(csv_path, index=False)

            aligned = load_public_csv_with_mapping(
                csv_path,
                column_mapping={
                    "protocol": "proto",
                    "src_port": "sport",
                    "dst_port": "dsport",
                    "packet_count": "spkts",
                    "total_bytes": "sbytes",
                    "duration": "dur",
                },
                label_column="attack_cat",
                dataset_name="UNSW-NB15-Sample",
            )
            self.assertEqual(aligned["data_origin"].iloc[0], "public_dataset_aligned")
            self.assertEqual(list(aligned["label"]), ["benign", "dos"])
            self.assertNotIn("srcip", aligned.columns)

            pcap_path = Path("test_traffic.pcap")
            if pcap_path.is_file():
                pcap_df = build_dataset_from_labeled_pcaps(
                    [(pcap_path, "benign", "cap1")]
                )
                self.assertGreater(len(pcap_df), 0)
                self.assertEqual(pcap_df["data_origin"].iloc[0], "pcap_capture")


if __name__ == "__main__":
    unittest.main(verbosity=2)
