"""Unit and integration tests for database models and threat alert generation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.models.database import (
    AnalysisJob,
    SecurityAlert,
    ThreatEvent,
    TrafficFlow,
    init_db,
)
from app.services.threat_service import (
    build_canonical_event_payload,
    classify_threat_and_severity,
    compute_canonical_event_hash,
    generate_events_and_alerts,
    update_alert_status,
)


class TestDatabaseAndAlerts(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = Path(self.tmpdir.name) / "test_soc.db"
        self.engine, self.SessionLocal = init_db(f"sqlite:///{db_path.as_posix()}")

    def tearDown(self):
        self.engine.dispose()
        self.tmpdir.cleanup()

    def _create_sample_job_and_flow(self, session, flow_id="flow_000001"):
        job = AnalysisJob(
            job_uid="job_test_001",
            filename="sample.pcap",
            file_hash="a" * 64,
            file_size_bytes=512,
            status="completed",
        )
        session.add(job)
        session.flush()

        flow = TrafficFlow(
            job_id=job.id,
            flow_id=flow_id,
            src_ip="192.168.1.50",
            dst_ip="10.0.0.10",
            src_port=54321,
            dst_port=80,
            ip_version=4,
            protocol=6,
            packet_count=300,
            total_bytes=18000,
            duration=0.5,
            packet_rate=600.0,
            byte_rate=36000.0,
            tcp_syn_count=300,
            tcp_ack_count=0,
            first_seen=1700000000.0,
            last_seen=1700000000.5,
            prediction_label="ddos",
            confidence=0.95,
            anomaly_detected=True,
            anomaly_score=-0.21,
            is_suspicious=True,
        )
        session.add(flow)
        session.flush()
        return job, flow

    def test_canonical_hash_is_deterministic(self):
        payload = build_canonical_event_payload(
            event_uid="evt_123",
            threat_category="DDoS",
            severity="Critical",
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
            dst_port=80,
            protocol=6,
            evidence=["High packet rate"],
            detected_at_iso="2026-12-01T10:00:00+00:00",
        )
        h1 = compute_canonical_event_hash(payload)
        h2 = compute_canonical_event_hash(payload)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_benign_flow_generates_no_threat(self):
        cat, sev, _ = classify_threat_and_severity(
            {
                "effective_prediction": "benign",
                "anomaly_detected": False,
                "confidence": 0.98,
                "features": {"packet_count": 10, "packet_rate": 2.0},
            }
        )
        self.assertIsNone(cat)
        self.assertIsNone(sev)

    def test_dns_tunnelling_and_beaconing_classification(self):
        dns_cat, dns_sev, _ = classify_threat_and_severity(
            {
                "effective_prediction": "unknown_anomaly",
                "anomaly_detected": True,
                "features": {
                    "dst_port": 53,
                    "total_bytes": 15000,
                    "packet_size_mean": 300.0,
                    "packet_count": 50,
                },
            }
        )
        self.assertEqual(dns_cat, "Suspicious DNS / Tunnelling Indicator")
        self.assertEqual(dns_sev, "High")

        c2_cat, c2_sev, _ = classify_threat_and_severity(
            {
                "effective_prediction": "unknown_anomaly",
                "anomaly_detected": True,
                "features": {
                    "dst_port": 443,
                    "iat_mean": 5.0,
                    "iat_std": 0.05,
                    "packet_count": 10,
                },
            }
        )
        self.assertEqual(c2_cat, "C2 Beaconing Indicator")
        self.assertEqual(c2_sev, "High")

    def test_generate_events_and_deduplicate_alerts(self):
        with self.SessionLocal() as session:
            job, flow1 = self._create_sample_job_and_flow(session, "flow_000001")
            flow2 = TrafficFlow(
                job_id=job.id,
                flow_id="flow_000002",
                src_ip="192.168.1.50",
                dst_ip="10.0.0.10",
                src_port=54322,
                dst_port=80,
                ip_version=4,
                protocol=6,
                packet_count=350,
                total_bytes=21000,
                duration=0.5,
                packet_rate=700.0,
                byte_rate=42000.0,
                tcp_syn_count=350,
                tcp_ack_count=0,
                first_seen=1700000001.0,
                last_seen=1700000001.5,
                prediction_label="ddos",
                confidence=0.96,
                anomaly_detected=True,
                anomaly_score=-0.24,
                is_suspicious=True,
            )
            session.add(flow2)
            session.flush()

            pred = {
                "effective_prediction": "ddos",
                "confidence": 0.95,
                "anomaly_detected": True,
                "anomaly_score": -0.21,
                "explanations": ["High unidirectional packet rate (600.0 packets/sec)."],
                "features": {
                    "packet_rate": 600.0,
                    "tcp_syn_count": 300,
                    "tcp_ack_count": 0,
                },
            }

            summary = generate_events_and_alerts(
                session,
                job.id,
                [(flow1, pred), (flow2, pred)],
            )

            self.assertEqual(summary["events_created"], 2)
            self.assertEqual(summary["alerts_created"], 1)
            self.assertEqual(summary["alerts_deduplicated"], 1)

            alerts = session.query(SecurityAlert).all()
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].occurrence_count, 2)
            self.assertEqual(alerts[0].severity, "Critical")

            updated = update_alert_status(
                session,
                alerts[0].id,
                "false_positive",
                reviewer_notes="Confirmed authorized load test.",
            )
            self.assertEqual(updated.status, "false_positive")
            self.assertIn("load test", updated.reviewer_notes)

            with self.assertRaises(ValueError):
                update_alert_status(session, alerts[0].id, "invalid_state")

            with self.assertRaises(LookupError):
                update_alert_status(session, 99999, "resolved")


if __name__ == "__main__":
    unittest.main(verbosity=2)
