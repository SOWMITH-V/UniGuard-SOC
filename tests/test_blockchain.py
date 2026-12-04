"""Unit and integration tests for blockchain tamper-evident audit service."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.models.database import (
    AnalysisJob,
    ThreatEvent,
    TrafficFlow,
    init_db,
)
from app.services.threat_service import (
    build_canonical_event_payload,
    compute_canonical_event_hash,
)
from blockchain.audit_service import BlockchainAuditService


class TestBlockchainAuditService(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = Path(self.tmpdir.name) / "test_bc.db"
        self.engine, self.SessionLocal = init_db(f"sqlite:///{db_path.as_posix()}")
        self.ledger_path = Path(self.tmpdir.name) / "local_ledger.jsonl"
        self.service = BlockchainAuditService(ledger_path=self.ledger_path)

    def tearDown(self):
        self.engine.dispose()
        self.tmpdir.cleanup()

    def _create_threat_event(
        self,
        session,
        event_uid: str = "evt_bc_001",
        flow_id: str = "flow_000001",
    ) -> ThreatEvent:
        job = session.query(AnalysisJob).first()
        if job is None:
            job = AnalysisJob(
                job_uid="job_bc_001",
                filename="bc.pcap",
                file_hash="b" * 64,
                file_size_bytes=256,
                status="completed",
            )
            session.add(job)
            session.flush()

        flow = TrafficFlow(
            job_id=job.id,
            flow_id=flow_id,
            src_ip="10.1.1.5",
            dst_ip="10.2.2.8",
            src_port=44444,
            dst_port=22,
            ip_version=4,
            protocol=6,
            packet_count=80,
            total_bytes=96000,
            duration=2.0,
            first_seen=1700000100.0,
            last_seen=1700000102.0,
            prediction_label="data_exfiltration",
            is_suspicious=True,
        )
        session.add(flow)
        session.flush()

        detected_at = datetime.now(timezone.utc)
        evidence = ["Sustained unidirectional data transfer (96000 bytes)."]
        payload = build_canonical_event_payload(
            event_uid=event_uid,
            threat_category="Data Exfiltration Indicator",
            severity="High",
            src_ip=flow.src_ip,
            dst_ip=flow.dst_ip,
            dst_port=flow.dst_port,
            protocol=flow.protocol,
            evidence=evidence,
            detected_at_iso=detected_at.isoformat(),
        )
        canonical_hash = compute_canonical_event_hash(payload)

        event = ThreatEvent(
            event_uid=event_uid,
            job_id=job.id,
            flow_db_id=flow.id,
            threat_category="Data Exfiltration Indicator",
            severity="High",
            src_ip=flow.src_ip,
            dst_ip=flow.dst_ip,
            dst_port=flow.dst_port,
            protocol=flow.protocol,
            evidence_json=json.dumps(evidence),
            canonical_hash=canonical_hash,
            detected_at=detected_at,
        )
        session.add(event)
        session.commit()
        return event

    def test_register_and_verify_untampered_chain(self):
        with self.SessionLocal() as session:
            e1 = self._create_threat_event(session, "evt_bc_001", "flow_000001")
            e2 = self._create_threat_event(session, "evt_bc_002", "flow_000002")

            r1 = self.service.register_threat_event(session, e1.id)
            r2 = self.service.register_threat_event(session, e2.id)

            self.assertEqual(r1.registration_status, "local_simulated")
            self.assertEqual(r2.registration_status, "local_simulated")

            chain_check = self.service.verify_local_ledger_chain(session=session)
            self.assertTrue(chain_check["valid"])
            self.assertEqual(chain_check["total_entries"], 2)

            res1 = self.service.verify_threat_event(session, e1.id)
            res2 = self.service.verify_threat_event(session, e2.id)
            self.assertTrue(res1["passed"])
            self.assertTrue(res2["passed"])

    def test_tampered_db_event_is_detected_as_mismatch(self):
        with self.SessionLocal() as session:
            event = self._create_threat_event(session)
            self.service.register_threat_event(session, event.id)

            event.severity = "Low"
            session.commit()

            result = self.service.verify_threat_event(session, event.id)
            self.assertFalse(result["passed"])
            self.assertEqual(result["verification_status"], "mismatch")

    def test_modified_ledger_entry_is_detected(self):
        with self.SessionLocal() as session:
            e1 = self._create_threat_event(session, "evt_bc_001", "flow_000001")
            self.service.register_threat_event(session, e1.id)

            lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
            entry = json.loads(lines[0])
            entry["event_hash"] = "f" * 64
            self.ledger_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")

            result = self.service.verify_threat_event(session, e1.id)
            self.assertFalse(result["passed"])
            self.assertEqual(result["verification_status"], "mismatch")

    def test_deleted_ledger_entry_is_detected(self):
        with self.SessionLocal() as session:
            e1 = self._create_threat_event(session, "evt_bc_001", "flow_000001")
            e2 = self._create_threat_event(session, "evt_bc_002", "flow_000002")
            self.service.register_threat_event(session, e1.id)
            self.service.register_threat_event(session, e2.id)

            # Delete the first line from the ledger.
            lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
            self.ledger_path.write_text(lines[1] + "\n", encoding="utf-8")

            result = self.service.verify_threat_event(session, e2.id)
            self.assertFalse(result["passed"])
            self.assertEqual(result["verification_status"], "mismatch")

    def test_reordered_ledger_entries_are_detected(self):
        with self.SessionLocal() as session:
            e1 = self._create_threat_event(session, "evt_bc_001", "flow_000001")
            e2 = self._create_threat_event(session, "evt_bc_002", "flow_000002")
            self.service.register_threat_event(session, e1.id)
            self.service.register_threat_event(session, e2.id)

            lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
            self.ledger_path.write_text(
                "\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8"
            )

            result = self.service.verify_threat_event(session, e1.id)
            self.assertFalse(result["passed"])
            self.assertEqual(result["verification_status"], "mismatch")

    def test_broken_prev_chain_hash_is_detected(self):
        with self.SessionLocal() as session:
            e1 = self._create_threat_event(session, "evt_bc_001", "flow_000001")
            e2 = self._create_threat_event(session, "evt_bc_002", "flow_000002")
            self.service.register_threat_event(session, e1.id)
            self.service.register_threat_event(session, e2.id)

            lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
            e2_entry = json.loads(lines[1])
            e2_entry["prev_chain_hash"] = "1" * 64
            self.ledger_path.write_text(
                "\n".join([lines[0], json.dumps(e2_entry)]) + "\n",
                encoding="utf-8",
            )

            result = self.service.verify_threat_event(session, e2.id)
            self.assertFalse(result["passed"])
            self.assertEqual(result["verification_status"], "mismatch")

    def test_duplicate_ledger_entry_is_detected(self):
        with self.SessionLocal() as session:
            e1 = self._create_threat_event(session, "evt_bc_001", "flow_000001")
            self.service.register_threat_event(session, e1.id)

            lines = self.ledger_path.read_text(encoding="utf-8").splitlines()
            self.ledger_path.write_text(
                "\n".join([lines[0], lines[0]]) + "\n", encoding="utf-8"
            )

            result = self.service.verify_threat_event(session, e1.id)
            self.assertFalse(result["passed"])
            self.assertEqual(result["verification_status"], "mismatch")

    def test_require_onchain_handles_connection_failure_gracefully(self):
        with self.SessionLocal() as session:
            event = self._create_threat_event(session)
            record = self.service.register_threat_event(
                session, event.id, require_onchain=True
            )

            self.assertEqual(record.registration_status, "failed")
            self.assertEqual(record.verification_status, "error")
            self.assertIsNotNone(record.error_message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
