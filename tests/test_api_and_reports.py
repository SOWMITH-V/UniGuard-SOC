"""Integration tests for traffic ingestion, Flask REST API, and PDF reports."""

from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

from scapy.all import IP, TCP, wrpcap

from app.factory import create_app
from config.settings import AppConfig


class TestAPIAndReports(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.cfg = AppConfig(
            base_dir=root,
            secret_key="test-secret-key",
            debug=False,
            database_url=f"sqlite:///{(root / 'api_test.db').as_posix()}",
            upload_folder=root / "uploads",
            models_dir=root / "models",
            reports_dir=root / "reports",
            logs_dir=root / "logs",
            max_upload_bytes=10 * 1024 * 1024,
        )
        self.app = create_app(self.cfg)
        self.client = self.app.test_client()
        login_resp = self.client.post(
            "/api/auth/login",
            json={
                "username": self.cfg.default_admin_username,
                "password": self.cfg.default_admin_password,
            },
        )
        self.csrf_token = login_resp.get_json()["csrf_token"]
        self.csrf_headers = {"X-CSRF-Token": self.csrf_token}

    def tearDown(self):
        engine = self.app.extensions.get("db_engine")
        if engine is not None:
            engine.dispose()
        self.tmpdir.cleanup()

    def _create_syn_flood_pcap(self, path: Path) -> None:
        packets = []
        base_ts = 1700001000.0
        for i in range(40):
            pkt = IP(src="192.168.10.99", dst="10.0.0.5") / TCP(
                sport=40000 + i, dport=80, flags="S"
            )
            pkt.time = base_ts + i * 0.002
            packets.append(pkt)
        # Keep same 5-tuple for a high-rate SYN burst.
        for i in range(60):
            pkt = IP(src="192.168.10.99", dst="10.0.0.5") / TCP(
                sport=55555, dport=80, flags="S"
            )
            pkt.time = base_ts + 0.1 + i * 0.001
            packets.append(pkt)
        wrpcap(str(path), packets)

    def test_health_endpoint(self):
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["database"], "connected")

    def test_dashboard_page_renders_all_views(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        for view_id in (
            "view-overview",
            "view-traffic",
            "view-flows",
            "view-threats",
            "view-alerts",
            "view-ml",
            "view-blockchain",
            "view-reports",
            "view-settings",
        ):
            self.assertIn(view_id, html)

    def test_upload_rejects_invalid_extension_empty_and_corrupted_files(self):
        # 1. Invalid extension
        resp = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b"hello"), "../../evil.txt")},
            headers=self.csrf_headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

        # 2. Empty file
        resp = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b""), "empty.pcap")},
            headers=self.csrf_headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

        # 3. Corrupted non-PCAP magic bytes
        resp = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b"NOT_A_PCAP_FILE"), "fake.pcap")},
            headers=self.csrf_headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)

    def test_end_to_end_upload_analyze_alerts_blockchain_and_pdf(self):
        pcap_path = Path(self.tmpdir.name) / "syn_burst.pcap"
        self._create_syn_flood_pcap(pcap_path)

        # 1. Upload
        with pcap_path.open("rb") as fh:
            upload_resp = self.client.post(
                "/api/upload",
                data={"file": (fh, "syn_burst.pcap")},
                headers=self.csrf_headers,
                content_type="multipart/form-data",
            )
        self.assertEqual(upload_resp.status_code, 201)
        job_id = upload_resp.get_json()["job"]["id"]

        # 2. Analyze
        analyze_resp = self.client.post(
            "/api/analyze",
            json={"job_id": job_id},
            headers=self.csrf_headers,
        )
        self.assertEqual(analyze_resp.status_code, 200)
        result = analyze_resp.get_json()["result"]
        self.assertEqual(result["status"], "completed")
        self.assertGreater(result["statistics"]["total_flows"], 0)
        self.assertGreater(result["events_created"], 0)

        # 3. Flows, Jobs, Dashboard, Model Metrics
        jobs_resp = self.client.get("/api/jobs")
        self.assertEqual(jobs_resp.status_code, 200)
        self.assertEqual(len(jobs_resp.get_json()["jobs"]), 1)

        flows_resp = self.client.get("/api/flows?suspicious=true")
        self.assertEqual(flows_resp.status_code, 200)
        self.assertGreater(flows_resp.get_json()["total"], 0)

        dash_resp = self.client.get("/api/dashboard")
        self.assertEqual(dash_resp.status_code, 200)
        dash = dash_resp.get_json()
        self.assertGreater(dash["kpis"]["total_flows"], 0)
        self.assertIsNotNone(dash["model_summary"])

        metrics_resp = self.client.get("/api/model/metrics")
        self.assertEqual(metrics_resp.status_code, 200)
        self.assertTrue(metrics_resp.get_json()["available"])

        # 4. Alerts & Review
        alerts_resp = self.client.get("/api/alerts")
        self.assertEqual(alerts_resp.status_code, 200)
        alerts = alerts_resp.get_json()["alerts"]
        self.assertGreater(len(alerts), 0)

        alert_id = alerts[0]["id"]
        patch_resp = self.client.patch(
            f"/api/alerts/{alert_id}",
            json={"status": "investigating", "reviewer_notes": "Checking host."},
            headers=self.csrf_headers,
        )
        self.assertEqual(patch_resp.status_code, 200)
        self.assertEqual(patch_resp.get_json()["alert"]["status"], "investigating")

        # 5. Blockchain records & live verification
        bc_resp = self.client.get("/api/blockchain/records")
        self.assertEqual(bc_resp.status_code, 200)
        records = bc_resp.get_json()["records"]
        self.assertGreater(len(records), 0)

        verify_resp = self.client.post(
            "/api/blockchain/verify",
            json={"threat_event_id": records[0]["threat_event_id"]},
            headers=self.csrf_headers,
        )
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.get_json()["verification"]["passed"])

        # 6. PDF Report Generation & Download
        gen_resp = self.client.post(
            f"/api/reports/generate/{job_id}",
            headers=self.csrf_headers,
        )
        self.assertEqual(gen_resp.status_code, 201)
        report_id = gen_resp.get_json()["report"]["id"]

        dl_resp = self.client.get(f"/api/reports/{report_id}")
        self.assertEqual(dl_resp.status_code, 200)
        self.assertTrue(dl_resp.data.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
