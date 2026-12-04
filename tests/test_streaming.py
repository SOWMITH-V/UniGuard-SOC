"""Unit and integration tests for incremental passive streaming and SSE."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from scapy.all import IP, TCP, wrpcap

from app.factory import create_app
from config.settings import AppConfig
from traffic_analysis.stream_processor import (
    IncrementalFlowAggregator,
    StreamEventBus,
    StreamManager,
)


class TestIncrementalStreaming(unittest.TestCase):

    def test_incremental_aggregator_directional_and_timeout_flush(self):
        agg = IncrementalFlowAggregator(inactivity_timeout=5.0)

        p1 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80, flags="S")
        p1.time = 100.0
        p2 = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1111, flags="SA")
        p2.time = 101.0
        p3 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1111, dport=80, flags="PA")
        p3.time = 110.0  # > 5s idle from p1 -> flushes p1 flow!

        self.assertEqual(agg.ingest_packet(p1), [])
        self.assertEqual(agg.active_flow_count, 1)

        self.assertEqual(agg.ingest_packet(p2), [])
        self.assertEqual(agg.active_flow_count, 2)  # reverse direction stays separate

        flushed = agg.ingest_packet(p3)
        self.assertEqual(len(flushed), 1)
        self.assertEqual(flushed[0]["src_ip"], "10.0.0.1")
        self.assertEqual(flushed[0]["packet_count"], 1)

        remaining = agg.flush_all()
        self.assertEqual(len(remaining), 2)
        self.assertEqual(agg.active_flow_count, 0)

    def test_stream_api_and_sse_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pcap_file = root / "stream_sample.pcap"
            pkts = []
            for i in range(5):
                p = IP(src="192.168.1.10", dst="10.0.0.5") / TCP(
                    sport=50000, dport=443, flags="S"
                )
                p.time = 1700000000.0 + i * 0.1
                pkts.append(p)
            wrpcap(str(pcap_file), pkts)

            cfg = AppConfig(
                base_dir=root,
                secret_key="stream-test-secret",
                debug=False,
                database_url=f"sqlite:///{(root / 'stream_test.db').as_posix()}",
                upload_folder=root / "uploads",
                models_dir=root / "models",
                reports_dir=root / "reports",
                logs_dir=root / "logs",
            )
            app = create_app(cfg)
            client = app.test_client()

            try:
                login_resp = client.post(
                    "/api/auth/login",
                    json={
                        "username": cfg.default_admin_username,
                        "password": cfg.default_admin_password,
                    },
                )
                csrf = login_resp.get_json()["csrf_token"]
                headers = {"X-CSRF-Token": csrf}

                # Path traversal must be rejected
                bad_resp = client.post(
                    "/api/stream/start",
                    json={"mode": "pcap_stream", "source_path": "../../etc/passwd"},
                    headers=headers,
                )
                self.assertEqual(bad_resp.status_code, 400)

                start_resp = client.post(
                    "/api/stream/start",
                    json={"mode": "pcap_stream", "source_path": "stream_sample.pcap"},
                    headers=headers,
                )
                self.assertEqual(start_resp.status_code, 200)

                # Wait briefly for background stream thread to finish 5 packets
                for _ in range(30):
                    st = client.get("/api/stream/status").get_json()["stream"]
                    if not st["running"]:
                        break
                    time.sleep(0.1)

                final_status = client.get("/api/stream/status").get_json()["stream"]
                self.assertFalse(final_status["running"])
                self.assertEqual(final_status["stats"]["total_packets"], 5)
                self.assertEqual(final_status["stats"]["flushed_flows"], 1)

                sse_resp = client.get("/api/stream/events?once=1")
                self.assertEqual(sse_resp.status_code, 200)
                self.assertIn("text/event-stream", sse_resp.content_type)
                body = sse_resp.get_data(as_text=True)
                self.assertIn("event: stream_started", body)

                stop_resp = client.post("/api/stream/stop", headers=headers)
                self.assertEqual(stop_resp.status_code, 200)
            finally:
                engine = app.extensions.get("db_engine")
                if engine is not None:
                    engine.dispose()


if __name__ == "__main__":
    unittest.main(verbosity=2)
