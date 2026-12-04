"""Tests for standardized alert management and performance benchmarking."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.factory import create_app
from app.services.benchmark_service import run_offline_benchmark
from config.settings import AppConfig


class TestBenchmarksAndStandardizedAlerts(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.cfg = AppConfig(
            base_dir=root,
            secret_key="bench-test-secret",
            debug=False,
            database_url=f"sqlite:///{(root / 'bench_test.db').as_posix()}",
            upload_folder=root / "uploads",
            models_dir=root / "models",
            reports_dir=root / "reports",
            logs_dir=root / "logs",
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
        self.headers = {"X-CSRF-Token": login_resp.get_json()["csrf_token"]}

    def tearDown(self):
        engine = self.app.extensions.get("db_engine")
        if engine is not None:
            engine.dispose()
        self.tmpdir.cleanup()

    def test_offline_benchmark_service_and_api(self):
        with self.app.extensions["session_factory"]() as db:
            row = run_offline_benchmark(db, self.cfg, size="small")
            self.assertEqual(row.packet_count, 100)
            self.assertGreater(row.flow_count, 0)
            self.assertGreater(row.packets_per_second, 0.0)
            self.assertGreater(row.flows_per_second, 0.0)
            self.assertGreater(row.peak_memory_mb, 0.0)

        resp = self.client.post(
            "/api/benchmarks/run",
            json={"size": "small"},
            headers=self.headers,
        )
        self.assertEqual(resp.status_code, 201)
        b = resp.get_json()["benchmark"]
        self.assertEqual(b["mode"], "offline_pcap")
        self.assertEqual(b["packet_count"], 100)

        list_resp = self.client.get("/api/benchmarks")
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(len(list_resp.get_json()["benchmarks"]), 2)

        bad_resp = self.client.post(
            "/api/benchmarks/run",
            json={"size": "invalid_size"},
            headers=self.headers,
        )
        self.assertEqual(bad_resp.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
