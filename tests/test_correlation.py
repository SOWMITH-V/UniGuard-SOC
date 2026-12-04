"""Unit and integration tests for multi-flow DDoS, port-scan, and host-sweep correlation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, Raw, TCP, UDP

from app.models.database import (
    AnalysisJob,
    IncidentCorrelation,
    TrafficFlow,
    init_db,
)
from app.services.correlation_service import correlate_job_flows
from app.services.threat_service import classify_threat_and_severity
from config.settings import AppConfig
from traffic_analysis.flow_extractor import extract_flows_from_packets


class TestMultiFlowCorrelation(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.cfg = AppConfig(
            base_dir=root,
            database_url=f"sqlite:///{(root / 'corr_test.db').as_posix()}",
            corr_window_seconds=60.0,
            corr_ddos_min_flows=5,
            corr_ddos_min_packets=150,
            corr_port_scan_min_ports=8,
            corr_host_scan_min_hosts=5,
        )
        self.engine, self.SessionLocal = init_db(self.cfg.database_url)

    def tearDown(self):
        self.engine.dispose()
        self.tmpdir.cleanup()

    def _make_job(self, session) -> AnalysisJob:
        job = AnalysisJob(
            job_uid="job_corr_001",
            filename="corr.pcap",
            file_hash="c" * 64,
            file_size_bytes=1024,
            status="completed",
        )
        session.add(job)
        session.flush()
        return job

    def test_distributed_ddos_multi_flow_correlation(self):
        with self.SessionLocal() as session:
            job = self._make_job(session)
            flows = []
            for i in range(6):
                f = TrafficFlow(
                    job_id=job.id,
                    flow_id=f"flow_{i+1:06d}",
                    src_ip=f"198.51.100.{i+1}",
                    dst_ip="10.0.0.50",
                    src_port=40000 + i,
                    dst_port=443,
                    ip_version=4,
                    protocol=6,
                    packet_count=35,
                    total_bytes=2100,
                    duration=1.0,
                    tcp_syn_count=35,
                    tcp_ack_count=0,
                    first_seen=1700000005.0 + i,
                    last_seen=1700000006.0 + i,
                    prediction_label="benign",
                    is_suspicious=False,
                )
                session.add(f)
                flows.append(f)
            session.flush()

            res = correlate_job_flows(session, job.id, flows, self.cfg)
            self.assertGreaterEqual(res["correlations_created"], 1)
            corrs = (
                session.query(IncidentCorrelation)
                .filter(IncidentCorrelation.correlation_type == "DDoS Multi-Flow")
                .all()
            )
            self.assertEqual(len(corrs), 1)
            self.assertEqual(corrs[0].severity, "Critical")
            self.assertEqual(corrs[0].flow_count, 6)

    def test_port_scan_multi_flow_correlation(self):
        with self.SessionLocal() as session:
            job = self._make_job(session)
            flows = []
            for port in range(20, 30):
                f = TrafficFlow(
                    job_id=job.id,
                    flow_id=f"flow_ps_{port}",
                    src_ip="203.0.113.10",
                    dst_ip="10.0.0.10",
                    src_port=51000,
                    dst_port=port,
                    ip_version=4,
                    protocol=6,
                    packet_count=1,
                    total_bytes=60,
                    duration=0.0,
                    tcp_syn_count=1,
                    tcp_ack_count=0,
                    first_seen=1700000100.0,
                    last_seen=1700000100.0,
                    prediction_label="port_scan",
                    is_suspicious=True,
                )
                session.add(f)
                flows.append(f)
            session.flush()

            res = correlate_job_flows(session, job.id, flows, self.cfg)
            self.assertGreaterEqual(res["correlations_created"], 1)
            corrs = (
                session.query(IncidentCorrelation)
                .filter(IncidentCorrelation.correlation_type == "Port Scan Multi-Flow")
                .all()
            )
            self.assertEqual(len(corrs), 1)
            self.assertEqual(corrs[0].distinct_ports, 10)

    def test_host_sweep_multi_flow_correlation(self):
        with self.SessionLocal() as session:
            job = self._make_job(session)
            flows = []
            for host_idx in range(1, 7):
                f = TrafficFlow(
                    job_id=job.id,
                    flow_id=f"flow_hs_{host_idx}",
                    src_ip="203.0.113.99",
                    dst_ip=f"10.0.0.{host_idx}",
                    src_port=52000 + host_idx,
                    dst_port=22,
                    ip_version=4,
                    protocol=6,
                    packet_count=1,
                    total_bytes=60,
                    duration=0.0,
                    tcp_syn_count=1,
                    tcp_ack_count=0,
                    first_seen=1700000200.0,
                    last_seen=1700000200.0,
                    prediction_label="port_scan",
                    is_suspicious=True,
                )
                session.add(f)
                flows.append(f)
            session.flush()

            res = correlate_job_flows(session, job.id, flows, self.cfg)
            self.assertGreaterEqual(res["correlations_created"], 1)
            corrs = (
                session.query(IncidentCorrelation)
                .filter(IncidentCorrelation.correlation_type == "Host Sweep Multi-Flow")
                .all()
            )
            self.assertEqual(len(corrs), 1)
            self.assertEqual(corrs[0].distinct_hosts, 6)

    def test_benign_below_threshold_creates_no_correlation(self):
        with self.SessionLocal() as session:
            job = self._make_job(session)
            flows = [
                TrafficFlow(
                    job_id=job.id,
                    flow_id="flow_ok_1",
                    src_ip="192.168.1.10",
                    dst_ip="93.184.216.34",
                    src_port=50000,
                    dst_port=443,
                    ip_version=4,
                    protocol=6,
                    packet_count=12,
                    total_bytes=4800,
                    duration=1.2,
                    tcp_syn_count=1,
                    tcp_ack_count=11,
                    first_seen=1700000300.0,
                    last_seen=1700000301.2,
                    prediction_label="benign",
                    is_suspicious=False,
                )
            ]
            session.add_all(flows)
            session.flush()
            res = correlate_job_flows(session, job.id, flows, self.cfg)
            self.assertEqual(res["correlations_created"], 0)

    def test_beaconing_and_exfiltration_multi_flow_correlation(self):
        with self.SessionLocal() as session:
            job = self._make_job(session)
            flows = []
            # 5 periodic flows 10s apart -> Beaconing Multi-Flow
            for i in range(5):
                f = TrafficFlow(
                    job_id=job.id,
                    flow_id=f"flow_bcn_{i}",
                    src_ip="10.0.0.25",
                    dst_ip="198.51.100.77",
                    src_port=45000 + i,
                    dst_port=443,
                    ip_version=4,
                    protocol=6,
                    packet_count=6,
                    total_bytes=720,
                    duration=0.4,
                    first_seen=1700000000.0 + i * 10.0,
                    last_seen=1700000000.4 + i * 10.0,
                    prediction_label="benign",
                    is_suspicious=False,
                )
                flows.append(f)

            # 3 sustained outbound flows totaling 300,000 bytes -> Data Exfiltration Multi-Flow
            for i in range(3):
                f = TrafficFlow(
                    job_id=job.id,
                    flow_id=f"flow_exf_{i}",
                    src_ip="10.0.0.30",
                    dst_ip="203.0.113.200",
                    src_port=46000 + i,
                    dst_port=8443,
                    ip_version=4,
                    protocol=6,
                    packet_count=100,
                    total_bytes=100_000,
                    duration=3.0,
                    first_seen=1700000500.0 + i * 5.0,
                    last_seen=1700000503.0 + i * 5.0,
                    prediction_label="benign",
                    is_suspicious=False,
                )
                flows.append(f)

            session.add_all(flows)
            session.flush()
            res = correlate_job_flows(session, job.id, flows, self.cfg)
            self.assertGreaterEqual(res["correlations_created"], 2)

            types = {
                c.correlation_type
                for c in session.query(IncidentCorrelation).all()
            }
            self.assertIn("Beaconing Multi-Flow", types)
            self.assertIn("Data Exfiltration Multi-Flow", types)

    def test_dns_entropy_and_tls_client_hello_metadata_extraction(self):
        # 1. High-entropy long DNS query (DGA / tunnelling indicator)
        dns_pkt = (
            IP(src="10.0.0.5", dst="8.8.8.8")
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="xk9q2m7z4p8w1v3n6b5c8r2t9y4h7j.bad-domain.example"))
        )
        dns_pkt.time = 1700000000.0

        # 2. Minimal valid TLS 1.0 ClientHello with SNI="legacy.example.com"
        sni_host = b"legacy.example.com"
        sni_ext_data = (
            (len(sni_host) + 3).to_bytes(2, "big")
            + b"\x00"
            + len(sni_host).to_bytes(2, "big")
            + sni_host
        )
        sni_ext = b"\x00\x00" + len(sni_ext_data).to_bytes(2, "big") + sni_ext_data
        extensions = sni_ext
        body = (
            b"\x03\x01"  # TLS 1.0
            + (b"\x11" * 32)  # random
            + b"\x00"  # session_id len
            + b"\x00\x02\x00\x2f"  # 1 cipher
            + b"\x01\x00"  # 1 compression method
            + len(extensions).to_bytes(2, "big")
            + extensions
        )
        handshake = b"\x01" + len(body).to_bytes(3, "big") + body
        tls_record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake

        tls_pkt = (
            IP(src="10.0.0.5", dst="93.184.216.34")
            / TCP(sport=54000, dport=443, flags="PA")
            / Raw(load=tls_record)
        )
        tls_pkt.time = 1700000001.0

        extracted = extract_flows_from_packets([dns_pkt, tls_pkt])
        self.assertEqual(len(extracted["flows"]), 2)

        dns_flow = extracted["flows"][0]
        self.assertEqual(dns_flow["dns_query_count"], 1)
        self.assertGreater(dns_flow["dns_max_entropy"], 3.5)
        cat_dns, _, _ = classify_threat_and_severity(
            {"effective_prediction": "benign", "anomaly_detected": False, "features": {}},
            flow_metadata=dns_flow,
        )
        self.assertEqual(cat_dns, "Suspicious DNS / Tunnelling Indicator")

        tls_flow = extracted["flows"][1]
        self.assertIn("TLS 1.0", tls_flow["tls_versions"])
        self.assertIn("legacy.example.com", tls_flow["tls_sni"])
        self.assertEqual(len(tls_flow["tls_ja3_hashes"]), 1)
        cat_tls, _, _ = classify_threat_and_severity(
            {"effective_prediction": "benign", "anomaly_detected": False, "features": {}},
            flow_metadata=tls_flow,
        )
        self.assertEqual(cat_tls, "Encrypted Session Metadata Indicator")


if __name__ == "__main__":
    unittest.main(verbosity=2)
