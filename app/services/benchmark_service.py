"""Reproducible offline throughput, latency, and memory benchmarking service."""

from __future__ import annotations

import json
import os
import platform
import tempfile
import time
import tracemalloc
import uuid
from pathlib import Path
from typing import Any

from scapy.all import IP, TCP, UDP, wrpcap
from sqlalchemy.orm import Session

from app.models.database import ActivityLog, PerformanceBenchmark
from app.services.ingestion_service import ensure_detector_available
from app.services.threat_service import classify_threat_and_severity
from config.settings import AppConfig
from machine_learning.feature_extractor import extract_feature_rows
from traffic_analysis.flow_extractor import extract_flows_from_pcap


BENCHMARK_SIZES: dict[str, int] = {
    "small": 100,
    "medium": 500,
    "large": 1500,
}


def _generate_benchmark_pcap(dest_path: Path, packet_count: int) -> None:
    """Create a temporary multi-flow unidirectional PCAP for controlled benchmarking."""
    packets = []
    base_ts = 1700005000.0
    for i in range(packet_count):
        flow_idx = i % 10
        if flow_idx % 2 == 0:
            pkt = IP(src=f"10.10.0.{flow_idx + 1}", dst="10.20.0.5") / TCP(
                sport=40000 + flow_idx, dport=443, flags="PA"
            )
        else:
            pkt = IP(src=f"10.10.0.{flow_idx + 1}", dst="10.20.0.5") / UDP(
                sport=50000 + flow_idx, dport=53
            )
        pkt.time = base_ts + i * 0.001
        packets.append(pkt)
    wrpcap(str(dest_path), packets)


def run_offline_benchmark(
    session: Session,
    config: AppConfig,
    size: str = "small",
) -> PerformanceBenchmark:
    """
    Execute a reproducible offline benchmark measuring PPS, FPS, Mbps,
    stage latencies, and peak Python memory allocation.
    """
    norm_size = size.strip().lower()
    if norm_size not in BENCHMARK_SIZES:
        raise ValueError(
            f"Unsupported benchmark size '{size}'. Choose from {list(BENCHMARK_SIZES)}."
        )

    packet_target = BENCHMARK_SIZES[norm_size]
    detector = ensure_detector_available(session, config)

    with tempfile.TemporaryDirectory() as tmpdir:
        pcap_path = Path(tmpdir) / f"bench_{norm_size}.pcap"
        _generate_benchmark_pcap(pcap_path, packet_target)

        tracemalloc.start()
        t_start = time.perf_counter()

        t_flow_0 = time.perf_counter()
        extracted = extract_flows_from_pcap(
            pcap_path, inactivity_timeout=config.inactivity_timeout
        )
        t_flow = time.perf_counter() - t_flow_0

        flows = extracted["flows"]
        stats = extracted["statistics"]

        t_feat_0 = time.perf_counter()
        _ = extract_feature_rows(flows)
        t_feat = time.perf_counter() - t_feat_0

        t_ml_0 = time.perf_counter()
        predictions = detector.predict_flows(flows)
        t_ml = time.perf_counter() - t_ml_0

        t_alert_0 = time.perf_counter()
        for pred in predictions:
            classify_threat_and_severity(pred)
        t_alert = time.perf_counter() - t_alert_0

        total_elapsed = max(1e-6, time.perf_counter() - t_start)
        _curr_mem, peak_mem_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    total_bytes = sum(int(f.get("total_bytes") or 0) for f in flows)
    pkt_cnt = int(stats["total_packets"])
    flow_cnt = len(flows)

    pps = pkt_cnt / total_elapsed
    fps = flow_cnt / total_elapsed
    mbps = (total_bytes * 8.0) / (total_elapsed * 1_000_000.0)
    peak_mb = peak_mem_bytes / (1024.0 * 1024.0)

    env_info: dict[str, Any] = {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "model_version": detector.model_version,
        "dataset_note": f"Controlled {norm_size} unidirectional benchmark ({pkt_cnt} packets)",
    }

    row = PerformanceBenchmark(
        benchmark_uid=f"bmk_{uuid.uuid4().hex[:14]}",
        mode="offline_pcap",
        capture_label=norm_size,
        packet_count=pkt_cnt,
        flow_count=flow_cnt,
        total_bytes=total_bytes,
        total_time_seconds=round(total_elapsed, 6),
        flow_extraction_seconds=round(t_flow, 6),
        feature_extraction_seconds=round(t_feat, 6),
        ml_inference_seconds=round(t_ml, 6),
        alert_generation_seconds=round(t_alert, 6),
        packets_per_second=round(pps, 2),
        flows_per_second=round(fps, 2),
        throughput_mbps=round(mbps, 4),
        peak_memory_mb=round(peak_mb, 4),
        environment_json=json.dumps(env_info),
    )
    session.add(row)
    session.add(
        ActivityLog(
            level="INFO",
            module="benchmark_service",
            action="benchmark_executed",
            details=(
                f"Offline {norm_size} benchmark: {pps:.1f} pps, "
                f"{fps:.1f} flows/s, peak_mem={peak_mb:.2f} MB."
            ),
        )
    )
    session.commit()
    return row
