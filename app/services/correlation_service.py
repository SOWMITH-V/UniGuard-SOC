"""Multi-flow correlation engine for distributed DDoS and reconnaissance."""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.database import (
    ActivityLog,
    IncidentCorrelation,
    SecurityAlert,
    ThreatEvent,
    TrafficFlow,
)
from app.services.threat_service import (
    build_canonical_event_payload,
    compute_canonical_event_hash,
)
from config.settings import AppConfig


def _create_correlated_event_and_alert(
    session: Session,
    job_id: int,
    anchor_flow: TrafficFlow,
    category: str,
    severity: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int | None,
    protocol: int,
    evidence: list[str],
    related_flow_ids: list[str],
) -> ThreatEvent:
    """Persist a ThreatEvent and deduplicated SecurityAlert for a correlated incident."""
    detected_at = datetime.now(timezone.utc)
    event_uid = f"evt_{uuid.uuid4().hex[:16]}"
    payload = build_canonical_event_payload(
        event_uid=event_uid,
        threat_category=category,
        severity=severity,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        evidence=evidence,
        detected_at_iso=detected_at.isoformat(),
    )
    canonical_hash = compute_canonical_event_hash(payload)

    threat_event = ThreatEvent(
        event_uid=event_uid,
        job_id=job_id,
        flow_db_id=anchor_flow.id,
        threat_category=category,
        severity=severity,
        confidence=None,
        anomaly_score=None,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        evidence_json=json.dumps(evidence),
        canonical_hash=canonical_hash,
        detected_at=detected_at,
    )
    session.add(threat_event)
    session.flush()

    dedup_key = f"CORR:{category}:{src_ip}:{dst_ip}:{dst_port}:{protocol}"
    existing = (
        session.query(SecurityAlert)
        .filter(
            SecurityAlert.dedup_key == dedup_key,
            SecurityAlert.status.in_(["open", "investigating"]),
        )
        .first()
    )
    if existing is not None:
        existing.occurrence_count += 1
        existing.last_seen_at = detected_at
    else:
        session.add(
            SecurityAlert(
                alert_uid=f"alt_{uuid.uuid4().hex[:16]}",
                threat_event_id=threat_event.id,
                title=f"Correlated {category} ({len(related_flow_ids)} flows)",
                description=(
                    f"Multi-flow correlation across {len(related_flow_ids)} directional flows "
                    f"({src_ip} -> {dst_ip}). Evidence: {'; '.join(evidence)}"
                ),
                severity=severity,
                threat_category=category,
                status="open",
                occurrence_count=1,
                dedup_key=dedup_key,
                first_seen_at=detected_at,
                last_seen_at=detected_at,
            )
        )
    return threat_event


def correlate_job_flows(
    session: Session,
    job_id: int,
    flows: list[TrafficFlow],
    config: AppConfig,
) -> dict[str, Any]:
    """
    Correlate directional flows in time windows to detect distributed DDoS,
    port scans, and host sweeps that single-flow analysis may miss.
    """
    if not flows:
        return {"correlations_created": 0, "correlations": []}

    window = max(1.0, float(config.corr_window_seconds))
    created: list[IncidentCorrelation] = []
    correlated_events: list[ThreatEvent] = []

    # 1. DDoS Multi-Flow Correlation: group by (dst_ip, time_bucket)
    ddos_buckets: dict[tuple[str, int], list[TrafficFlow]] = defaultdict(list)
    for f in flows:
        bucket = int(f.first_seen // window)
        ddos_buckets[(f.dst_ip, bucket)].append(f)

    for (dst_ip, _bucket), group in ddos_buckets.items():
        if len(group) < config.corr_ddos_min_flows:
            continue
        total_pkts = sum(f.packet_count for f in group)
        total_bytes = sum(f.total_bytes for f in group)
        syn_sum = sum(f.tcp_syn_count for f in group)
        ack_sum = sum(f.tcp_ack_count for f in group)
        udp_pkts = sum(f.packet_count for f in group if f.protocol == 17)
        unique_srcs = sorted({f.src_ip for f in group})

        is_syn_flood = syn_sum >= 50 and ack_sum <= syn_sum * 0.2
        is_udp_flood = udp_pkts >= config.corr_ddos_min_packets
        is_high_vol = total_pkts >= config.corr_ddos_min_packets

        if not (is_syn_flood or is_udp_flood or is_high_vol):
            continue

        severity = "Critical" if (len(unique_srcs) >= 3 or total_pkts >= 500) else "High"
        evidence = [
            f"{len(group)} directional flows converged on {dst_ip} within {window:.0f}s window.",
            f"Source concentration: {len(unique_srcs)} unique source IP(s).",
            f"Aggregate volume: {total_pkts} packets, {total_bytes} bytes (SYN={syn_sum}, UDP={udp_pkts}).",
        ]
        related_ids = [f.flow_id for f in group]
        corr = IncidentCorrelation(
            correlation_uid=f"corr_{uuid.uuid4().hex[:14]}",
            job_id=job_id,
            correlation_type="DDoS Multi-Flow",
            severity=severity,
            src_ip=unique_srcs[0] if len(unique_srcs) == 1 else f"{len(unique_srcs)} sources",
            dst_ip=dst_ip,
            flow_count=len(group),
            distinct_ports=len({f.dst_port for f in group if f.dst_port is not None}),
            distinct_hosts=1,
            total_packets=total_pkts,
            total_bytes=total_bytes,
            window_start=min(f.first_seen for f in group),
            window_end=max(f.last_seen for f in group),
            related_flow_ids_json=json.dumps(related_ids),
            evidence_json=json.dumps(evidence),
        )
        session.add(corr)
        created.append(corr)
        evt = _create_correlated_event_and_alert(
            session=session,
            job_id=job_id,
            anchor_flow=group[0],
            category="DDoS",
            severity=severity,
            src_ip=corr.src_ip or group[0].src_ip,
            dst_ip=dst_ip,
            dst_port=group[0].dst_port,
            protocol=group[0].protocol,
            evidence=evidence,
            related_flow_ids=related_ids,
        )
        correlated_events.append(evt)

    # 2. Port Scan Correlation: group by (src_ip, dst_ip, time_bucket)
    port_scan_buckets: dict[tuple[str, str, int], list[TrafficFlow]] = defaultdict(list)
    for f in flows:
        if f.dst_port is not None:
            bucket = int(f.first_seen // window)
            port_scan_buckets[(f.src_ip, f.dst_ip, bucket)].append(f)

    for (src_ip, dst_ip, _bucket), group in port_scan_buckets.items():
        distinct_ports = sorted({f.dst_port for f in group if f.dst_port is not None})
        if len(distinct_ports) < config.corr_port_scan_min_ports:
            continue

        total_pkts = sum(f.packet_count for f in group)
        total_bytes = sum(f.total_bytes for f in group)
        syn_sum = sum(f.tcp_syn_count for f in group)
        severity = "High" if len(distinct_ports) >= config.corr_port_scan_min_ports * 2 else "Medium"
        evidence = [
            f"Source {src_ip} probed {len(distinct_ports)} distinct destination ports on {dst_ip} within {window:.0f}s.",
            f"Sample ports: {distinct_ports[:10]}.",
            f"Total packets={total_pkts}, SYN flags={syn_sum}.",
        ]
        related_ids = [f.flow_id for f in group]
        corr = IncidentCorrelation(
            correlation_uid=f"corr_{uuid.uuid4().hex[:14]}",
            job_id=job_id,
            correlation_type="Port Scan Multi-Flow",
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            flow_count=len(group),
            distinct_ports=len(distinct_ports),
            distinct_hosts=1,
            total_packets=total_pkts,
            total_bytes=total_bytes,
            window_start=min(f.first_seen for f in group),
            window_end=max(f.last_seen for f in group),
            related_flow_ids_json=json.dumps(related_ids),
            evidence_json=json.dumps(evidence),
        )
        session.add(corr)
        created.append(corr)
        evt = _create_correlated_event_and_alert(
            session=session,
            job_id=job_id,
            anchor_flow=group[0],
            category="Port Scan",
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=None,
            protocol=group[0].protocol,
            evidence=evidence,
            related_flow_ids=related_ids,
        )
        correlated_events.append(evt)

    # 3. Host Sweep Correlation: group by (src_ip, dst_port, time_bucket)
    host_sweep_buckets: dict[tuple[str, int | None, int], list[TrafficFlow]] = defaultdict(list)
    for f in flows:
        bucket = int(f.first_seen // window)
        host_sweep_buckets[(f.src_ip, f.dst_port, bucket)].append(f)

    for (src_ip, dst_port, _bucket), group in host_sweep_buckets.items():
        distinct_hosts = sorted({f.dst_ip for f in group})
        if len(distinct_hosts) < config.corr_host_scan_min_hosts:
            continue

        total_pkts = sum(f.packet_count for f in group)
        total_bytes = sum(f.total_bytes for f in group)
        evidence = [
            f"Source {src_ip} contacted {len(distinct_hosts)} distinct destination hosts (port={dst_port}) within {window:.0f}s.",
            f"Target hosts sample: {distinct_hosts[:8]}.",
        ]
        related_ids = [f.flow_id for f in group]
        corr = IncidentCorrelation(
            correlation_uid=f"corr_{uuid.uuid4().hex[:14]}",
            job_id=job_id,
            correlation_type="Host Sweep Multi-Flow",
            severity="Medium",
            src_ip=src_ip,
            dst_ip=f"{len(distinct_hosts)} hosts",
            flow_count=len(group),
            distinct_ports=1 if dst_port is not None else 0,
            distinct_hosts=len(distinct_hosts),
            total_packets=total_pkts,
            total_bytes=total_bytes,
            window_start=min(f.first_seen for f in group),
            window_end=max(f.last_seen for f in group),
            related_flow_ids_json=json.dumps(related_ids),
            evidence_json=json.dumps(evidence),
        )
        session.add(corr)
        created.append(corr)
        evt = _create_correlated_event_and_alert(
            session=session,
            job_id=job_id,
            anchor_flow=group[0],
            category="Port Scan",
            severity="Medium",
            src_ip=src_ip,
            dst_ip=group[0].dst_ip,
            dst_port=dst_port,
            protocol=group[0].protocol,
            evidence=evidence,
            related_flow_ids=related_ids,
        )
        correlated_events.append(evt)

    # 4. Botnet C2 Beaconing Multi-Flow Correlation: repeated periodic flows to same (src_ip, dst_ip, dst_port)
    beacon_groups: dict[tuple[str, str, int | None], list[TrafficFlow]] = defaultdict(list)
    for f in flows:
        beacon_groups[(f.src_ip, f.dst_ip, f.dst_port)].append(f)

    for (src_ip, dst_ip, dst_port), group in beacon_groups.items():
        if len(group) < 4:
            continue
        ordered = sorted(group, key=lambda item: item.first_seen)
        intervals = [
            ordered[i].first_seen - ordered[i - 1].first_seen
            for i in range(1, len(ordered))
            if ordered[i].first_seen >= ordered[i - 1].first_seen
        ]
        if len(intervals) < 3:
            continue
        mean_int = sum(intervals) / len(intervals)
        if mean_int < 0.5:
            continue
        var = sum((x - mean_int) ** 2 for x in intervals) / len(intervals)
        cv = (var ** 0.5) / mean_int
        if cv > 0.15:
            continue

        total_pkts = sum(f.packet_count for f in ordered)
        total_bytes = sum(f.total_bytes for f in ordered)
        evidence = [
            f"Repeated periodic directional flows ({len(ordered)} sessions) from {src_ip} to {dst_ip}:{dst_port}.",
            f"Inter-flow interval mean={mean_int:.2f}s, coefficient of variation={cv:.4f}.",
        ]
        related_ids = [f.flow_id for f in ordered]
        corr = IncidentCorrelation(
            correlation_uid=f"corr_{uuid.uuid4().hex[:14]}",
            job_id=job_id,
            correlation_type="Beaconing Multi-Flow",
            severity="High",
            src_ip=src_ip,
            dst_ip=dst_ip,
            flow_count=len(ordered),
            distinct_ports=1 if dst_port is not None else 0,
            distinct_hosts=1,
            total_packets=total_pkts,
            total_bytes=total_bytes,
            window_start=ordered[0].first_seen,
            window_end=ordered[-1].last_seen,
            related_flow_ids_json=json.dumps(related_ids),
            evidence_json=json.dumps(evidence),
        )
        session.add(corr)
        created.append(corr)
        evt = _create_correlated_event_and_alert(
            session=session,
            job_id=job_id,
            anchor_flow=ordered[0],
            category="C2 Beaconing Indicator",
            severity="High",
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=ordered[0].protocol,
            evidence=evidence,
            related_flow_ids=related_ids,
        )
        correlated_events.append(evt)

    # 5. Data Exfiltration Multi-Flow Correlation: sustained outbound volume per (src_ip, dst_ip)
    exfil_groups: dict[tuple[str, str], list[TrafficFlow]] = defaultdict(list)
    for f in flows:
        exfil_groups[(f.src_ip, f.dst_ip)].append(f)

    for (src_ip, dst_ip), group in exfil_groups.items():
        total_bytes = sum(f.total_bytes for f in group)
        total_pkts = sum(f.packet_count for f in group)
        total_dur = sum(f.duration for f in group)
        if not (total_bytes >= 250_000 or (len(group) >= 3 and total_bytes >= 100_000 and total_dur >= 5.0)):
            continue

        severity = "Critical" if total_bytes >= 1_000_000 else "High"
        evidence = [
            f"Sustained outbound volume ({total_bytes} bytes across {len(group)} directional flows) from {src_ip} to {dst_ip}.",
            f"Aggregate duration={total_dur:.2f}s, packets={total_pkts} (suspicious transfer indicator, not confirmed theft).",
        ]
        related_ids = [f.flow_id for f in group]
        corr = IncidentCorrelation(
            correlation_uid=f"corr_{uuid.uuid4().hex[:14]}",
            job_id=job_id,
            correlation_type="Data Exfiltration Multi-Flow",
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            flow_count=len(group),
            distinct_ports=len({f.dst_port for f in group if f.dst_port is not None}),
            distinct_hosts=1,
            total_packets=total_pkts,
            total_bytes=total_bytes,
            window_start=min(f.first_seen for f in group),
            window_end=max(f.last_seen for f in group),
            related_flow_ids_json=json.dumps(related_ids),
            evidence_json=json.dumps(evidence),
        )
        session.add(corr)
        created.append(corr)
        evt = _create_correlated_event_and_alert(
            session=session,
            job_id=job_id,
            anchor_flow=group[0],
            category="Data Exfiltration Indicator",
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=group[0].dst_port,
            protocol=group[0].protocol,
            evidence=evidence,
            related_flow_ids=related_ids,
        )
        correlated_events.append(evt)

    if created:
        session.add(
            ActivityLog(
                level="WARNING",
                module="correlation_service",
                action="multi_flow_correlated",
                details=f"Job {job_id}: generated {len(created)} multi-flow correlations.",
            )
        )
    session.commit()

    return {
        "correlations_created": len(created),
        "correlated_event_ids": [e.id for e in correlated_events],
    }
