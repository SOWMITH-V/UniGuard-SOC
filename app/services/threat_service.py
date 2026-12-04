"""Evidence-based threat classification, canonical hashing, and alert generation."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.database import (
    ActivityLog,
    SecurityAlert,
    ThreatEvent,
    TrafficFlow,
)


VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
VALID_ALERT_STATUSES = ("open", "investigating", "resolved", "false_positive")


def recommended_steps_for_category(category: str) -> list[str]:
    """Return concrete, passive-monitoring investigation steps for a threat category."""
    steps_map = {
        "DDoS": [
            "Verify target service health and upstream router/firewall interface counters.",
            "Correlate converged source IPs against known authorized load tests or CDN edges.",
            "Escalate to network operations for upstream rate-limiting if impact is confirmed.",
        ],
        "Port Scan": [
            "Check whether the source IP belongs to an authorized vulnerability scanner.",
            "Inspect host firewall drop logs on the targeted destination IP and ports.",
        ],
        "Suspicious DNS / Tunnelling Indicator": [
            "Inspect queried domain names in Flow Explorer for DGA-like randomness or long encoded subdomains.",
            "Check local DNS resolver logs for repeated NXDOMAIN responses or TXT/NULL record spikes.",
        ],
        "Encrypted Session Metadata Indicator": [
            "Review TLS ClientHello version, SNI, and JA3 hash in Flow Explorer.",
            "Verify whether deprecated TLS (1.0/1.1) or missing SNI corresponds to legacy internal tooling.",
        ],
        "C2 Beaconing Indicator": [
            "Inspect periodic inter-arrival times and repeated destination IP/port in Flow Explorer.",
            "Check endpoint process/EDR telemetry on the source host for scheduled outbound connections.",
        ],
        "Data Exfiltration Indicator": [
            "Verify outbound transfer volume and destination IP ownership (cloud storage vs unknown external host).",
            "Correlate with host DLP or user activity logs before confirming unauthorized exfiltration.",
        ],
    }
    return steps_map.get(
        category,
        [
            "Inspect directional flow features and ML explanations in Flow Explorer.",
            "Correlate with host/firewall logs to confirm or mark as false_positive.",
        ],
    )


def build_canonical_event_payload(
    event_uid: str,
    threat_category: str,
    severity: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int | None,
    protocol: int,
    evidence: list[str],
    detected_at_iso: str,
) -> dict[str, Any]:
    """Build deterministic canonical representation for SHA-256 hashing."""
    return {
        "event_uid": event_uid,
        "threat_category": threat_category,
        "severity": severity,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "evidence": evidence,
        "detected_at": detected_at_iso,
    }


def compute_canonical_event_hash(payload: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of a canonical security-event dictionary."""
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def classify_threat_and_severity(
    prediction: dict[str, Any],
    flow_metadata: dict[str, Any] | None = None,
) -> tuple[str | None, str | None, list[str]]:
    """
    Determine supported threat category and severity from ML + observable features.

    Returns (None, None, []) if traffic is benign with no supporting anomaly evidence.
    """
    features = prediction.get("features", {})
    meta = flow_metadata or {}
    eff_label = str(prediction.get("effective_prediction", "benign")).lower()
    confidence = prediction.get("confidence")
    anomaly_detected = bool(prediction.get("anomaly_detected", False))
    explanations = list(prediction.get("explanations", []))

    dns_entropy = float(meta.get("dns_max_entropy") or 0.0)
    dns_len = int(meta.get("dns_max_domain_length") or 0)
    dns_depth = int(meta.get("dns_max_subdomain_depth") or 0)
    dns_qcount = int(meta.get("dns_query_count") or 0)
    tls_versions = meta.get("tls_versions") or []
    tls_sni = meta.get("tls_sni") or []
    tls_ja3 = meta.get("tls_ja3_hashes") or []

    has_dns_indicator = (
        dns_entropy >= 3.5 and (dns_len >= 28 or dns_depth >= 4 or dns_qcount >= 15)
    )
    has_deprecated_tls = any(
        v in ("SSL 3.0", "TLS 1.0", "TLS 1.1") for v in tls_versions
    )
    has_tls_no_sni = bool(tls_ja3) and not tls_sni

    if (
        eff_label == "benign"
        and not anomaly_detected
        and not has_dns_indicator
        and not has_deprecated_tls
    ):
        return None, None, []

    pkt_rate = features.get("packet_rate") or 0.0
    byte_rate = features.get("byte_rate") or 0.0
    pkt_count = features.get("packet_count") or 0
    total_bytes = features.get("total_bytes") or 0
    pkt_mean = features.get("packet_size_mean") or 0.0
    syn_count = features.get("tcp_syn_count") or 0
    ack_count = features.get("tcp_ack_count") or 0
    iat_mean = features.get("iat_mean")
    iat_std = features.get("iat_std")
    dst_port = features.get("dst_port")

    category = "Unknown Anomaly"
    severity = "Medium"

    if eff_label == "ddos" or (
        pkt_rate >= 100.0 and syn_count >= 20 and ack_count == 0
    ):
        category = "DDoS"
        severity = (
            "Critical"
            if (pkt_rate >= 250.0 or (confidence is not None and confidence >= 0.85))
            else "High"
        )
    elif eff_label == "port_scan" or (
        pkt_count <= 3 and syn_count >= 1 and ack_count == 0 and anomaly_detected
    ):
        category = "Port Scan"
        severity = "Medium" if (confidence is None or confidence < 0.85) else "High"
    elif has_dns_indicator or (dst_port == 53 and (total_bytes >= 2_000 or pkt_mean >= 200.0)):
        category = "Suspicious DNS / Tunnelling Indicator"
        severity = "High" if (total_bytes >= 10_000 or (dns_entropy >= 3.8 and dns_len >= 40)) else "Medium"
        if has_dns_indicator:
            explanations.append(
                f"DNS metadata indicator: max_entropy={dns_entropy:.2f}, max_len={dns_len}, "
                f"subdomain_depth={dns_depth} (entropy alone does not confirm DGA/tunnelling)."
            )
    elif has_deprecated_tls or (has_tls_no_sni and anomaly_detected):
        category = "Encrypted Session Metadata Indicator"
        severity = "Medium"
        explanations.append(
            f"Observable TLS ClientHello metadata without payload decryption: "
            f"versions={tls_versions}, sni={tls_sni or 'absent'}, ja3={tls_ja3}."
        )
    elif (
        iat_mean is not None
        and iat_std is not None
        and iat_mean >= 0.2
        and (iat_std / iat_mean) < 0.08
        and pkt_count >= 5
    ):
        category = "C2 Beaconing Indicator"
        severity = "High"
    elif eff_label == "data_exfiltration" or (
        total_bytes >= 100_000 and byte_rate >= 50_000.0
    ):
        category = "Data Exfiltration Indicator"
        severity = "Critical" if total_bytes >= 500_000 else "High"
    elif anomaly_detected:
        category = "Unknown Anomaly"
        severity = "Low" if (confidence is not None and confidence >= 0.7) else "Medium"

    return category, severity, explanations


def generate_events_and_alerts(
    session: Session,
    job_id: int,
    flow_records_and_predictions: list[tuple[TrafficFlow, dict[str, Any]]],
) -> dict[str, Any]:
    """
    Create ThreatEvent and deduplicated SecurityAlert records for suspicious flows.
    """
    created_events: list[ThreatEvent] = []
    created_alerts: list[SecurityAlert] = []
    deduplicated_count = 0

    for flow_row, prediction in flow_records_and_predictions:
        flow_meta = json.loads(getattr(flow_row, "metadata_json", "{}") or "{}")
        category, severity, evidence = classify_threat_and_severity(
            prediction, flow_metadata=flow_meta
        )
        if category is None or severity is None:
            continue

        detected_at = datetime.now(timezone.utc)
        event_uid = f"evt_{uuid.uuid4().hex[:16]}"
        canonical_payload = build_canonical_event_payload(
            event_uid=event_uid,
            threat_category=category,
            severity=severity,
            src_ip=flow_row.src_ip,
            dst_ip=flow_row.dst_ip,
            dst_port=flow_row.dst_port,
            protocol=flow_row.protocol,
            evidence=evidence,
            detected_at_iso=detected_at.isoformat(),
        )
        canonical_hash = compute_canonical_event_hash(canonical_payload)

        threat_event = ThreatEvent(
            event_uid=event_uid,
            job_id=job_id,
            flow_db_id=flow_row.id,
            threat_category=category,
            severity=severity,
            confidence=prediction.get("confidence"),
            anomaly_score=prediction.get("anomaly_score"),
            src_ip=flow_row.src_ip,
            dst_ip=flow_row.dst_ip,
            dst_port=flow_row.dst_port,
            protocol=flow_row.protocol,
            evidence_json=json.dumps(evidence),
            canonical_hash=canonical_hash,
            detected_at=detected_at,
        )
        session.add(threat_event)
        session.flush()
        created_events.append(threat_event)

        dedup_key = (
            f"{category}:{flow_row.src_ip}:{flow_row.dst_ip}:"
            f"{flow_row.dst_port}:{flow_row.protocol}"
        )
        existing_alert = (
            session.query(SecurityAlert)
            .filter(
                SecurityAlert.dedup_key == dedup_key,
                SecurityAlert.status.in_(["open", "investigating"]),
            )
            .order_by(SecurityAlert.last_seen_at.desc())
            .first()
        )

        if existing_alert is not None:
            existing_alert.occurrence_count += 1
            existing_alert.last_seen_at = detected_at
            rel_ids = json.loads(existing_alert.related_flow_ids_json or "[]")
            if flow_row.flow_id not in rel_ids and len(rel_ids) < 50:
                rel_ids.append(flow_row.flow_id)
                existing_alert.related_flow_ids_json = json.dumps(rel_ids)
            deduplicated_count += 1
        else:
            alert = SecurityAlert(
                alert_uid=f"alt_{uuid.uuid4().hex[:16]}",
                threat_event_id=threat_event.id,
                title=f"{category} detected from {flow_row.src_ip}",
                description=(
                    f"Unidirectional flow {flow_row.flow_id} "
                    f"({flow_row.src_ip} -> {flow_row.dst_ip}"
                    f"{f':{flow_row.dst_port}' if flow_row.dst_port else ''}) "
                    f"flagged as {category}. Evidence: {'; '.join(evidence)}"
                ),
                severity=severity,
                threat_category=category,
                status="open",
                occurrence_count=1,
                dedup_key=dedup_key,
                recommended_steps_json=json.dumps(
                    recommended_steps_for_category(category)
                ),
                related_flow_ids_json=json.dumps([flow_row.flow_id]),
                first_seen_at=detected_at,
                last_seen_at=detected_at,
            )
            session.add(alert)
            created_alerts.append(alert)

    if created_events:
        session.add(
            ActivityLog(
                level="WARNING",
                module="threat_service",
                action="threat_events_generated",
                details=(
                    f"Job {job_id}: {len(created_events)} threat events, "
                    f"{len(created_alerts)} new alerts, "
                    f"{deduplicated_count} deduplicated."
                ),
            )
        )

    session.commit()
    return {
        "events_created": len(created_events),
        "alerts_created": len(created_alerts),
        "alerts_deduplicated": deduplicated_count,
        "event_uids": [e.event_uid for e in created_events],
    }


def update_alert_status(
    session: Session,
    alert_id: int,
    new_status: str,
    reviewer_notes: str | None = None,
    assigned_analyst: str | None = None,
    resolution_details: str | None = None,
) -> SecurityAlert:
    """Update alert status, assigned analyst, notes, and resolution details."""
    normalized = new_status.strip().lower()
    if normalized not in VALID_ALERT_STATUSES:
        raise ValueError(
            f"Invalid alert status '{new_status}'. "
            f"Expected one of {VALID_ALERT_STATUSES}."
        )

    alert = session.get(SecurityAlert, alert_id)
    if alert is None:
        raise LookupError(f"SecurityAlert with id={alert_id} not found.")

    alert.status = normalized
    if reviewer_notes is not None:
        alert.reviewer_notes = reviewer_notes.strip()
    if assigned_analyst is not None:
        alert.assigned_analyst = assigned_analyst.strip() or None
    if resolution_details is not None:
        alert.resolution_details = resolution_details.strip() or None

    session.add(
        ActivityLog(
            level="INFO",
            module="threat_service",
            action="alert_reviewed",
            details=f"Alert {alert.alert_uid} status updated to '{normalized}'.",
        )
    )
    session.commit()
    return alert
