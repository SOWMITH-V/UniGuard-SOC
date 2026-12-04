"""REST API endpoints for the unidirectional threat-detection SOC platform."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request, send_file, stream_with_context
from sqlalchemy import asc, desc, func, or_

from app.models.database import (
    ActivityLog,
    AnalysisJob,
    BlockchainRecord,
    IncidentCorrelation,
    ModelRecord,
    PerformanceBenchmark,
    ReportRecord,
    SecurityAlert,
    ThreatEvent,
    TrafficFlow,
)
from app.services.auth_service import require_permission
from app.services.benchmark_service import run_offline_benchmark
from app.services.ingestion_service import (
    IngestionValidationError,
    analyze_pcap_job,
    ensure_detector_available,
    validate_and_save_upload,
)
from app.services.report_service import generate_job_pdf_report
from app.services.threat_service import generate_events_and_alerts, update_alert_status
from blockchain.audit_service import BlockchainAuditService


api_bp = Blueprint("api", __name__, url_prefix="/api")


def _session():
    return current_app.extensions["session_factory"]()


def _config():
    return current_app.config["APP_CONFIG"]


def _serialize_job(job: AnalysisJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "job_uid": job.job_uid,
        "filename": job.filename,
        "file_hash": job.file_hash,
        "file_size_bytes": job.file_size_bytes,
        "status": job.status,
        "total_packets": job.total_packets,
        "processed_packets": job.processed_packets,
        "skipped_non_ip": job.skipped_non_ip,
        "skipped_fragments": job.skipped_fragments,
        "total_flows": job.total_flows,
        "suspicious_flows": job.suspicious_flows,
        "inactivity_timeout": job.inactivity_timeout,
        "error_message": job.error_message,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


def _serialize_flow(flow: TrafficFlow) -> dict[str, Any]:
    return {
        "id": flow.id,
        "job_id": flow.job_id,
        "flow_id": flow.flow_id,
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "ip_version": flow.ip_version,
        "protocol": flow.protocol,
        "packet_count": flow.packet_count,
        "total_bytes": flow.total_bytes,
        "duration": flow.duration,
        "packet_rate": flow.packet_rate,
        "byte_rate": flow.byte_rate,
        "packet_size_mean": flow.packet_size_mean,
        "packet_size_std": flow.packet_size_std,
        "iat_mean": flow.iat_mean,
        "iat_std": flow.iat_std,
        "tcp_syn_count": flow.tcp_syn_count,
        "tcp_ack_count": flow.tcp_ack_count,
        "tcp_rst_count": flow.tcp_rst_count,
        "icmp_packet_count": flow.icmp_packet_count,
        "first_seen": flow.first_seen,
        "last_seen": flow.last_seen,
        "prediction_label": flow.prediction_label,
        "confidence": flow.confidence,
        "anomaly_detected": flow.anomaly_detected,
        "anomaly_score": flow.anomaly_score,
        "is_suspicious": flow.is_suspicious,
        "explanations": json.loads(flow.explanations_json or "[]"),
        "metadata": json.loads(flow.metadata_json or "{}"),
    }


def _serialize_alert(alert: SecurityAlert) -> dict[str, Any]:
    evt = alert.threat_event
    return {
        "id": alert.id,
        "alert_uid": alert.alert_uid,
        "threat_event_id": alert.threat_event_id,
        "event_uid": evt.event_uid if evt else None,
        "flow_db_id": evt.flow_db_id if evt else None,
        "src_ip": evt.src_ip if evt else None,
        "dst_ip": evt.dst_ip if evt else None,
        "dst_port": evt.dst_port if evt else None,
        "protocol": evt.protocol if evt else None,
        "evidence": json.loads(evt.evidence_json or "[]") if evt else [],
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity,
        "threat_category": alert.threat_category,
        "confidence": evt.confidence if evt else None,
        "anomaly_score": evt.anomaly_score if evt else None,
        "status": alert.status,
        "occurrence_count": alert.occurrence_count,
        "assigned_analyst": alert.assigned_analyst,
        "reviewer_notes": alert.reviewer_notes,
        "resolution_details": alert.resolution_details,
        "recommended_steps": json.loads(alert.recommended_steps_json or "[]"),
        "related_flow_ids": json.loads(alert.related_flow_ids_json or "[]"),
        "first_seen_at": alert.first_seen_at.isoformat() if alert.first_seen_at else None,
        "last_seen_at": alert.last_seen_at.isoformat() if alert.last_seen_at else None,
    }


@api_bp.get("/health")
def health():
    cfg = _config()
    db_ok = True
    try:
        with _session() as session:
            session.query(func.count(AnalysisJob.id)).scalar()
    except Exception:
        db_ok = False

    model_ready = (cfg.models_dir / "latest_model.json").is_file()
    audit_service = BlockchainAuditService(
        rpc_url=cfg.blockchain_rpc_url,
        contract_address=cfg.blockchain_contract_address,
        network_name=cfg.blockchain_chain_name,
    )
    w3, contract, rpc_err = audit_service._get_web3_contract()

    return jsonify(
        {
            "status": "healthy" if db_ok else "degraded",
            "database": "connected" if db_ok else "error",
            "model_ready": model_ready,
            "blockchain_rpc_connected": bool(w3 is not None and contract is not None),
            "blockchain_mode": "ethereum_rpc" if (w3 and contract) else "local_hash_ledger",
            "blockchain_note": rpc_err,
        }
    ), (200 if db_ok else 503)


@api_bp.post("/upload")
@require_permission("upload_pcap")
def upload_capture():
    if "file" not in request.files:
        return jsonify({"error": "No file part in request."}), 400

    cfg = _config()
    try:
        with _session() as session:
            job, saved_path = validate_and_save_upload(
                request.files["file"], session, cfg
            )
            return jsonify(
                {
                    "message": "Capture uploaded and validated.",
                    "job": _serialize_job(job),
                    "stored_path": str(saved_path.name),
                }
            ), 201
    except IngestionValidationError as exc:
        return jsonify({"error": str(exc)}), 400


@api_bp.post("/analyze")
@require_permission("analyze_traffic")
def analyze_capture():
    cfg = _config()
    with _session() as session:
        # Support either multipart upload+analyze or analyzing an existing job_id/job_uid.
        if "file" in request.files:
            try:
                job, pcap_path = validate_and_save_upload(
                    request.files["file"], session, cfg
                )
            except IngestionValidationError as exc:
                return jsonify({"error": str(exc)}), 400
        else:
            payload = request.get_json(silent=True) or {}
            job_id = payload.get("job_id")
            job_uid = payload.get("job_uid")

            job = None
            if job_id is not None:
                job = session.get(AnalysisJob, int(job_id))
            elif job_uid:
                job = (
                    session.query(AnalysisJob)
                    .filter(AnalysisJob.job_uid == str(job_uid))
                    .first()
                )
            else:
                return jsonify({"error": "Provide 'file', 'job_id', or 'job_uid'."}), 400

            if job is None:
                return jsonify({"error": "Analysis job not found."}), 404

            pcap_path = cfg.upload_folder / f"{job.job_uid}_{job.filename}"
            if not pcap_path.is_file():
                return jsonify({"error": "Uploaded capture file no longer exists on disk."}), 404

        try:
            result = analyze_pcap_job(session, job, pcap_path, cfg)
            return jsonify({"message": "Analysis completed.", "result": result}), 200
        except Exception as exc:
            return jsonify({"error": f"Analysis failed: {exc}"}), 422


@api_bp.get("/jobs")
@require_permission("view_dashboard")
def list_jobs():
    limit = min(100, max(1, request.args.get("limit", default=25, type=int)))
    with _session() as session:
        jobs = (
            session.query(AnalysisJob)
            .order_by(AnalysisJob.created_at.desc())
            .limit(limit)
            .all()
        )
        return jsonify({"jobs": [_serialize_job(j) for j in jobs]}), 200


@api_bp.get("/flows")
@require_permission("view_flows")
def list_flows():
    page = max(1, request.args.get("page", default=1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", default=25, type=int)))
    search = request.args.get("q", default="", type=str).strip()
    protocol = request.args.get("protocol", type=int)
    ip_version = request.args.get("ip_version", type=int)
    job_id = request.args.get("job_id", type=int)
    suspicious_only = request.args.get("suspicious", default="", type=str).lower()
    sort_by = request.args.get("sort_by", default="id", type=str)
    sort_dir = request.args.get("sort_dir", default="desc", type=str).lower()

    allowed_sort = {
        "id": TrafficFlow.id,
        "packet_count": TrafficFlow.packet_count,
        "total_bytes": TrafficFlow.total_bytes,
        "duration": TrafficFlow.duration,
        "packet_rate": TrafficFlow.packet_rate,
        "prediction_label": TrafficFlow.prediction_label,
    }
    sort_col = allowed_sort.get(sort_by, TrafficFlow.id)
    order_expr = asc(sort_col) if sort_dir == "asc" else desc(sort_col)

    with _session() as session:
        query = session.query(TrafficFlow)
        if job_id is not None:
            query = query.filter(TrafficFlow.job_id == job_id)
        if protocol is not None:
            query = query.filter(TrafficFlow.protocol == protocol)
        if ip_version is not None:
            query = query.filter(TrafficFlow.ip_version == ip_version)
        if suspicious_only in ("true", "1", "yes"):
            query = query.filter(TrafficFlow.is_suspicious.is_(True))
        elif suspicious_only in ("false", "0", "no"):
            query = query.filter(TrafficFlow.is_suspicious.is_(False))
        if search:
            like = f"%{search}%"
            query = query.filter(
                or_(
                    TrafficFlow.src_ip.ilike(like),
                    TrafficFlow.dst_ip.ilike(like),
                    TrafficFlow.flow_id.ilike(like),
                    TrafficFlow.prediction_label.ilike(like),
                )
            )

        total = query.count()
        rows = (
            query.order_by(order_expr)
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        return jsonify(
            {
                "flows": [_serialize_flow(r) for r in rows],
                "total": total,
                "page": page,
                "per_page": per_page,
            }
        ), 200


@api_bp.get("/alerts")
@require_permission("investigate_alerts")
def list_alerts():
    severity = request.args.get("severity", default="", type=str).strip()
    status = request.args.get("status", default="", type=str).strip()
    category = request.args.get("category", default="", type=str).strip()
    search = request.args.get("q", default="", type=str).strip()
    page = max(1, request.args.get("page", default=1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", default=25, type=int)))

    with _session() as session:
        query = session.query(SecurityAlert)
        if severity:
            query = query.filter(SecurityAlert.severity == severity)
        if status:
            query = query.filter(SecurityAlert.status == status.lower())
        if category:
            query = query.filter(SecurityAlert.threat_category == category)
        if search:
            like = f"%{search}%"
            query = query.filter(
                or_(
                    SecurityAlert.title.ilike(like),
                    SecurityAlert.description.ilike(like),
                    SecurityAlert.alert_uid.ilike(like),
                )
            )

        total = query.count()
        alerts = (
            query.order_by(SecurityAlert.last_seen_at.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
            .all()
        )
        return jsonify(
            {
                "alerts": [_serialize_alert(a) for a in alerts],
                "total": total,
                "page": page,
                "per_page": per_page,
            }
        ), 200


@api_bp.patch("/alerts/<int:alert_id>")
@require_permission("update_alerts")
def review_alert(alert_id: int):
    payload = request.get_json(silent=True) or {}
    new_status = payload.get("status", "")
    notes = payload.get("reviewer_notes")
    assigned = payload.get("assigned_analyst")
    resolution = payload.get("resolution_details")
    if not new_status:
        return jsonify({"error": "status is required."}), 400

    with _session() as session:
        try:
            alert = update_alert_status(
                session,
                alert_id,
                new_status,
                reviewer_notes=notes,
                assigned_analyst=assigned,
                resolution_details=resolution,
            )
            return jsonify({"alert": _serialize_alert(alert)}), 200
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404


@api_bp.get("/dashboard")
@require_permission("view_dashboard")
def dashboard_summary():
    cfg = _config()
    with _session() as session:
        total_flows = session.query(func.count(TrafficFlow.id)).scalar() or 0
        suspicious_flows = (
            session.query(func.count(TrafficFlow.id))
            .filter(TrafficFlow.is_suspicious.is_(True))
            .scalar()
            or 0
        )
        total_threats = session.query(func.count(ThreatEvent.id)).scalar() or 0
        critical_alerts = (
            session.query(func.count(SecurityAlert.id))
            .filter(
                SecurityAlert.severity == "Critical",
                SecurityAlert.status.in_(["open", "investigating"]),
            )
            .scalar()
            or 0
        )
        active_jobs = (
            session.query(func.count(AnalysisJob.id))
            .filter(AnalysisJob.status.in_(["pending", "processing"]))
            .scalar()
            or 0
        )

        sev_rows = (
            session.query(SecurityAlert.severity, func.count(SecurityAlert.id))
            .group_by(SecurityAlert.severity)
            .all()
        )
        severity_distribution = {sev: int(cnt) for sev, cnt in sev_rows}

        proto_rows = (
            session.query(TrafficFlow.protocol, func.count(TrafficFlow.id))
            .group_by(TrafficFlow.protocol)
            .all()
        )
        proto_map = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}
        protocol_distribution = {
            proto_map.get(proto, f"Proto-{proto}"): int(cnt)
            for proto, cnt in proto_rows
        }

        recent_jobs = (
            session.query(AnalysisJob)
            .order_by(AnalysisJob.created_at.asc())
            .limit(12)
            .all()
        )
        traffic_timeline = [
            {
                "job_uid": j.job_uid,
                "label": j.filename,
                "total_flows": j.total_flows,
                "suspicious_flows": j.suspicious_flows,
                "created_at": j.created_at.isoformat() if j.created_at else None,
            }
            for j in recent_jobs
        ]

        recent_alerts = (
            session.query(SecurityAlert)
            .order_by(SecurityAlert.last_seen_at.desc())
            .limit(8)
            .all()
        )

        total_bc = session.query(func.count(BlockchainRecord.id)).scalar() or 0
        verified_bc = (
            session.query(func.count(BlockchainRecord.id))
            .filter(BlockchainRecord.verification_status == "verified")
            .scalar()
            or 0
        )
        mismatch_bc = (
            session.query(func.count(BlockchainRecord.id))
            .filter(BlockchainRecord.verification_status == "mismatch")
            .scalar()
            or 0
        )

        model_info = None
        latest_path = cfg.models_dir / "latest_model.json"
        if latest_path.is_file():
            model_info = json.loads(latest_path.read_text(encoding="utf-8"))

        recent_logs = (
            session.query(ActivityLog)
            .order_by(ActivityLog.created_at.desc())
            .limit(12)
            .all()
        )

        return jsonify(
            {
                "kpis": {
                    "total_flows": int(total_flows),
                    "suspicious_flows": int(suspicious_flows),
                    "total_threats": int(total_threats),
                    "critical_alerts": int(critical_alerts),
                    "active_jobs": int(active_jobs),
                },
                "severity_distribution": severity_distribution,
                "protocol_distribution": protocol_distribution,
                "traffic_timeline": traffic_timeline,
                "recent_incidents": [_serialize_alert(a) for a in recent_alerts],
                "model_summary": (
                    {
                        "model_version": model_info.get("model_version"),
                        "best_model_name": model_info.get("best_model_name"),
                        "metrics": model_info.get("comparison_results", {}).get(
                            model_info.get("best_model_name", ""), {}
                        ),
                    }
                    if model_info
                    else None
                ),
                "blockchain_status": {
                    "total_records": int(total_bc),
                    "verified_records": int(verified_bc),
                    "mismatch_records": int(mismatch_bc),
                },
                "activity_logs": [
                    {
                        "id": log.id,
                        "level": log.level,
                        "module": log.module,
                        "action": log.action,
                        "details": log.details,
                        "created_at": log.created_at.isoformat() if log.created_at else None,
                    }
                    for log in recent_logs
                ],
            }
        ), 200


@api_bp.get("/model/metrics")
@require_permission("view_dashboard")
def get_model_metrics():
    cfg = _config()
    latest_path = cfg.models_dir / "latest_model.json"
    if not latest_path.is_file():
        return jsonify({"available": False, "metrics": None}), 200

    metadata = json.loads(latest_path.read_text(encoding="utf-8"))
    return jsonify({"available": True, "metrics": metadata}), 200


@api_bp.post("/model/train-baseline")
@require_permission("manage_models")
def train_baseline_model():
    cfg = _config()
    with _session() as session:
        ensure_detector_available(session, cfg)
        latest_path = cfg.models_dir / "latest_model.json"
        metadata = json.loads(latest_path.read_text(encoding="utf-8"))
        return jsonify({"message": "Baseline model ready.", "metrics": metadata}), 200


@api_bp.get("/blockchain/records")
@require_permission("verify_audit")
def list_blockchain_records():
    with _session() as session:
        records = (
            session.query(BlockchainRecord)
            .order_by(BlockchainRecord.id.desc())
            .limit(100)
            .all()
        )
        return jsonify(
            {
                "records": [
                    {
                        "id": r.id,
                        "threat_event_id": r.threat_event_id,
                        "event_uid": r.event_uid,
                        "event_hash": r.event_hash,
                        "tx_hash": r.tx_hash,
                        "block_number": r.block_number,
                        "network_name": r.network_name,
                        "registration_status": r.registration_status,
                        "verification_status": r.verification_status,
                        "last_verified_at": (
                            r.last_verified_at.isoformat() if r.last_verified_at else None
                        ),
                        "error_message": r.error_message,
                        "created_at": r.created_at.isoformat() if r.created_at else None,
                    }
                    for r in records
                ]
            }
        ), 200


@api_bp.post("/blockchain/verify")
@require_permission("verify_audit")
def verify_blockchain_record():
    payload = request.get_json(silent=True) or {}
    threat_event_id = payload.get("threat_event_id")
    event_uid = payload.get("event_uid")

    cfg = _config()
    audit_service = BlockchainAuditService(
        rpc_url=cfg.blockchain_rpc_url,
        contract_address=cfg.blockchain_contract_address,
        network_name=cfg.blockchain_chain_name,
        ledger_path=cfg.base_dir / "blockchain" / "local_audit_ledger.jsonl",
    )

    with _session() as session:
        if threat_event_id is None and event_uid:
            evt = (
                session.query(ThreatEvent)
                .filter(ThreatEvent.event_uid == str(event_uid))
                .first()
            )
            threat_event_id = evt.id if evt else None

        if threat_event_id is None:
            return jsonify({"error": "Provide a valid threat_event_id or event_uid."}), 400

        try:
            result = audit_service.verify_threat_event(session, int(threat_event_id))
            return jsonify({"verification": result}), 200
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404


@api_bp.get("/correlations")
@require_permission("investigate_alerts")
def list_correlations():
    with _session() as session:
        rows = (
            session.query(IncidentCorrelation)
            .order_by(IncidentCorrelation.created_at.desc())
            .limit(100)
            .all()
        )
        return jsonify(
            {
                "correlations": [
                    {
                        "id": c.id,
                        "correlation_uid": c.correlation_uid,
                        "job_id": c.job_id,
                        "correlation_type": c.correlation_type,
                        "severity": c.severity,
                        "src_ip": c.src_ip,
                        "dst_ip": c.dst_ip,
                        "flow_count": c.flow_count,
                        "distinct_ports": c.distinct_ports,
                        "distinct_hosts": c.distinct_hosts,
                        "total_packets": c.total_packets,
                        "total_bytes": c.total_bytes,
                        "related_flow_ids": json.loads(c.related_flow_ids_json or "[]"),
                        "evidence": json.loads(c.evidence_json or "[]"),
                        "created_at": c.created_at.isoformat() if c.created_at else None,
                    }
                    for c in rows
                ]
            }
        ), 200


@api_bp.get("/reports")
@require_permission("view_reports")
def list_reports():
    with _session() as session:
        reports = (
            session.query(ReportRecord)
            .order_by(ReportRecord.created_at.desc())
            .limit(50)
            .all()
        )
        return jsonify(
            {
                "reports": [
                    {
                        "id": r.id,
                        "report_uid": r.report_uid,
                        "job_id": r.job_id,
                        "title": r.title,
                        "created_at": r.created_at.isoformat() if r.created_at else None,
                    }
                    for r in reports
                ]
            }
        ), 200


@api_bp.post("/reports/generate/<int:job_id>")
@require_permission("generate_reports")
def create_report(job_id: int):
    cfg = _config()
    with _session() as session:
        try:
            record = generate_job_pdf_report(session, job_id, cfg)
            return jsonify(
                {
                    "report": {
                        "id": record.id,
                        "report_uid": record.report_uid,
                        "job_id": record.job_id,
                        "title": record.title,
                        "created_at": (
                            record.created_at.isoformat() if record.created_at else None
                        ),
                    }
                }
            ), 201
        except LookupError as exc:
            return jsonify({"error": str(exc)}), 404


@api_bp.get("/reports/<int:report_id>")
@require_permission("view_reports")
def download_report(report_id: int):
    with _session() as session:
        record = session.get(ReportRecord, report_id)
        if record is None:
            return jsonify({"error": "Report not found."}), 404
        pdf_path = Path(record.file_path)
        if not pdf_path.is_file():
            return jsonify({"error": "Report PDF file is missing on disk."}), 404
        return send_file(
            pdf_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"{record.report_uid}.pdf",
        )


@api_bp.get("/stream/status")
@require_permission("view_dashboard")
def stream_status():
    mgr = current_app.extensions["stream_manager"]
    return jsonify({"stream": mgr.status()}), 200


@api_bp.post("/stream/start")
@require_permission("analyze_traffic")
def stream_start():
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode", "pcap_stream")).strip().lower()
    cfg = _config()
    mgr = current_app.extensions["stream_manager"]
    bus = current_app.extensions["stream_event_bus"]
    session_factory = current_app.extensions["session_factory"]

    with session_factory() as db:
        detector = ensure_detector_available(db, cfg)
        stream_job = AnalysisJob(
            job_uid=f"job_{uuid.uuid4().hex[:16]}",
            filename=f"stream_{mode}",
            file_hash="0" * 64,
            file_size_bytes=0,
            status="processing",
            inactivity_timeout=cfg.inactivity_timeout,
        )
        db.add(stream_job)
        db.commit()
        stream_job_id = stream_job.id

    def _on_flow_batch(flows_batch: list[dict[str, Any]], agg_stats: dict[str, int]) -> int:
        if not flows_batch:
            return 0
        preds = detector.predict_flows(flows_batch)
        susp_count = 0
        with session_factory() as db:
            job_row = db.get(AnalysisJob, stream_job_id)
            paired: list[tuple[TrafficFlow, dict[str, Any]]] = []
            for flow_dict, pred in zip(flows_batch, preds):
                is_susp = bool(pred["is_suspicious"])
                if is_susp:
                    susp_count += 1
                row = TrafficFlow(
                    job_id=stream_job_id,
                    flow_id=flow_dict["flow_id"],
                    src_ip=flow_dict["src_ip"],
                    dst_ip=flow_dict["dst_ip"],
                    src_port=flow_dict["src_port"],
                    dst_port=flow_dict["dst_port"],
                    ip_version=flow_dict["version"],
                    protocol=flow_dict["protocol"],
                    packet_count=flow_dict["packet_count"],
                    total_bytes=flow_dict["total_bytes"],
                    duration=flow_dict["duration"],
                    packet_rate=flow_dict["packet_rate"],
                    byte_rate=flow_dict["byte_rate"],
                    packet_size_mean=flow_dict["packet_size_mean"],
                    packet_size_std=flow_dict["packet_size_std"],
                    iat_mean=flow_dict["iat_mean"],
                    iat_std=flow_dict["iat_std"],
                    tcp_syn_count=flow_dict["tcp_syn_count"],
                    tcp_ack_count=flow_dict["tcp_ack_count"],
                    tcp_rst_count=flow_dict["tcp_rst_count"],
                    icmp_packet_count=flow_dict["icmp_packet_count"],
                    first_seen=flow_dict["first_seen"],
                    last_seen=flow_dict["last_seen"],
                    prediction_label=pred["effective_prediction"],
                    confidence=pred["confidence"],
                    anomaly_detected=pred["anomaly_detected"],
                    anomaly_score=pred["anomaly_score"],
                    is_suspicious=is_susp,
                    explanations_json=json.dumps(pred["explanations"]),
                )
                db.add(row)
                paired.append((row, pred))
            db.flush()
            alert_sum = generate_events_and_alerts(db, stream_job_id, paired)
            if job_row is not None:
                job_row.total_packets = agg_stats.get("total_packets", 0)
                job_row.processed_packets = agg_stats.get("processed_packets", 0)
                job_row.total_flows += len(flows_batch)
                job_row.suspicious_flows += susp_count
                job_row.status = "completed"
                job_row.completed_at = datetime.now(timezone.utc)
            db.commit()
            bus.publish(
                "flow_batch_processed",
                {
                    "job_id": stream_job_id,
                    "flows": len(flows_batch),
                    "suspicious_flows": susp_count,
                    "alerts_created": alert_sum["alerts_created"],
                },
            )
        return susp_count

    try:
        if mode == "live_interface":
            iface = payload.get("interface")
            status = mgr.start_live_capture(
                interface=iface,
                on_flow_batch=_on_flow_batch,
                inactivity_timeout=cfg.inactivity_timeout,
            )
        else:
            raw_source = str(payload.get("source_path", "test_traffic.pcap")).strip()
            candidate = Path(raw_source)
            if not candidate.is_absolute():
                candidate = (cfg.base_dir / candidate).resolve()
            else:
                candidate = candidate.resolve()
            if not str(candidate).startswith(str(cfg.base_dir.resolve())):
                return jsonify({"error": "Invalid stream source path."}), 400
            if not candidate.is_file() and raw_source == "test_traffic.pcap":
                uploaded = sorted(
                    cfg.upload_folder.glob("*.pcap*"),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
                if uploaded:
                    candidate = uploaded[0].resolve()
            status = mgr.start_pcap_stream(
                pcap_path=candidate,
                on_flow_batch=_on_flow_batch,
                inactivity_timeout=cfg.inactivity_timeout,
                batch_size=int(payload.get("batch_size", 25)),
            )
        return jsonify({"stream": status, "job_id": stream_job_id}), 200
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 400


@api_bp.post("/stream/stop")
@require_permission("analyze_traffic")
def stream_stop():
    mgr = current_app.extensions["stream_manager"]
    return jsonify({"stream": mgr.stop()}), 200


@api_bp.get("/stream/events")
@require_permission("view_dashboard")
def stream_events():
    bus = current_app.extensions["stream_event_bus"]
    once = request.args.get("once", default="0") == "1"

    def _generate():
        for evt in bus.recent_events():
            yield f"event: {evt['type']}\ndata: {json.dumps(evt)}\n\n"
        if once:
            yield f"event: heartbeat\ndata: {json.dumps({'status': 'ok'})}\n\n"
            return
        sub = bus.subscribe()
        try:
            while True:
                try:
                    evt = sub.get(timeout=15)
                    yield f"event: {evt['type']}\ndata: {json.dumps(evt)}\n\n"
                except Exception:
                    yield f"event: heartbeat\ndata: {json.dumps({'status': 'alive'})}\n\n"
        finally:
            bus.unsubscribe(sub)

    return Response(
        stream_with_context(_generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@api_bp.get("/benchmarks")
@require_permission("view_dashboard")
def list_benchmarks():
    with _session() as session:
        rows = (
            session.query(PerformanceBenchmark)
            .order_by(PerformanceBenchmark.created_at.desc())
            .limit(20)
            .all()
        )
        return jsonify(
            {
                "benchmarks": [
                    {
                        "id": b.id,
                        "benchmark_uid": b.benchmark_uid,
                        "mode": b.mode,
                        "capture_label": b.capture_label,
                        "packet_count": b.packet_count,
                        "flow_count": b.flow_count,
                        "total_bytes": b.total_bytes,
                        "total_time_seconds": b.total_time_seconds,
                        "flow_extraction_seconds": b.flow_extraction_seconds,
                        "feature_extraction_seconds": b.feature_extraction_seconds,
                        "ml_inference_seconds": b.ml_inference_seconds,
                        "alert_generation_seconds": b.alert_generation_seconds,
                        "packets_per_second": b.packets_per_second,
                        "flows_per_second": b.flows_per_second,
                        "throughput_mbps": b.throughput_mbps,
                        "peak_memory_mb": b.peak_memory_mb,
                        "environment": json.loads(b.environment_json or "{}"),
                        "created_at": b.created_at.isoformat() if b.created_at else None,
                    }
                    for b in rows
                ]
            }
        ), 200


@api_bp.post("/benchmarks/run")
@require_permission("analyze_traffic")
def trigger_benchmark():
    payload = request.get_json(silent=True) or {}
    size = str(payload.get("size", "small")).strip().lower()
    cfg = _config()
    with _session() as session:
        try:
            row = run_offline_benchmark(session, cfg, size=size)
            return jsonify(
                {
                    "benchmark": {
                        "id": row.id,
                        "benchmark_uid": row.benchmark_uid,
                        "mode": row.mode,
                        "capture_label": row.capture_label,
                        "packet_count": row.packet_count,
                        "flow_count": row.flow_count,
                        "packets_per_second": row.packets_per_second,
                        "flows_per_second": row.flows_per_second,
                        "throughput_mbps": row.throughput_mbps,
                        "peak_memory_mb": row.peak_memory_mb,
                        "total_time_seconds": row.total_time_seconds,
                        "environment": json.loads(row.environment_json or "{}"),
                    }
                }
            ), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
