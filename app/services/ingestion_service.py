"""Secure PCAP/PCAPNG ingestion and end-to-end unidirectional analysis service."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from app.models.database import (
    ActivityLog,
    AnalysisJob,
    ModelRecord,
    TrafficFlow,
)
from app.services.correlation_service import correlate_job_flows
from app.services.threat_service import generate_events_and_alerts
from blockchain.audit_service import BlockchainAuditService
from config.settings import AppConfig
from machine_learning.dataset_loader import generate_synthetic_benchmark_dataset
from machine_learning.detector import ThreatDetector
from machine_learning.model_trainer import train_and_evaluate
from traffic_analysis.flow_extractor import extract_flows_from_pcap


PCAP_MAGIC_NUMBERS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",  # PCAPNG Section Header Block
)


class IngestionValidationError(ValueError):
    """Raised when an uploaded capture file fails security or format validation."""


def validate_and_save_upload(
    file_storage: FileStorage,
    session: Session,
    config: AppConfig,
) -> tuple[AnalysisJob, Path]:
    """
    Validate an uploaded PCAP/PCAPNG file, store it safely, and create an AnalysisJob.
    """
    if file_storage is None or not file_storage.filename:
        raise IngestionValidationError("No file provided.")

    raw_name = file_storage.filename
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name:
        safe_name = secure_filename(Path(raw_name).name)
    else:
        safe_name = secure_filename(raw_name)

    if not safe_name:
        raise IngestionValidationError("Invalid filename.")

    ext = Path(safe_name).suffix.lower()
    if ext not in config.allowed_extensions:
        raise IngestionValidationError(
            f"Unsupported file extension '{ext}'. Allowed: {sorted(config.allowed_extensions)}."
        )

    config.upload_folder.mkdir(parents=True, exist_ok=True)
    job_uid = f"job_{uuid.uuid4().hex[:16]}"
    dest_path = (config.upload_folder / f"{job_uid}_{safe_name}").resolve()
    upload_root = config.upload_folder.resolve()

    if not str(dest_path).startswith(str(upload_root)):
        raise IngestionValidationError("Invalid destination path.")

    file_storage.save(dest_path)

    try:
        file_size = dest_path.stat().st_size
        if file_size == 0:
            raise IngestionValidationError("Uploaded file is empty.")
        if file_size > config.max_upload_bytes:
            raise IngestionValidationError(
                f"File exceeds maximum allowed size of {config.max_upload_bytes} bytes."
            )

        with dest_path.open("rb") as fh:
            header = fh.read(4)
            if header not in PCAP_MAGIC_NUMBERS:
                raise IngestionValidationError(
                    "Invalid PCAP/PCAPNG header. File is corrupted or not a valid capture."
                )

            fh.seek(0)
            hasher = hashlib.sha256()
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
            file_hash = hasher.hexdigest()
    except Exception:
        dest_path.unlink(missing_ok=True)
        raise

    job = AnalysisJob(
        job_uid=job_uid,
        filename=safe_name,
        file_hash=file_hash,
        file_size_bytes=file_size,
        status="pending",
        inactivity_timeout=config.inactivity_timeout,
    )
    session.add(job)
    session.add(
        ActivityLog(
            level="INFO",
            module="ingestion_service",
            action="pcap_uploaded",
            details=f"Uploaded {safe_name} ({file_size} bytes, job={job_uid}).",
        )
    )
    session.commit()
    return job, dest_path


def ensure_detector_available(
    session: Session,
    config: AppConfig,
) -> ThreatDetector:
    """
    Load the latest trained model bundle, or train a baseline synthetic
    benchmark model if no model exists yet.
    """
    latest_path = config.models_dir / "latest_model.json"
    if latest_path.is_file():
        return ThreatDetector.from_latest(models_dir=config.models_dir)

    baseline_df = generate_synthetic_benchmark_dataset(samples_per_class=30)
    metadata = train_and_evaluate(
        baseline_df,
        models_dir=config.models_dir,
        model_version="v1_synthetic_baseline",
    )

    existing_record = (
        session.query(ModelRecord)
        .filter(ModelRecord.model_version == metadata["model_version"])
        .first()
    )
    if existing_record is None:
        session.query(ModelRecord).update({"is_active": False})
        session.add(
            ModelRecord(
                model_version=metadata["model_version"],
                best_model_name=metadata["best_model_name"],
                feature_contract_version=metadata.get(
                    "feature_contract_version", "1.0.0-unidirectional-26"
                ),
                training_dataset=metadata.get(
                    "training_dataset", "synthetic_benchmark"
                ),
                model_file_hash=metadata.get("model_file_hash", ""),
                is_synthetic_baseline=bool(
                    metadata.get("is_synthetic_only", True)
                ),
                classes_json=json.dumps(metadata["classes"]),
                metrics_json=json.dumps(metadata["comparison_results"]),
                dataset_summary_json=json.dumps(metadata["dataset_summary"]),
                bundle_path=metadata["bundle_path"],
                is_active=True,
            )
        )
        session.commit()

    return ThreatDetector.from_latest(models_dir=config.models_dir)


def analyze_pcap_job(
    session: Session,
    job: AnalysisJob,
    pcap_path: Path,
    config: AppConfig,
    detector: ThreatDetector | None = None,
    cleanup_file: bool = False,
) -> dict[str, Any]:
    """
    Execute the full unidirectional analysis pipeline for a validated PCAP job.
    """
    job.status = "processing"
    session.commit()

    try:
        extraction = extract_flows_from_pcap(
            pcap_path,
            inactivity_timeout=job.inactivity_timeout,
        )
        stats = extraction["statistics"]
        flows = extraction["flows"]

        if stats["total_packets"] == 0:
            raise ValueError("Capture contains zero packets.")

        active_detector = detector or ensure_detector_available(session, config)
        predictions = active_detector.predict_flows(flows)

        flow_records_and_predictions: list[tuple[TrafficFlow, dict[str, Any]]] = []
        suspicious_count = 0

        for flow_dict, pred in zip(flows, predictions):
            is_susp = bool(pred["is_suspicious"])
            if is_susp:
                suspicious_count += 1

            flow_row = TrafficFlow(
                job_id=job.id,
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
                metadata_json=json.dumps(
                    {
                        "dns_queries": flow_dict.get("dns_queries", []),
                        "dns_query_count": flow_dict.get("dns_query_count", 0),
                        "dns_max_domain_length": flow_dict.get("dns_max_domain_length", 0),
                        "dns_max_subdomain_depth": flow_dict.get("dns_max_subdomain_depth", 0),
                        "dns_max_entropy": flow_dict.get("dns_max_entropy", 0.0),
                        "tls_versions": flow_dict.get("tls_versions", []),
                        "tls_sni": flow_dict.get("tls_sni", []),
                        "tls_ja3_hashes": flow_dict.get("tls_ja3_hashes", []),
                    }
                ),
            )
            session.add(flow_row)
            flow_records_and_predictions.append((flow_row, pred))

        session.flush()

        alert_summary = generate_events_and_alerts(
            session=session,
            job_id=job.id,
            flow_records_and_predictions=flow_records_and_predictions,
        )

        corr_summary = correlate_job_flows(
            session=session,
            job_id=job.id,
            flows=[row for row, _ in flow_records_and_predictions],
            config=config,
        )

        # Register generated threat events for tamper-evident audit.
        audit_service = BlockchainAuditService(
            rpc_url=config.blockchain_rpc_url,
            contract_address=config.blockchain_contract_address,
            network_name=config.blockchain_chain_name,
            ledger_path=config.base_dir / "blockchain" / "local_audit_ledger.jsonl",
        )
        registered_bc = 0
        for evt in job.threat_events:
            audit_service.register_threat_event(session, evt.id)
            registered_bc += 1

        job.status = "completed"
        job.total_packets = stats["total_packets"]
        job.processed_packets = stats["processed_packets"]
        job.skipped_non_ip = stats["skipped_non_ip"]
        job.skipped_fragments = stats["skipped_fragments"]
        job.total_flows = stats["total_flows"]
        job.suspicious_flows = suspicious_count
        job.completed_at = datetime.now(timezone.utc)
        job.error_message = None

        session.add(
            ActivityLog(
                level="INFO",
                module="ingestion_service",
                action="pcap_analyzed",
                details=(
                    f"Job {job.job_uid} completed: {job.total_flows} flows, "
                    f"{suspicious_count} suspicious, {registered_bc} blockchain records."
                ),
            )
        )
        session.commit()

        return {
            "job_id": job.id,
            "job_uid": job.job_uid,
            "status": job.status,
            "statistics": stats,
            "suspicious_flows": suspicious_count,
            "events_created": alert_summary["events_created"]
            + len(corr_summary.get("correlated_event_ids", [])),
            "alerts_created": alert_summary["alerts_created"],
            "alerts_deduplicated": alert_summary["alerts_deduplicated"],
            "correlations_created": corr_summary["correlations_created"],
            "blockchain_records_created": registered_bc,
        }

    except Exception as exc:
        job.status = "failed"
        job.error_message = str(exc)
        job.completed_at = datetime.now(timezone.utc)
        session.add(
            ActivityLog(
                level="ERROR",
                module="ingestion_service",
                action="pcap_analysis_failed",
                details=f"Job {job.job_uid} failed: {exc}",
            )
        )
        session.commit()
        raise
    finally:
        if cleanup_file:
            pcap_path.unlink(missing_ok=True)
