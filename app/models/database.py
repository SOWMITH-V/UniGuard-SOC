"""SQLAlchemy database models and initialization for the SOC platform."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
)


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class AnalysisJob(Base):
    """Tracks PCAP ingestion and unidirectional analysis jobs."""

    __tablename__ = "analysis_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    processed_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_non_ip: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_fragments: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    suspicious_flows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    inactivity_timeout: Mapped[float] = mapped_column(Float, nullable=False, default=60.0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    flows: Mapped[list["TrafficFlow"]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )
    threat_events: Mapped[list["ThreatEvent"]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )
    reports: Mapped[list["ReportRecord"]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )


class TrafficFlow(Base):
    """Stores unidirectional flow metadata and ML detection summary (no payloads)."""

    __tablename__ = "traffic_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analysis_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    flow_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    ip_version: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    packet_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    byte_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_size_mean: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_size_std: Mapped[float | None] = mapped_column(Float, nullable=True)
    iat_mean: Mapped[float | None] = mapped_column(Float, nullable=True)
    iat_std: Mapped[float | None] = mapped_column(Float, nullable=True)
    tcp_syn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tcp_ack_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tcp_rst_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    icmp_packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[float] = mapped_column(Float, nullable=False)
    last_seen: Mapped[float] = mapped_column(Float, nullable=False)
    prediction_label: Mapped[str] = mapped_column(String(64), nullable=False, default="benign", index=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    anomaly_detected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_suspicious: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    explanations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    job: Mapped["AnalysisJob"] = relationship(back_populates="flows")
    threat_events: Mapped[list["ThreatEvent"]] = relationship(
        back_populates="flow", cascade="all, delete-orphan"
    )


class ThreatEvent(Base):
    """Canonical security threat event generated from observable flow evidence."""

    __tablename__ = "threat_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    job_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analysis_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    flow_db_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("traffic_flows.id", ondelete="CASCADE"), nullable=False, index=True
    )
    threat_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    canonical_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    job: Mapped["AnalysisJob"] = relationship(back_populates="threat_events")
    flow: Mapped["TrafficFlow"] = relationship(back_populates="threat_events")
    alerts: Mapped[list["SecurityAlert"]] = relationship(
        back_populates="threat_event", cascade="all, delete-orphan"
    )
    blockchain_records: Mapped[list["BlockchainRecord"]] = relationship(
        back_populates="threat_event", cascade="all, delete-orphan"
    )


class SecurityAlert(Base):
    """Actionable SOC security alert with deduplication and analyst review status."""

    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    threat_event_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("threat_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    threat_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    assigned_analyst: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reviewer_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolution_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommended_steps_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    related_flow_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    threat_event: Mapped["ThreatEvent"] = relationship(back_populates="alerts")


class ModelRecord(Base):
    """Stores trained ML model versions and actual evaluation metrics."""

    __tablename__ = "model_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_version: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    best_model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_contract_version: Mapped[str] = mapped_column(String(64), nullable=False, default="1.0.0-unidirectional-26")
    training_dataset: Mapped[str] = mapped_column(String(255), nullable=False, default="unspecified")
    model_file_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    is_synthetic_baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    classes_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    dataset_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    bundle_path: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class BlockchainRecord(Base):
    """Tracks tamper-evident blockchain hash registration and verification."""

    __tablename__ = "blockchain_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    threat_event_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("threat_events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_uid: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    tx_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    block_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    network_name: Mapped[str] = mapped_column(String(64), nullable=False, default="local_ethereum")
    registration_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending", index=True)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unverified", index=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    threat_event: Mapped["ThreatEvent"] = relationship(back_populates="blockchain_records")


class ReportRecord(Base):
    """Stores generated PDF report metadata."""

    __tablename__ = "report_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    job_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analysis_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    job: Mapped["AnalysisJob"] = relationship(back_populates="reports")


class ActivityLog(Base):
    """Structured audit log of system and analyst actions."""

    __tablename__ = "activity_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="INFO", index=True)
    module: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Role(Base):
    """RBAC role with explicit permission list."""

    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    permissions_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    users: Mapped[list["User"]] = relationship(back_populates="role")


class User(Base):
    """Application user with hashed password, role, and lockout tracking."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    role: Mapped["Role"] = relationship(back_populates="users")


class IncidentCorrelation(Base):
    """Stores multi-flow correlation findings across directional flows."""

    __tablename__ = "incident_correlations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    job_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analysis_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    correlation_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    distinct_ports: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    distinct_hosts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    window_start: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    window_end: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    related_flow_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class PerformanceBenchmark(Base):
    """Stores reproducible offline throughput, latency, and memory benchmarks."""

    __tablename__ = "performance_benchmarks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    benchmark_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="offline_pcap")
    capture_label: Mapped[str] = mapped_column(String(64), nullable=False, default="small")
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_time_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    flow_extraction_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    feature_extraction_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    ml_inference_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    alert_generation_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    packets_per_second: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    flows_per_second: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    throughput_mbps: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    peak_memory_mb: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    environment_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class LoginAudit(Base):
    """Tracks authentication attempts, failures, lockouts, and logouts."""

    __tablename__ = "login_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    username_attempted: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    reason: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


def _ensure_sqlite_schema_migrations(engine: Any) -> None:
    """Safely add any newly introduced columns to existing SQLite tables."""
    migrations = {
        "traffic_flows": {
            "metadata_json": "TEXT NOT NULL DEFAULT '{}'",
        },
        "security_alerts": {
            "assigned_analyst": "VARCHAR(64)",
            "resolution_details": "TEXT",
            "recommended_steps_json": "TEXT NOT NULL DEFAULT '[]'",
            "related_flow_ids_json": "TEXT NOT NULL DEFAULT '[]'",
        },
        "model_records": {
            "feature_contract_version": "VARCHAR(64) NOT NULL DEFAULT '1.0.0-unidirectional-26'",
            "training_dataset": "VARCHAR(255) NOT NULL DEFAULT 'unspecified'",
            "model_file_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
            "is_synthetic_baseline": "BOOLEAN NOT NULL DEFAULT 1",
        },
    }
    with engine.begin() as conn:
        for table_name, cols in migrations.items():
            existing = {
                row[1]
                for row in conn.exec_driver_sql(f"PRAGMA table_info({table_name})").fetchall()
            }
            for col_name, col_def in cols.items():
                if col_name not in existing:
                    conn.exec_driver_sql(
                        f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"
                    )


def init_db(database_url: str) -> tuple[Any, sessionmaker]:
    """Initialize SQLAlchemy engine, enforce SQLite foreign keys, and create tables."""
    if not database_url:
        raise ValueError("database_url must be a non-empty string.")

    connect_args: dict[str, Any] = {}
    if database_url.startswith("sqlite:///"):
        db_file = database_url.replace("sqlite:///", "", 1)
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
        connect_args["check_same_thread"] = False

    engine = create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )

    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    Base.metadata.create_all(bind=engine)
    if database_url.startswith("sqlite"):
        _ensure_sqlite_schema_migrations(engine)
    session_factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    return engine, session_factory
