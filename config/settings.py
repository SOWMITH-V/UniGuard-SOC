"""Centralized application configuration with safe defaults."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class AppConfig:
    """Application settings loaded from environment variables with safe defaults."""

    base_dir: Path = BASE_DIR
    secret_key: str = field(
        default_factory=lambda: os.getenv("SECRET_KEY")
        or secrets.token_hex(32)
    )
    debug: bool = field(
        default_factory=lambda: os.getenv("FLASK_DEBUG", "false").lower()
        == "true"
    )
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL",
            f"sqlite:///{(BASE_DIR / 'soc_platform.db').as_posix()}",
        )
    )
    upload_folder: Path = field(
        default_factory=lambda: Path(
            os.getenv("UPLOAD_FOLDER", str(BASE_DIR / "uploads"))
        )
    )
    models_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("MODELS_DIR", str(BASE_DIR / "models"))
        )
    )
    reports_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("REPORTS_DIR", str(BASE_DIR / "reports"))
        )
    )
    logs_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("LOGS_DIR", str(BASE_DIR / "logs"))
        )
    )
    max_upload_bytes: int = field(
        default_factory=lambda: int(
            os.getenv("MAX_UPLOAD_BYTES", str(50 * 1024 * 1024))
        )
    )
    allowed_extensions: frozenset[str] = frozenset({".pcap", ".pcapng"})
    inactivity_timeout: float = field(
        default_factory=lambda: float(os.getenv("INACTIVITY_TIMEOUT", "60.0"))
    )
    blockchain_rpc_url: str = field(
        default_factory=lambda: os.getenv(
            "BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545"
        )
    )
    blockchain_contract_address: str = field(
        default_factory=lambda: os.getenv("BLOCKCHAIN_CONTRACT_ADDRESS", "")
    )
    blockchain_chain_name: str = field(
        default_factory=lambda: os.getenv(
            "BLOCKCHAIN_CHAIN_NAME", "local_ethereum"
        )
    )
    session_ttl_seconds: int = field(
        default_factory=lambda: int(os.getenv("SESSION_TTL_SECONDS", "1800"))
    )
    max_failed_logins: int = field(
        default_factory=lambda: int(os.getenv("MAX_FAILED_LOGINS", "5"))
    )
    lockout_seconds: int = field(
        default_factory=lambda: int(os.getenv("LOCKOUT_SECONDS", "300"))
    )
    login_rate_limit_max: int = field(
        default_factory=lambda: int(os.getenv("LOGIN_RATE_LIMIT_MAX", "15"))
    )
    rate_limit_window_seconds: int = field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
    )
    csrf_enabled: bool = field(
        default_factory=lambda: os.getenv("CSRF_ENABLED", "true").lower()
        == "true"
    )
    default_admin_username: str = field(
        default_factory=lambda: os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
    )
    default_admin_password: str = field(
        default_factory=lambda: os.getenv(
            "DEFAULT_ADMIN_PASSWORD", "ChangeMe!Admin123"
        )
    )
    corr_window_seconds: float = field(
        default_factory=lambda: float(os.getenv("CORR_WINDOW_SECONDS", "60.0"))
    )
    corr_ddos_min_flows: int = field(
        default_factory=lambda: int(os.getenv("CORR_DDOS_MIN_FLOWS", "5"))
    )
    corr_ddos_min_packets: int = field(
        default_factory=lambda: int(os.getenv("CORR_DDOS_MIN_PACKETS", "200"))
    )
    corr_port_scan_min_ports: int = field(
        default_factory=lambda: int(os.getenv("CORR_PORT_SCAN_MIN_PORTS", "8"))
    )
    corr_host_scan_min_hosts: int = field(
        default_factory=lambda: int(os.getenv("CORR_HOST_SCAN_MIN_HOSTS", "5"))
    )


def get_config() -> AppConfig:
    """Return an AppConfig instance and ensure runtime directories exist."""
    cfg = AppConfig()
    for folder in (
        cfg.upload_folder,
        cfg.models_dir,
        cfg.reports_dir,
        cfg.logs_dir,
    ):
        folder.mkdir(parents=True, exist_ok=True)
    return cfg
