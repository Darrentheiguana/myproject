"""Central configuration.

All settings come from environment variables (optionally loaded from a .env file in the
project root), so the same code runs in development, under systemd and in Docker.
Switching from SQLite to PostgreSQL only requires changing DATABASE_URL.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

# Project root = the folder that contains the "app" package.
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _str(name: str, default: str) -> str:
    return os.getenv(name, default).strip()


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        raise ValueError(f"Environment variable {name} must be an integer")


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        raise ValueError(f"Environment variable {name} must be a number")


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # --- General -----------------------------------------------------------
    env: str
    secret_key: str
    # --- Data tier ---------------------------------------------------------
    database_url: str
    # --- DNS interceptor (FR1) ---------------------------------------------
    dns_bind_host: str
    dns_bind_port: int
    # --- Upstream forwarding (FR6) -----------------------------------------
    upstream_mode: str            # "dot" (DNS-over-TLS, RFC 7858) or "plain"
    upstream_host: str
    upstream_port: int
    upstream_tls_hostname: str
    upstream_timeout: float
    # --- Sinkhole response (FR5) -------------------------------------------
    sinkhole_mode: str            # "ip" (A record) or "nxdomain"
    sinkhole_ip: str
    # --- Detection (FR4) ---------------------------------------------------
    dga_threshold: float          # 0.0 - 1.0 ; domains scoring >= threshold are flagged
    ml_enabled: bool              # optional scikit-learn classifier on/off
    # --- Threat feeds (FR2) ------------------------------------------------
    feed_interval_hours: int
    abusech_auth_key: str
    # --- Alerts (FR8) ------------------------------------------------------
    alert_threshold: int          # blocked/flagged queries per client ...
    alert_window_seconds: int     # ... within this window
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    alert_email_to: str
    telegram_bot_token: str
    telegram_chat_id: str
    # --- Web dashboard (FR9, FR11) -----------------------------------------
    web_host: str
    web_port: int
    session_timeout_minutes: int
    # --- Privacy (NFR6) ----------------------------------------------------
    anonymize_clients: bool
    anonymize_salt: str
    log_retention_days: int

    @property
    def is_production(self) -> bool:
        return self.env == "production"


def load_settings() -> Settings:
    """Read the environment and return an immutable Settings object."""
    # Default database is a SQLite file inside ./data (created on demand).
    default_db = f"sqlite:///{(BASE_DIR / 'data' / 'sinkhole.db').as_posix()}"

    settings = Settings(
        env=_str("APP_ENV", "development"),
        secret_key=_str("SECRET_KEY", "change-me-in-.env"),
        database_url=_str("DATABASE_URL", default_db),
        # Port 53 needs root and is usually taken by systemd-resolved, so development
        # uses 5353 on the loopback interface. Use 53 only when deploying.
        dns_bind_host=_str("DNS_BIND_HOST", "127.0.0.1"),
        dns_bind_port=_int("DNS_BIND_PORT", 5353),
        upstream_mode=_str("UPSTREAM_MODE", "dot").lower(),
        upstream_host=_str("UPSTREAM_HOST", "9.9.9.9"),
        upstream_port=_int("UPSTREAM_PORT", 853),
        upstream_tls_hostname=_str("UPSTREAM_TLS_HOSTNAME", "dns.quad9.net"),
        upstream_timeout=_float("UPSTREAM_TIMEOUT", 3.0),
        sinkhole_mode=_str("SINKHOLE_MODE", "ip").lower(),
        sinkhole_ip=_str("SINKHOLE_IP", "0.0.0.0"),
        dga_threshold=_float("DGA_THRESHOLD", 0.65),
        ml_enabled=_bool("ML_ENABLED", False),
        feed_interval_hours=_int("FEED_INTERVAL_HOURS", 6),
        abusech_auth_key=_str("ABUSECH_AUTH_KEY", ""),
        alert_threshold=_int("ALERT_THRESHOLD", 10),
        alert_window_seconds=_int("ALERT_WINDOW_SECONDS", 300),
        smtp_host=_str("SMTP_HOST", ""),
        smtp_port=_int("SMTP_PORT", 587),
        smtp_user=_str("SMTP_USER", ""),
        smtp_password=_str("SMTP_PASSWORD", ""),
        alert_email_to=_str("ALERT_EMAIL_TO", ""),
        telegram_bot_token=_str("TELEGRAM_BOT_TOKEN", ""),
        telegram_chat_id=_str("TELEGRAM_CHAT_ID", ""),
        web_host=_str("WEB_HOST", "127.0.0.1"),
        web_port=_int("WEB_PORT", 5000),
        session_timeout_minutes=_int("SESSION_TIMEOUT_MINUTES", 30),
        anonymize_clients=_bool("ANONYMIZE_CLIENTS", True),
        anonymize_salt=_str("ANONYMIZE_SALT", "change-me-too"),
        log_retention_days=_int("LOG_RETENTION_DAYS", 30),
    )

    # Fail early on values that would break later steps.
    if settings.upstream_mode not in {"dot", "plain"}:
        raise ValueError("UPSTREAM_MODE must be 'dot' or 'plain'")
    if settings.sinkhole_mode not in {"ip", "nxdomain"}:
        raise ValueError("SINKHOLE_MODE must be 'ip' or 'nxdomain'")
    if not 0.0 <= settings.dga_threshold <= 1.0:
        raise ValueError("DGA_THRESHOLD must be between 0.0 and 1.0")
    return settings
