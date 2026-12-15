from datetime import datetime, timedelta, timezone
import json
import smtplib
from email.message import EmailMessage

import requests
from sqlalchemy import func, select

from app.config import load_settings
from app.db import get_db
from app.models import AlertEvent, QueryLog


def _send_email_alert(subject: str, body: str) -> str:
    cfg = load_settings()
    if not (cfg.smtp_host and cfg.alert_email_to):
        return "skipped_unconfigured"
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = cfg.smtp_user or f"sinkhole@{cfg.dns_bind_host}"
        msg["To"] = cfg.alert_email_to
        msg.set_content(body)

        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as server:
            server.starttls()
            if cfg.smtp_user and cfg.smtp_password:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.send_message(msg)
        return "sent"
    except Exception as exc:
        return f"failed:{exc}"


def _send_telegram_alert(text: str) -> str:
    cfg = load_settings()
    if not (cfg.telegram_bot_token and cfg.telegram_chat_id):
        return "skipped_unconfigured"
    try:
        url = f"https://api.telegram.org/bot{cfg.telegram_bot_token}/sendMessage"
        resp = requests.post(url, json={"chat_id": cfg.telegram_chat_id, "text": text}, timeout=10)
        resp.raise_for_status()
        return "sent"
    except Exception as exc:
        return f"failed:{exc}"


def check_and_emit_alerts(
    threshold: int | None = None,
    window_seconds: int | None = None,
) -> list[AlertEvent]:
    cfg = load_settings()
    limit = cfg.alert_threshold if threshold is None else threshold
    window = cfg.alert_window_seconds if window_seconds is None else window_seconds
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = now - timedelta(seconds=window)
    created: list[AlertEvent] = []

    with get_db() as db:
        rows = (
            db.execute(
                select(
                    QueryLog.client_identifier,
                    func.count(QueryLog.id).label("cnt"),
                    func.max(QueryLog.queried_domain).label("sample_domain"),
                )
                .where(
                    QueryLog.timestamp >= cutoff,
                    QueryLog.decision.in_(["blocked", "flagged"]),
                )
                .group_by(QueryLog.client_identifier)
            )
            .all()
        )

        for client_id, cnt, sample_domain in rows:
            if cnt < limit:
                continue

            # Avoid duplicate alert spam inside the same window for the same client
            recent_alert = (
                db.execute(
                    select(AlertEvent)
                    .where(
                        AlertEvent.client_identifier == client_id,
                        AlertEvent.triggered_at >= cutoff,
                    )
                    .order_by(AlertEvent.triggered_at.desc())
                )
                .scalars()
                .first()
            )
            if recent_alert:
                continue

            summary = (
                f"DNS Sinkhole Alert: client={client_id} triggered {cnt} "
                f"blocked/flagged queries in {window}s (sample={sample_domain})"
            )
            payload = json.dumps({"client": client_id, "count": cnt, "window_seconds": window, "sample": sample_domain})

            # Always record local/log alert; dispatch email/Telegram if configured
            channel = "log"
            status = "logged"
            if cfg.smtp_host and cfg.alert_email_to:
                channel = "email"
                status = _send_email_alert("DNS Sinkhole Threshold Alert", summary)
            elif cfg.telegram_bot_token and cfg.telegram_chat_id:
                channel = "telegram"
                status = _send_telegram_alert(summary)

            event = AlertEvent(
                triggered_at=now,
                client_identifier=client_id,
                trigger_count=cnt,
                window_seconds=window,
                sample_domain=sample_domain,
                channel=channel,
                delivery_status=status,
                details=payload,
                acknowledged=False,
            )
            db.add(event)
            db.flush()
            db.refresh(event)
            created.append(event)

    return created