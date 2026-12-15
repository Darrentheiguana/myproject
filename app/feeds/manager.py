from datetime import datetime, timezone
import hashlib
from typing import Iterable
from urllib.parse import urlparse

import requests
from sqlalchemy import select

from app.config import load_settings
from app.db import get_db
from app.models import PolicyDomain, ThreatFeedDomain


def normalize_domain(raw: str) -> str:
    value = raw.strip().lower()
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    return value.strip(".")


def _parse_feed_lines(lines: Iterable[str]) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    for line in lines:
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        # Handle hosts-style lines like "0.0.0.0 bad.example.com" or "127.0.0.1 bad.example.com"
        parts = cleaned.split()
        candidate = parts[-1] if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::1"} else parts[0]
        dom = normalize_domain(candidate)
        if dom and "." in dom and dom not in seen:
            seen.add(dom)
            domains.append(dom)
    return domains


def add_policy_domain(
    domain: str,
    list_type: str,
    match_subdomains: bool = True,
    reason: str | None = None,
) -> PolicyDomain:
    norm = normalize_domain(domain)
    ltype = list_type.strip().lower()
    if ltype not in {"allow", "block"}:
        raise ValueError("list_type must be 'allow' or 'block'")
    if not norm:
        raise ValueError("domain cannot be empty")

    now = datetime.now(timezone.utc)
    with get_db() as db:
        stmt = select(PolicyDomain).where(
            PolicyDomain.domain == norm,
            PolicyDomain.list_type == ltype,
        )
        existing = db.execute(stmt).scalar_one_or_none()
        if existing:
            existing.match_subdomains = match_subdomains
            existing.reason = reason if reason is not None else existing.reason
            existing.is_active = True
            db.flush()
            db.refresh(existing)
            return existing

        entry = PolicyDomain(
            domain=norm,
            list_type=ltype,
            match_subdomains=match_subdomains,
            reason=reason,
            is_active=True,
            created_at=now,
        )
        db.add(entry)
        db.flush()
        db.refresh(entry)
        return entry


def _matches_policy_entry(domain: str, entry: PolicyDomain) -> bool:
    if domain == entry.domain:
        return True
    if entry.match_subdomains and domain.endswith("." + entry.domain):
        return True
    return False


def check_policy(domain: str) -> tuple[str | None, str | None]:
    """Return ('allow' or 'block', reason) if matched in active PolicyDomain, else (None, None)."""
    norm = normalize_domain(domain)
    if not norm:
        return None, None

    with get_db() as db:
        entries = db.execute(select(PolicyDomain).where(PolicyDomain.is_active.is_(True))).scalars().all()
        for entry in entries:
            if entry.list_type == "allow" and _matches_policy_entry(norm, entry):
                return "allow", entry.reason or f"allowlist:{entry.domain}"
        for entry in entries:
            if entry.list_type == "block" and _matches_policy_entry(norm, entry):
                return "block", entry.reason or f"blocklist:{entry.domain}"
    return None, None


def is_in_threat_feed(domain: str) -> tuple[bool, str | None]:
    norm = normalize_domain(domain)
    if not norm:
        return False, None

    # Check exact domain and parent domains for subdomain hits
    candidates: list[str] = []
    parts = norm.split(".")
    for i in range(len(parts) - 1):
        candidates.append(".".join(parts[i:]))

    with get_db() as db:
        stmt = (
            select(ThreatFeedDomain)
            .where(
                ThreatFeedDomain.domain.in_(candidates),
                ThreatFeedDomain.is_active.is_(True),
            )
        )
        hit = db.execute(stmt).scalars().first()
        if hit:
            return True, f"feed:{hit.feed_source}:{hit.domain}"
    return False, None


def sync_feed_from_lines(
    lines: Iterable[str],
    feed_source: str,
    threat_type: str = "malware",
    deactivate_missing: bool = False,
) -> int:
    raw_list = list(lines)
    checksum = hashlib.sha256("\n".join(raw_list).encode("utf-8")).hexdigest()
    domains = _parse_feed_lines(raw_list)
    now = datetime.now(timezone.utc)

    with get_db() as db:
        existing_rows = (
            db.execute(select(ThreatFeedDomain).where(ThreatFeedDomain.feed_source == feed_source))
            .scalars()
            .all()
        )
        by_domain = {row.domain: row for row in existing_rows}

        for dom in domains:
            row = by_domain.get(dom)
            if row:
                row.last_seen_at = now
                row.is_active = True
                row.threat_type = threat_type
                row.feed_checksum = checksum
            else:
                db.add(
                    ThreatFeedDomain(
                        domain=dom,
                        feed_source=feed_source,
                        threat_type=threat_type,
                        feed_checksum=checksum,
                        first_seen_at=now,
                        last_seen_at=now,
                        is_active=True,
                    )
                )

        if deactivate_missing:
            active_set = set(domains)
            for row in existing_rows:
                if row.domain not in active_set:
                    row.is_active = False

    return len(domains)


def fetch_and_sync_url(url: str, feed_source: str, threat_type: str = "malware") -> int:
    cfg = load_settings()
    resp = requests.get(url, timeout=max(cfg.upstream_timeout, 10.0))
    resp.raise_for_status()
    return sync_feed_from_lines(resp.text.splitlines(), feed_source=feed_source, threat_type=threat_type)