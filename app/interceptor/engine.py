from dataclasses import dataclass
import hashlib
import socket
import ssl
import threading
import time

from dnslib import QTYPE, RCODE, RR, A, DNSRecord
import dns.message
import dns.query
import dns.rdatatype

from app.config import load_settings
from app.db import get_db
from app.detection import score_domain
from app.feeds import check_policy, is_in_threat_feed, normalize_domain
from app.models import QueryLog


@dataclass(frozen=True)
class ResolutionOutcome:
    domain: str
    qtype: str
    decision: str       # "allowed" | "blocked" | "flagged"
    reason: str
    response_type: str  # "upstream" | "sinkhole_ip" | "nxdomain"
    heuristic_score: float | None
    latency_ms: float
    response_packet: bytes


def anonymize_client(ip: str, salt: str, enabled: bool) -> str:
    if not enabled:
        return ip
    digest = hashlib.sha256(f"{salt}:{ip}".encode("utf-8")).hexdigest()
    return f"anon_{digest[:16]}"


def _forward_upstream_wire(wire_bytes: bytes, qtype_str: str) -> tuple[bytes | None, str]:
    cfg = load_settings()
    try:
        if cfg.upstream_mode == "dot":
            q = dns.message.from_wire(wire_bytes)
            ctx = ssl.create_default_context()
            resp = dns.query.tcp(
                q,
                where=cfg.upstream_host,
                port=cfg.upstream_port,
                timeout=cfg.upstream_timeout,
                ssl_context=ctx,
                hostname=cfg.upstream_tls_hostname,
            )
            return resp.to_wire(), "upstream_dot"

        # Plain UDP upstream
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(cfg.upstream_timeout)
            sock.sendto(wire_bytes, (cfg.upstream_host, cfg.upstream_port))
            data, _ = sock.recvfrom(4096)
            return data, "upstream_plain"
    except Exception:
        # Fallback NXDOMAIN if upstream times out or fails
        req = DNSRecord.parse(wire_bytes)
        reply = req.reply()
        reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack(), "upstream_error"


def _build_sinkhole_reply(req: DNSRecord, qtype_str: str) -> tuple[bytes, str]:
    cfg = load_settings()
    reply = req.reply()
    if cfg.sinkhole_mode == "nxdomain":
        reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack(), "nxdomain"

    # Default "ip" sinkhole mode
    if qtype_str == "A":
        reply.add_answer(
            RR(
                rname=req.q.qname,
                rtype=QTYPE.A,
                rdata=A(cfg.sinkhole_ip),
                ttl=60,
            )
        )
        return reply.pack(), "sinkhole_ip"

    # For non-A queries (e.g. AAAA/TXT) under sinkhole IP mode, return NOERROR empty or NXDOMAIN
    reply.header.rcode = RCODE.NOERROR
    return reply.pack(), "sinkhole_noerror"


def evaluate_dns_query(wire_bytes: bytes, client_ip: str = "127.0.0.1", write_log: bool = True) -> ResolutionOutcome:
    start = time.perf_counter()
    cfg = load_settings()
    req = DNSRecord.parse(wire_bytes)
    raw_domain = str(req.q.qname)
    domain = normalize_domain(raw_domain)
    qtype_str = QTYPE.get(req.q.qtype, str(req.q.qtype))

    policy_action, policy_reason = check_policy(domain)
    heuristic_res = score_domain(domain)
    heuristic_score = heuristic_res.score

    decision = "allowed"
    reason = "upstream_clean"
    response_type = "upstream"
    response_packet = b""

    if policy_action == "allow":
        packet, resp_kind = _forward_upstream_wire(wire_bytes, qtype_str)
        response_packet = packet or b""
        decision = "allowed"
        reason = policy_reason or "policy_allow"
        response_type = resp_kind
    elif policy_action == "block":
        response_packet, response_type = _build_sinkhole_reply(req, qtype_str)
        decision = "blocked"
        reason = policy_reason or "policy_block"
    else:
        in_feed, feed_reason = is_in_threat_feed(domain)
        if in_feed:
            response_packet, response_type = _build_sinkhole_reply(req, qtype_str)
            decision = "blocked"
            reason = feed_reason or "threat_feed"
        elif heuristic_res.flagged:
            response_packet, response_type = _build_sinkhole_reply(req, qtype_str)
            decision = "flagged"
            reason = "dga:" + ",".join(heuristic_res.reasons) if heuristic_res.reasons else "dga_heuristic"
        else:
            packet, resp_kind = _forward_upstream_wire(wire_bytes, qtype_str)
            response_packet = packet or b""
            decision = "allowed"
            reason = "upstream_clean"
            response_type = resp_kind

    latency_ms = round((time.perf_counter() - start) * 1000.0, 2)

    if write_log:
        client_id = anonymize_client(client_ip, cfg.anonymize_salt, cfg.anonymize_clients)
        with get_db() as db:
            db.add(
                QueryLog(
                    client_identifier=client_id,
                    queried_domain=domain or raw_domain,
                    query_type=qtype_str,
                    decision=decision,
                    reason=reason[:255],
                    response_type=response_type,
                    heuristic_score=heuristic_score,
                    latency_ms=latency_ms,
                )
            )

    return ResolutionOutcome(
        domain=domain,
        qtype=qtype_str,
        decision=decision,
        reason=reason,
        response_type=response_type,
        heuristic_score=heuristic_score,
        latency_ms=latency_ms,
        response_packet=response_packet,
    )


class DnsSinkholeServer:
    def __init__(self, host: str | None = None, port: int | None = None) -> None:
        cfg = load_settings()
        self.host = host or cfg.dns_bind_host
        self.port = port if port is not None else cfg.dns_bind_port
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                outcome = evaluate_dns_query(data, client_ip=addr[0], write_log=True)
                if outcome.response_packet:
                    self._sock.sendto(outcome.response_packet, addr)
            except Exception:
                continue

    def start(self, background: bool = False) -> None:
        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.host, self.port))
        sock.settimeout(0.5)
        self._sock = sock

        if background:
            self._thread = threading.Thread(target=self._serve_loop, daemon=True)
            self._thread.start()
        else:
            try:
                self._serve_loop()
            finally:
                self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)