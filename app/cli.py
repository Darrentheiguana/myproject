import argparse
import threading
import time

from apscheduler.schedulers.background import BackgroundScheduler

from app.alerts import check_and_emit_alerts
from app.config import load_settings
from app.db import init_db
from app.feeds import add_policy_domain, fetch_and_sync_url
from app.interceptor import DnsSinkholeServer
from app.web import create_app


def _start_scheduler() -> BackgroundScheduler:
    cfg = load_settings()
    scheduler = BackgroundScheduler(daemon=True)
    scheduler.add_job(
        check_and_emit_alerts,
        trigger="interval",
        seconds=max(15, cfg.alert_window_seconds // 2),
        id="alert_monitor",
        replace_existing=True,
    )
    feed_urls = getattr(cfg, "feed_urls", None) or []
    if isinstance(feed_urls, str):
        feed_urls = [u.strip() for u in feed_urls.split(",") if u.strip()]
    for idx, url in enumerate(feed_urls):
        scheduler.add_job(
            fetch_and_sync_url,
            trigger="interval",
            hours=max(1, getattr(cfg, "feed_update_interval_hours", 24)),
            kwargs={"url": url, "feed_source": f"feed_{idx + 1}"},
            id=f"feed_sync_{idx + 1}",
            replace_existing=True,
        )
            
    scheduler.start()
    return scheduler


def run_all() -> None:
    cfg = load_settings()
    init_db()

    dns_server = DnsSinkholeServer(host=cfg.dns_bind_host, port=cfg.dns_bind_port)
    dns_server.start(background=True)

    scheduler = _start_scheduler()
    flask_app = create_app()

    try:
        flask_app.run(host=cfg.web_host, port=cfg.web_port, debug=False, use_reloader=False)
    finally:
        scheduler.shutdown(wait=False)
        dns_server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS Sinkhole System CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run-all", help="Start DNS sinkhole, scheduler, and web dashboard")
    sub.add_parser("dns-only", help="Run DNS sinkhole server only")
    sub.add_parser("web-only", help="Run Flask dashboard only")
    sub.add_parser("check-alerts", help="Run alert threshold check once")

    policy_p = sub.add_parser("policy", help="Add allow or block domain rule")
    policy_p.add_argument("list_type", choices=["allow", "block"])
    policy_p.add_argument("domain")
    policy_p.add_argument("--reason", default=None)

    sync_p = sub.add_parser("sync-feed", help="Fetch and sync a threat feed URL")
    sync_p.add_argument("url")
    sync_p.add_argument("--source", default="cli_feed")

    args = parser.parse_args()
    init_db()

    if args.command == "run-all":
        run_all()
    elif args.command == "dns-only":
        cfg = load_settings()
        srv = DnsSinkholeServer(host=cfg.dns_bind_host, port=cfg.dns_bind_port)
        srv.start(background=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            srv.stop()
    elif args.command == "web-only":
        cfg = load_settings()
        create_app().run(host=cfg.web_host, port=cfg.web_port, debug=False, use_reloader=False)
    elif args.command == "check-alerts":
        events = check_and_emit_alerts()
        print(f"Emitted {len(events)} alert(s)")
    elif args.command == "policy":
        entry = add_policy_domain(args.domain, args.list_type, reason=args.reason)
        print(f"Saved policy: [{entry.list_type}] {entry.domain} (id={entry.id})")
    elif args.command == "sync-feed":
        count = fetch_and_sync_url(args.url, feed_source=args.source)
        print(f"Synced {count} domain(s) from {args.source}")


if __name__ == "__main__":
    main()
