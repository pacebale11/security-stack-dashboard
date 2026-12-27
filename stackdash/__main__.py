"""python -m stackdash [--port 8080] [--demo] [--once]"""
from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path

from . import export
from .checker import SEVERITY, Checker
from .server import make_server
from .store import Store


def load_env(path: str = ".env") -> None:
    """KEY=value lines; real environment variables win."""
    if not Path(path).is_file():
        return
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        key, eq, value = line.strip().partition("=")
        if eq and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def main(argv: list[str] | None = None) -> None:
    load_env()
    env = os.environ.get
    p = argparse.ArgumentParser(prog="stackdash", description="Security findings for the tech stack you run")
    p.add_argument("--host", default=env("DASHBOARD_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(env("DASHBOARD_PORT", "8080")))
    p.add_argument("--demo", action="store_true", help="use a made-up stack in its own file, and send nothing to Slack")
    p.add_argument("--once", action="store_true", help="check everything once, send alerts and exit (for cron)")
    p.add_argument("--export", metavar="DIR", help="write the demo as a read-only web page to DIR and exit")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if args.export:
        logging.info("Wrote %d findings to %s", export.export(args.export), args.export)
        return

    severity = env("SLACK_MIN_SEVERITY", "low").lower()
    if severity not in SEVERITY:
        p.error("SLACK_MIN_SEVERITY must be low, medium, high or critical")
    store = Store("data/demo.db" if args.demo else env("DASHBOARD_DB", "data/stack.db"))
    if args.demo and not store.tools():
        export.add_demo_stack(store)
    checker = Checker(store, "" if args.demo else env("SLACK_WEBHOOK_URL", ""), float(env("CHECK_EVERY_HOURS", "24")), severity)
    if args.once:
        checker.request()
        checker.run(full=True)
        return
    server = make_server(checker, args.host, args.port, env("DASHBOARD_PASSWORD", ""))
    checker.start()
    logging.info("Dashboard: http://%s:%d", "localhost" if args.host in ("127.0.0.1", "0.0.0.0") else args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
