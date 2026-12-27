"""Runs the checks in the background and sends the Slack alerts."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from secalerts import http, slack

from . import feeds, match
from .catalog import watch_for
from .store import Store, stamp

log = logging.getLogger(__name__)

NEWS_DAYS = 14  # older CVEs found when a tool is added show on the page but are not sent to Slack
MAX_ALERTS = 40  # per check; the rest are summed up in one line
SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def send_more(webhook: str, count: int) -> None:
    http.post_json(webhook, {"text": f"{count} more new findings for your stack are on the dashboard."})


def _since(text: str | None, now: datetime) -> timedelta:
    try:
        when = datetime.fromisoformat((text or "").replace("Z", "+00:00"))
    except ValueError:
        return timedelta.max
    return now - (when if when.tzinfo else when.replace(tzinfo=timezone.utc))


def to_alert(items: list[dict], tools: list[dict], checks: dict[str, dict], alerted: dict[str, str],
             min_severity: str = "low", now: datetime | None = None) -> list[tuple[str, dict]]:
    """(mark, finding) for each finding worth a message. Nothing is sent twice, except
    once more when a CVE you were already told about becomes exploited."""
    now = now or datetime.now(timezone.utc)
    watch = {t["id"]: t["watch"] for t in tools}
    news = timedelta(days=NEWS_DAYS)
    out = []
    for f in items:
        if f["handled"]:
            continue
        if f["exploited"] and f"{f['key']}#exploited" not in alerted and _since(f["exploited_at"], now) <= news:
            out.append((f"{f['key']}#exploited", f))
            continue
        if f["key"] in alerted or f"{f['key']}#exploited" in alerted:
            continue
        rank = SEVERITY.get(f["severity"] or "", 4)  # not rated yet: better to hear about it
        if rank < SEVERITY.get(min_severity, 1) and not f["exploited"]:
            continue
        baseline = min((checks.get(watch[h["tool"]], {}).get("first_ok") or "9999" for h in f["hits"]), default="9999")
        if _since(f["published"], now) <= news or (f["first_seen"] or "") > baseline:
            out.append((f["key"], f))
    return out


class Checker:
    def __init__(self, store: Store, webhook: str = "", every_hours: float = 24, min_severity: str = "low",
                 client: feeds.Client | None = None, send=slack.send, send_more=send_more):
        self.store, self.webhook, self.every = store, webhook, timedelta(hours=every_hours)
        self.min_severity, self.client, self.send = min_severity, client or feeds.Client(), send
        self.send_more = send_more
        self._cache: tuple[int, str, list[dict]] = (-1, "", [])
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self._todo: set[str] = set()
        self.now_checking = ""

    # ---- called from the web server
    def request(self, watch: str | None = None) -> None:
        """Check one tool soon, or everything."""
        with self._lock:
            self._todo |= {watch} if watch else {t["watch"] for t in self.store.tools()}
        self._wake.set()

    @property
    def pending(self) -> list[str]:
        with self._lock:
            return sorted(self._todo)

    def findings(self) -> list[dict]:
        """Everything that touches the stack, most serious first. Treat the result as read-only."""
        s = self.store
        revision, today = s.revision, stamp()[:10]  # ages change daily
        if self._cache[:2] != (revision, today):
            found = match.findings(s.tools(), s.records(), s.get("kev", {}), s.get("trending", {}), s.marks("handled"))
            self._cache = (revision, today, found)
        return self._cache[2]

    # ---- the background loop
    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="checker").start()

    def _loop(self) -> None:
        while True:
            try:
                if _since(self.store.get("last_full"), datetime.now(timezone.utc)) >= self.every:
                    self.request()
                    self.run(full=True)
                elif self.pending:
                    self.run()
            except Exception:
                log.exception("check failed")
            self._wake.wait(timeout=60)
            self._wake.clear()

    def run(self, full: bool = False) -> None:
        kev, trending, problems = self.client.signals()
        for name, value in (("kev", kev), ("trending", trending)):
            if value is not None:
                self.store.set(name, value)
        self.store.set("problems", problems)
        while todo := self.pending:
            key = todo[0]
            tool = next((t for t in self.store.tools() if t["watch"] == key), None)
            try:
                if tool:
                    self.now_checking = tool["name"]
                    self._check(tool)
            except feeds.SourceError as e:
                log.warning("%s: %s", key, e)
                self.store.save_error(key, str(e))
            except Exception as e:
                log.exception("%s failed", key)
                self.store.save_error(key, f"Check failed ({type(e).__name__})")
            finally:
                self.now_checking = ""
                with self._lock:
                    self._todo.discard(key)
        if full:
            self.store.set("last_full", stamp())
        self.alert()

    def _check(self, tool: dict) -> None:
        watch = watch_for(tool["name"], tool["cpe"])
        found, rejected, notes = self.client.lookup(watch)
        for r in feeds.from_trending(self.store.get("trending", {}), watch, set(found) | rejected):
            found[r["key"]] = r
        self.store.save_check(watch.key, found, rejected, " ".join(notes))
        log.info("%s: %d CVEs on record", tool["name"], len(found))

    def alert(self) -> int:
        if not self.webhook:
            return 0
        tools = self.store.tools()
        picked = to_alert(self.findings(), tools, self.store.checks(), self.store.marks("alerted"), self.min_severity)
        by_id = {t["id"]: t for t in tools}
        top, rest = picked[:MAX_ALERTS], picked[MAX_ALERTS:]
        try:
            for i in range(0, len(top), 20):
                chunk = top[i:i + 20]
                self.send(self.webhook, [match.as_finding(f, by_id) for _, f in chunk])
                self.store.mark("alerted", [mark for mark, _ in chunk])
            if rest:
                self.send_more(self.webhook, len(rest))
                self.store.mark("alerted", [mark for mark, _ in rest])
            self.store.set("slack_error", "")
        except Exception as e:  # not marked as sent, so the next check tries again
            log.warning("Slack: %s", type(e).__name__)  # the error text could hold the webhook URL
            self.store.set("slack_error", "Slack did not accept the last alert. It will be tried again at the next check.")
            return 0
        return len(top)
