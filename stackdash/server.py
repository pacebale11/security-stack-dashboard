"""The dashboard's small web server (standard library only).

Who can use it:
- without DASHBOARD_PASSWORD it only listens on this computer, and only answers requests
  addressed to localhost, so another website can't reach it through your browser;
- with a password it can listen on a network address, for a team.
Changes also need a header that other sites can't send, which stops cross-site requests.
"""
from __future__ import annotations

import base64
import hmac
import json
import logging
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import catalog, feeds, versions
from .checker import SEVERITY, Checker
from .match import AFFECTED

log = logging.getLogger(__name__)

STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
}
LOCAL = ("127.0.0.1", "localhost", "::1")
MAX_BODY = 64 * 1024
PAGE = 50


class BadRequest(Exception):
    pass


def clean_tool(data) -> dict:
    if not isinstance(data, dict):
        raise BadRequest("Expected a tool.")
    out = {}
    for field, limit in (("name", 80), ("version", 40), ("env", 40), ("cpe", 120)):
        value = data.get(field) or ""
        if not isinstance(value, str) or len(value) > limit or re.search(r"[\x00-\x1f]", value):
            raise BadRequest(f"The {field} is not valid.")
        out[field] = " ".join(value.split())
    if not catalog.norm(out["name"]):
        raise BadRequest("Enter a tool name.")
    if out["version"] and versions.parse(out["version"]) is None:
        raise BadRequest("Enter a version number such as 13.0.4, or leave it empty.")
    out["cpe"] = out["cpe"].lower()
    if out["cpe"] and not catalog.CPE_ID.fullmatch(out["cpe"]):
        raise BadRequest("The NVD product must look like vendor:product, for example grafana:grafana.")
    return out


def tab_of(f: dict, ids: set[int]) -> str:
    """Which list a finding belongs in, looking only at the tools in view."""
    if f["handled"]:
        return "handled"
    return "affected" if any(h["status"] == AFFECTED for h in f["hits"] if h["tool"] in ids) else "check"


def view(checker: Checker, q: dict[str, str]) -> dict:
    """The stack, and one page of findings for the current filters."""
    store = checker.store
    tools, checks, items = store.tools(), store.checks(), checker.findings()
    pending = set(checker.pending)
    counts = {t["id"]: {"affected": 0, "check": 0, "critical": 0, "exploited": 0} for t in tools}
    for f in items:
        for h in f["hits"] if not f["handled"] else []:
            c = counts[h["tool"]]
            c[h["status"]] += 1
            if h["status"] == AFFECTED:
                c["critical"] += f["severity"] == "critical"
                c["exploited"] += f["exploited"]

    # GitHub fails for every tool at once, so say it once.
    notes = {w: c["note"] for w, c in checks.items()}
    general = [feeds.NO_GITHUB] if any(feeds.NO_GITHUB in n for n in notes.values()) else []
    notes = {w: n.replace(feeds.NO_GITHUB, "").strip() for w, n in notes.items()}

    ids = {t["id"] for t in tools if (not q.get("tool") or str(t["id"]) == q["tool"])
           and (not q.get("env") or t["env"] == q["env"])}
    text, least = q.get("q", "").lower().strip(), SEVERITY.get(q.get("severity", ""), 0)
    seen = [f for f in items if any(h["tool"] in ids for h in f["hits"])
            and (not least or SEVERITY.get(f["severity"] or "", 0) >= least)
            and (not text or text in f"{f['key']} {f['title']} {f['summary']}".lower())]
    tabs = {"affected": 0, "check": 0, "handled": 0}
    for f in seen:
        tabs[tab_of(f, ids)] += 1
    tab = q.get("tab") if q.get("tab") in tabs else "affected"
    rows = [f for f in seen if tab_of(f, ids) == tab]
    if q.get("sort") == "new":
        rows.sort(key=lambda f: f["published"] or "", reverse=True)
    limit = max(PAGE, min(int(q["limit"]), 1000)) if q.get("limit", "").isdecimal() else PAGE
    return {
        "tools": [{**{k: t[k] for k in ("id", "name", "version", "env", "cpe")}, **counts[t["id"]],
                   "checked": checks.get(t["watch"], {}).get("last_ok"), "note": notes.get(t["watch"], ""),
                   "error": checks.get(t["watch"], {}).get("error", ""), "pending": t["watch"] in pending} for t in tools],
        "tabs": tabs, "tab": tab, "total": len(rows),
        "findings": [{**f, "hits": [h for h in f["hits"] if h["tool"] in ids]} for f in rows[:limit]],
        "checking": checker.now_checking, "pending": len(pending), "last_full": store.get("last_full"),
        "problems": [p for p in [*store.get("problems", []), *general, store.get("slack_error", "")] if p],
        "slack": bool(checker.webhook), "names": catalog.NAMES,
    }


def make_server(checker: Checker, host: str, port: int, password: str = "") -> ThreadingHTTPServer:
    if not password and host not in LOCAL:
        raise SystemExit("Set DASHBOARD_PASSWORD before opening the dashboard to other computers.")

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "stackdash", ""
        timeout = 30

        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

        def _reply(self, status: int, body: bytes, kind: str, extra: dict | None = None) -> None:
            self.send_response(status)
            for k, v in {**HEADERS, **(extra or {}), "Content-Type": f"{kind}; charset=utf-8",
                         "Content-Length": str(len(body))}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, data, status: int = 200) -> None:
            self._reply(status, json.dumps(data).encode(), "application/json")

        def _allowed(self) -> bool:
            if password:
                got = self.headers.get("Authorization", "")
                try:
                    given = base64.b64decode(got[6:], validate=True).partition(b":")[2] if got.startswith("Basic ") else b""
                except ValueError:
                    given = b""
                if hmac.compare_digest(given, password.encode()):
                    return True
                self._reply(401, b"Password needed", "text/plain", {"WWW-Authenticate": 'Basic realm="Stack dashboard"'})
                return False
            try:
                name = urlsplit("//" + self.headers.get("Host", "")).hostname
            except ValueError:
                name = None
            if name in LOCAL:
                return True
            self._reply(403, b"Open this dashboard at http://localhost", "text/plain")
            return False

        def _body(self) -> dict:
            if self.headers.get("X-Stackdash") != "1":
                raise BadRequest("Missing request header.")
            size = self.headers.get("Content-Length", "0")
            if not size.isdecimal() or int(size) > MAX_BODY:
                raise BadRequest("Request too large.")
            try:
                data = json.loads(self.rfile.read(int(size)) or b"{}")
            except ValueError:
                raise BadRequest("Not valid JSON.") from None
            if not isinstance(data, dict):
                raise BadRequest("Expected an object.")
            return data

        def do_GET(self):
            if not self._allowed():
                return
            url = urlsplit(self.path)
            if url.path in FILES:
                name, kind = FILES[url.path]
                self._reply(200, (STATIC / name).read_bytes(), kind)
            elif url.path == "/api/state":
                self._json(view(checker, {k: v[0] for k, v in parse_qs(url.query).items()}))
            else:
                self._json({"error": "Not found."}, 404)

        do_HEAD = do_GET

        def _change(self):
            if not self._allowed():
                return
            self.close_connection = True
            try:
                self._json(*self._route(self._body()))
            except BadRequest as e:
                self._json({"error": str(e)}, 400)

        do_POST = do_PUT = do_DELETE = _change

        def _route(self, data: dict) -> tuple:
            store, path = checker.store, urlsplit(self.path).path
            tool = re.fullmatch(r"/api/tools/(\d{1,12})", path)
            missing = {"error": "That tool is no longer in the list."}, 404
            if self.command == "POST" and path == "/api/tools" or self.command == "PUT" and tool:
                saved = store.save_tool(clean_tool(data), int(tool.group(1)) if tool else None)
                if saved is None:
                    return missing
                watch = next(t["watch"] for t in store.tools() if t["id"] == saved)
                if not store.checks().get(watch, {}).get("last_ok"):
                    checker.request(watch)
                return ({"id": saved},)
            if self.command == "DELETE" and tool:
                return ({"ok": True},) if store.delete_tool(int(tool.group(1))) else missing
            if self.command == "POST" and path == "/api/check":
                checker.request()
                return ({"ok": True},)
            if self.command == "POST" and path == "/api/handled":
                key = data.get("key")
                if not isinstance(key, str) or not re.fullmatch(r"[\w-]{1,60}", key):
                    raise BadRequest("Unknown finding.")
                store.mark("handled", [key], data.get("handled") is True)
                return ({"ok": True},)
            return {"error": "Not found."}, 404

    return ThreadingHTTPServer((host, port), Handler)
