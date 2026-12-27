"""Write the dashboard as a static, read-only web page for GitHub Pages.

It always uses the made-up stack in demo.json, never yours: publishing the versions
you run would tell attackers what to try.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from .checker import Checker
from .server import HEADERS, STATIC, clean_tool, view
from .store import Store

DEMO = Path(__file__).parent / "demo.json"
REPO = "https://github.com/pacebale11/security-stack-dashboard"
FIELDS = ("key", "title", "summary", "severity", "cvss", "published", "links", "exploited", "ransomware", "advisory",
          "hype", "hits", "handled")


def add_demo_stack(store: Store) -> None:
    for tool in json.loads(DEMO.read_text(encoding="utf-8")):
        store.save_tool(clean_tool(tool))


def _swap(page: str, old: str, new: str) -> str:
    if page.count(old) != 1:
        raise ValueError(f"index.html should contain {old!r} once")
    return page.replace(old, new)


def page() -> str:
    """index.html with the demo's data source, notice and security policy."""
    # frame-ancestors only works as a header, which GitHub Pages can't send.
    policy = HEADERS["Content-Security-Policy"].replace("; frame-ancestors 'none'", "")
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    html = _swap(html, '<meta charset="utf-8">', '<meta charset="utf-8">\n'
                 f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n'
                 '<meta name="description" content="A dashboard that shows only the security findings that affect '
                 'the tools and versions you run.">')
    html = _swap(html, '<div id="problems"', '<p class="about">This is a live demo with a sample stack and real CVEs, '
                 f'updated daily. You can search and filter, but not change the stack. <a href="{REPO}">Source code</a></p>\n'
                 '<div id="problems"')
    return _swap(html, '<script src="app.js">', '<script src="demo.js"></script>\n<script src="app.js">')


def export(folder: str | Path, client=None) -> int:
    """Returns the number of findings. Raises if a source failed, so an old good page stays up."""
    store = Store(":memory:")
    add_demo_stack(store)
    checker = Checker(store, client=client)
    checker.request()
    checker.run(full=True)
    errors = [f"{w}: {c['error']}" for w, c in store.checks().items() if c["error"]]
    findings = checker.findings()
    if errors or not findings:
        raise SystemExit("Not writing the page. " + ("; ".join(errors) or "No findings came back."))
    state = view(checker, {})
    data = {k: state[k] for k in ("tools", "problems", "last_full")}
    data["findings"] = [{k: f[k] for k in FIELDS} for f in findings]

    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(page(), encoding="utf-8")
    (out / "data.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    for name in ("app.js", "demo.js", "style.css"):
        shutil.copyfile(STATIC / name, out / name)
    return len(findings)
