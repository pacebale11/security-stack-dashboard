import base64
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from stackdash import export, feeds
from stackdash.checker import MAX_ALERTS, Checker
from stackdash.server import make_server, view
from stackdash.store import Store


def days_ago(n):
    return (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%S")


def record(key, published, end="2.0", severity="high"):
    return {"key": key, "cve": key, "title": f"Bug {key}", "summary": "s", "severity": severity, "cvss": 8.0,
            "published": published, "links": {"nvd": f"https://nvd.nist.gov/vuln/detail/{key}"},
            "blocks": [{"source": "nvd", "names": ["x"], "default": "no", "ranges": [{"end": end, "end_incl": False}], "not": []}]}


class FakeClient:
    def __init__(self, *records):
        self.found, self.kev, self.fail, self.rejected = {r["key"]: r for r in records}, {}, False, set()

    def signals(self):
        return self.kev, {}, []

    def lookup(self, watch):
        if self.fail:
            raise feeds.SourceError("NVD did not answer")
        return dict(self.found), self.rejected, []


class Base(unittest.TestCase):
    def setUp(self):
        self.store, self.sent, self.more = Store(":memory:"), [], []
        self.client = FakeClient(record("CVE-2026-1", days_ago(2)), record("CVE-2020-1", days_ago(2000)))
        self.checker = Checker(self.store, "https://hooks.example/x", client=self.client,
                               send=lambda url, fs: self.sent.append(fs), send_more=lambda url, n: self.more.append(n))

    def add(self, name="Zed", version="1.0", env="production"):
        return self.store.save_tool({"name": name, "version": version, "env": env, "cpe": ""})

    def check(self):
        self.checker.request()
        self.checker.run(full=True)
        got = [f.key for batch in self.sent for f in batch]
        self.sent.clear()
        return got


class Alerts(Base):
    def test_new_ones_once_and_old_ones_only_on_the_page(self):
        self.add()
        self.assertEqual(self.check(), ["CVE-2026-1"])
        self.assertEqual(len(self.checker.findings()), 2)
        self.assertEqual(self.check(), [])
        with self.store.write() as db:  # the first check was yesterday
            db.execute("UPDATE checks SET first_ok=?", (days_ago(1) + "Z",))
            db.execute("UPDATE records SET first_seen=?", (days_ago(1) + "Z",))
        self.client.found["CVE-2025-9"] = record("CVE-2025-9", days_ago(60))  # linked to the tool late
        self.assertEqual(self.check(), ["CVE-2025-9"])

    def test_message_names_the_tool_and_fix(self):
        self.add()
        self.checker.request()
        self.checker.run()
        f = self.sent[0][0]
        self.assertEqual((f.watch_hits, f.fixed_in), (["Zed 1.0 (production)"], {"Zed": "2.0"}))

    def test_unaffected_version_is_silent(self):
        self.add(version="2.0")
        self.assertEqual(self.check(), [])
        self.assertEqual(self.checker.findings(), [])

    def test_exploited_later_alerts_again_and_returns_from_handled(self):
        self.add()
        self.check()
        self.store.mark("handled", ["CVE-2020-1"])
        with self.store.write() as db:
            db.execute("UPDATE handled SET at='2026-01-01T00:00:00Z'")
        kev = {"added": days_ago(0)[:10], "ransomware": False, "advisory": "", "name": ""}
        self.client.kev = {"CVE-2026-1": kev, "CVE-2020-1": kev}
        self.assertEqual(sorted(self.check()), ["CVE-2020-1", "CVE-2026-1"])
        self.assertEqual(self.check(), [])

    def test_slack_failure_is_retried(self):
        self.add()
        good = self.checker.send

        def broken(url, fs):
            raise OSError("https://hooks.example/x failed")
        self.checker.send = broken
        self.assertEqual(self.check(), [])
        self.assertNotIn("hooks", self.store.get("slack_error"))
        self.checker.send = good
        self.assertEqual(self.check(), ["CVE-2026-1"])
        self.assertEqual(self.store.get("slack_error"), "")

    def test_flood_is_capped(self):
        self.add()
        self.client.found = {f"CVE-2026-{i}": record(f"CVE-2026-{i}", days_ago(1)) for i in range(1000, 1100)}
        self.assertEqual(len(self.check()), MAX_ALERTS)
        self.assertEqual(self.more, [100 - MAX_ALERTS])
        self.assertEqual(self.check(), [])

    def test_min_severity(self):
        self.add()
        self.checker.min_severity = "critical"
        self.assertEqual(self.check(), [])

    def test_failed_check_keeps_what_was_known(self):
        self.add()
        self.check()
        self.client.fail = True
        self.check()
        self.assertEqual(len(self.checker.findings()), 2)
        self.assertIn("NVD", view(self.checker, {})["tools"][0]["error"])

    def test_reclassified_cve_is_dropped(self):
        self.add()
        self.check()
        del self.client.found["CVE-2020-1"]
        self.client.rejected = {"CVE-2020-1"}
        self.check()
        self.assertEqual([f["key"] for f in self.checker.findings()], ["CVE-2026-1"])


class View(Base):
    def test_filters_and_counts(self):
        prod, staging = self.add(), self.add(version="", env="staging")
        self.check()
        v = view(self.checker, {})
        self.assertEqual(v["tabs"], {"affected": 2, "check": 0, "handled": 0})
        v = view(self.checker, {"tool": str(staging), "tab": "check"})
        self.assertEqual((v["tabs"]["check"], [h["tool"] for h in v["findings"][0]["hits"]]), (1, [staging]))
        self.assertEqual(view(self.checker, {"env": "production", "q": "2020"})["total"], 1)
        self.assertEqual(view(self.checker, {"severity": "critical"})["total"], 0)
        self.assertEqual(view(self.checker, {"tool": "nonsense", "limit": "x", "tab": "?"})["total"], 0)
        self.store.mark("handled", ["CVE-2026-1"])
        self.assertEqual(view(self.checker, {"tool": str(prod)})["tabs"], {"affected": 1, "check": 0, "handled": 1})

    def test_removing_the_last_entry_forgets_its_records(self):
        a, b = self.add(), self.add(env="staging")
        self.check()
        self.store.delete_tool(a)
        self.assertTrue(self.store.records())
        self.store.delete_tool(b)
        self.assertFalse(self.store.records())


class Export(Base):
    def test_page_holds_only_the_demo_stack(self):
        with tempfile.TemporaryDirectory() as d:
            newer = FakeClient(*(record(k, days_ago(2), end="99") for k in ("CVE-2026-1", "CVE-2026-2")))
            self.assertEqual(export.export(d, newer), 2)
            self.assertEqual({p.name for p in Path(d).iterdir()}, {"index.html", "app.js", "demo.js", "style.css", "data.json"})
            data = json.loads((Path(d) / "data.json").read_text())
            page = (Path(d) / "index.html").read_text()
        self.assertEqual({t["name"] for t in data["tools"]}, {"Python", "Grafana", "Prometheus"})
        self.assertIn("Content-Security-Policy", page)
        self.assertNotIn('="/', page)  # it is served from a subfolder

    def test_failed_check_writes_nothing(self):
        self.client.fail = True
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                export.export(d, self.client)
            self.assertEqual(list(Path(d).iterdir()), [])


class Http(Base):
    def serve(self, password=""):
        server = make_server(self.checker, "127.0.0.1", 0, password)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}"

    def call(self, method, path, data=None, **headers):
        headers = {"X-Stackdash": "1", **{k.replace("_", "-"): v for k, v in headers.items()}}
        body = None if data is None else json.dumps(data).encode()
        req = urllib.request.Request(self.base + path, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_edit_the_stack(self):
        self.serve()
        status, body = self.call("POST", "/api/tools", {"name": " Grafana ", "version": "13.0.0", "env": "prod"})
        self.assertEqual(status, 200)
        tid = json.loads(body)["id"]
        self.assertEqual(self.checker.pending, ["grafana"])
        self.assertEqual(self.call("PUT", f"/api/tools/{tid}", {"name": "Grafana", "version": "13.0.1"})[0], 200)
        self.assertEqual(self.store.tools()[0]["version"], "13.0.1")
        self.assertEqual(self.call("DELETE", f"/api/tools/{tid}", {})[0], 200)
        self.assertEqual(self.call("DELETE", f"/api/tools/{tid}", {})[0], 404)
        for bad in ({"name": ""}, {"name": "x", "version": "latest"}, {"name": "x", "cpe": "a b"}, {"name": 5}, [1]):
            self.assertEqual(self.call("POST", "/api/tools", bad)[0], 400, bad)

    def test_other_sites_are_refused(self):
        self.serve()
        self.assertEqual(self.call("GET", "/api/state", Host="evil.example")[0], 403)
        self.assertEqual(self.call("POST", "/api/tools", {"name": "x"}, X_Stackdash="")[0], 400)
        self.assertEqual(self.call("GET", "/../secalerts/http.py")[0], 404)
        self.assertEqual(self.store.tools(), [])

    def test_password(self):
        self.serve("s3cret")
        self.assertEqual(self.call("GET", "/")[0], 401)
        auth = lambda p: "Basic " + base64.b64encode(f"me:{p}".encode()).decode()
        self.assertEqual(self.call("GET", "/", Authorization=auth("wrong"))[0], 401)
        self.assertEqual(self.call("GET", "/", Authorization="Basic ???")[0], 401)
        self.assertEqual(self.call("GET", "/", Authorization=auth("s3cret"), Host="dash.internal")[0], 200)
        self.assertEqual(self.call("POST", "/api/check", {})[0], 401)

    def test_network_needs_password(self):
        with self.assertRaises(SystemExit):
            make_server(self.checker, "0.0.0.0", 0)


if __name__ == "__main__":
    unittest.main()
