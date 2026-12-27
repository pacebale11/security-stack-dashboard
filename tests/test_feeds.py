import unittest
import urllib.parse

from stackdash import feeds, match
from stackdash.catalog import watch_for
from stackdash.versions import AFFECTED, CHECK, NO


def nvd(cve="CVE-2026-1001", text="Something bad.", affected=(), cpes=(), **extra):
    c = {"id": cve, "published": "2026-12-20T00:00:00.000", "descriptions": [{"lang": "en", "value": text}], **extra}
    if affected:
        c["affected"] = [{"affectedData": list(affected)}]
    if cpes:
        c["configurations"] = [{"nodes": [{"cpeMatch": [{"vulnerable": True, **m} for m in cpes]}]}]
    return {"cve": c}


def product(name, *versions, vendor="Grafana", default="unaffected"):
    return {"vendor": vendor, "product": name, "defaultStatus": default,
            "versions": [{"status": "affected", **v} for v in versions]}


GRAFANA = watch_for("Grafana")


class Parsing(unittest.TestCase):
    def ask(self, item, version, watch=GRAFANA):
        rec = feeds.parse_nvd_item(item, watch)
        return rec and match.assess(version, rec["blocks"])

    def test_vendor_ranges(self):
        item = nvd(affected=[product("Grafana OSS", {"version": "13.0.0", "lessThan": "13.0.15"},
                                     {"version": "11.5.0", "lessThanOrEqual": "11.5.10"})])
        self.assertEqual(self.ask(item, "13.0.0"), AFFECTED)
        self.assertEqual(self.ask(item, "13.0.15"), NO)
        self.assertEqual(self.ask(item, "11.5.10"), AFFECTED)

    def test_other_product_of_same_vendor_is_left_out(self):
        item = nvd(text="A Grafana plugin leaks tokens.", affected=[product("Strava Datasource", {"version": "1.2.0"})])
        self.assertIsNone(feeds.parse_nvd_item(item, GRAFANA))

    def test_nvd_analysis_wins(self):
        item = nvd(affected=[product("Grafana", {"version": "1.0"})],
                   cpes=[{"criteria": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", "versionEndExcluding": "10.0.0"}])
        self.assertEqual(self.ask(item, "11.0.0"), NO)
        self.assertEqual(self.ask(item, "9.0.0"), AFFECTED)

    def test_platform_cpe_is_not_a_hit(self):
        item = nvd(cpes=[{"criteria": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", "vulnerable": False}])
        self.assertIsNone(feeds.parse_nvd_item(item, GRAFANA))

    def test_all_versions_is_uncertain(self):
        item = nvd(cpes=[{"criteria": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*"}])
        self.assertEqual(self.ask(item, "9.0.0"), CHECK)

    def test_text_only(self):
        self.assertEqual(self.ask(nvd(text="Grafana before 9 is bad."), "9.0.0"), CHECK)
        self.assertIsNone(feeds.parse_nvd_item(nvd(text="Uses my-grafana-thing."), GRAFANA))
        none = [product("n/a", {"version": "n/a"}, vendor="n/a")]
        self.assertEqual(self.ask(nvd(text="Grafana is bad.", affected=none), "9.0.0"), CHECK)

    def test_linux_style_default_affected(self):
        item = nvd(affected=[{"vendor": "Linux", "product": "Linux", "defaultStatus": "affected", "versions": [
            {"version": "5.4", "status": "affected"},
            {"version": "0", "lessThan": "5.4", "status": "unaffected"},
            {"version": "6.1.66", "lessThanOrEqual": "6.1.*", "status": "unaffected"},
            {"version": "6.6.5", "lessThanOrEqual": "6.6.*", "status": "unaffected"}]}])
        w = watch_for("Linux")
        self.assertEqual([self.ask(item, v, w) for v in ("4.19.1", "5.10.1", "6.1.60", "6.1.70", "6.6.10")],
                         [NO, AFFECTED, AFFECTED, NO, NO])
        self.assertEqual(match.fixed_version("6.1.60", feeds.parse_nvd_item(item, w)["blocks"]), "6.1.66")

    def test_go_names_packages_as_products(self):
        go = watch_for("golang")
        ranges = ({"version": "0", "lessThan": "1.26.10"}, {"version": "1.27.0-0", "lessThan": "1.27.3"})
        for vendor, name in (("Go standard library", "crypto/x509"), ("Go toolchain", "cmd/go")):
            item = nvd(text="Certificates are not checked.", affected=[product(name, *ranges, vendor=vendor)])
            self.assertEqual([self.ask(item, v, go) for v in ("1.26.9", "1.26.10", "1.27.0", "1.27.0rc1", "1.27.3")],
                             [AFFECTED, NO, AFFECTED, AFFECTED, NO])
        self.assertIsNone(feeds.parse_nvd_item(
            nvd(affected=[product("golang.org/x/net/http2", *ranges, vendor="golang.org/x/net")]), go))

    def test_look_alikes_are_left_out(self):
        for tool, vendor, name in (("Vault", "Spring", "Spring Vault"), ("Redis", "@langchain", "redis"),
                                   ("Python", "msgpack", "msgpack-python"), ("Node.js", "Auth0", "Auth0 Node JS")):
            item = nvd(text=f"{tool} is bad", affected=[product(name, {"version": "1.0"}, vendor=vendor)])
            self.assertIsNone(feeds.parse_nvd_item(item, watch_for(tool)), name)
        nexus = [product("Sonatype Nexus", {"version": "1.0"}, vendor="Sonatype")]
        self.assertEqual(self.ask(nvd(affected=nexus), "1.0", watch_for("Nexus")), AFFECTED)

    def test_repackaged_only(self):
        kc = watch_for("Keycloak")
        redhat = product("Red Hat build of Keycloak 26.4", {"version": "26.4-29", "lessThan": "*", "status": "unaffected"},
                         vendor="Red Hat", default="affected")
        self.assertEqual(self.ask(nvd(text="A flaw was found in Keycloak.", affected=[redhat]), "26.4.1", kc), CHECK)
        self.assertIsNone(feeds.parse_nvd_item(nvd(text="A flaw was found in Netty.", affected=[redhat]), kc))
        own = product("keycloak-services", {"version": "26.4.0", "lessThan": "26.4.2"}, vendor="Keycloak")
        self.assertEqual(self.ask(nvd(text="Keycloak is bad", affected=[redhat, own]), "26.4.2", kc), NO)

    def test_expression_and_changes(self):
        prom = watch_for("prometheus")
        item = nvd(affected=[product("prometheus", {"version": ">= 3.6.0, < 3.11.3"}, vendor="prometheus")])
        self.assertEqual([self.ask(item, v, prom) for v in ("3.7.0", "3.11.3")], [AFFECTED, NO])
        item = nvd(affected=[product("prometheus", {"version": "3.0", "changes": [{"at": "3.4", "status": "unaffected"}]})])
        self.assertEqual([self.ask(item, v, prom) for v in ("3.1.0", "3.4.0")], [AFFECTED, NO])

    def test_rejected_cve(self):
        self.assertIsNone(feeds.parse_nvd_item(nvd(text="Grafana", vulnStatus="Rejected"), GRAFANA))

    def test_unknown_tool_uses_its_name(self):
        w = watch_for("Nexus Repository Manager")
        self.assertEqual(w.cpes, ("*:nexus_repository_manager",))
        item = nvd(cpes=[{"criteria": "cpe:2.3:a:sonatype:nexus_repository_manager:3.1:*:*:*:*:*:*:*"}])
        self.assertEqual(self.ask(item, "3.1", w), AFFECTED)

    def test_headline(self):
        self.assertEqual(feeds.headline("Prometheus is an open-source monitoring system and database. Old versions leak. More."),
                         "Old versions leak")
        self.assertEqual(feeds.headline("A flaw was found in Keycloak. Tokens leak. More."), "Tokens leak")
        self.assertEqual(feeds.headline("Issue summary: Bad thing. Impact summary: x"), "Bad thing")

    def test_github(self):
        raw = {"ghsa_id": "GHSA-x", "cve_id": "CVE-2026-1001", "summary": "XSS in Grafana", "html_url": "https://github.com/a",
               "severity": "high", "published_at": "2026-12-20T00:00:00Z", "vulnerabilities": [
                   {"package": {"ecosystem": "go", "name": "github.com/grafana/grafana"},
                    "vulnerable_version_range": "<= 12.0.4", "first_patched_version": "12.0.5"},
                   {"package": {"ecosystem": "go", "name": "other"}, "vulnerable_version_range": "< 99"}]}
        got = feeds.parse_github([raw, {**raw, "withdrawn_at": "2026-12-21"}], GRAFANA.packages)
        self.assertEqual(len(got), 1)
        self.assertEqual(match.assess("12.0.4", got[0]["blocks"]), AFFECTED)
        self.assertEqual(match.assess("13.0", got[0]["blocks"]), NO)
        self.assertEqual(match.fixed_version("12.0.4", got[0]["blocks"]), "12.0.5")
        both = feeds.combine([feeds.parse_nvd_item(nvd(text="Grafana is bad."), GRAFANA), *got])["CVE-2026-1001"]
        self.assertEqual(both["title"], "XSS in Grafana")
        self.assertEqual(match.assess("13.0", both["blocks"]), NO)  # GitHub's clear answer settles it


class Fetching(unittest.TestCase):
    def client(self, answer):
        self.urls = []

        def get(url, headers=None, timeout=0):
            self.urls.append(url)
            return answer(url, urllib.parse.parse_qs(urllib.parse.urlsplit(url).query))
        return feeds.Client(get, sleep=lambda s: None)

    def test_pages(self):
        items = [nvd(f"CVE-2026-{1000 + i}", "Zed is bad") for i in range(5)]

        def answer(url, q):
            if "keywordSearch" not in q:
                return {"totalResults": 0, "vulnerabilities": []}
            at = int(q.get("startIndex", ["0"])[0])
            return {"totalResults": 5, "vulnerabilities": items[at:at + 2]}
        found, rejected, problems = self.client(answer).lookup(watch_for("Zed"))
        self.assertEqual((len(found), rejected, problems), (5, set(), []))

    def test_reads_what_the_project_reported(self):
        item = nvd(text="The tarfile module is bad.", affected=[
            product("CPython", {"version": "0", "lessThan": "3.13.2"}, vendor="Python Software Foundation")])

        def answer(url, q):
            mine = q.get("sourceIdentifier") == ["cna@python.org"] and "pubStartDate" in q
            return {"totalResults": int(mine), "vulnerabilities": [item] if mine else []}
        found, _, _ = self.client(answer).lookup(watch_for("Python"))
        self.assertEqual(list(found), ["CVE-2026-1001"])

    def test_huge_product_reads_recent_only(self):
        def answer(url, q):
            return {"totalResults": 0 if "pubStartDate" in q else 19000, "vulnerabilities": []}
        _, _, problems = self.client(answer).lookup(watch_for("Linux kernel"))
        self.assertIn("last 4 months", problems[0])

    def test_nvd_down_is_an_error(self):
        def answer(url, q):
            raise OSError("down")
        with self.assertRaises(feeds.SourceError):
            self.client(answer).lookup(GRAFANA)

    def test_github_down_is_only_a_note(self):
        def answer(url, q):
            if "api.github.com" in url:
                raise OSError("down")
            return {"totalResults": 1, "vulnerabilities": [nvd(text="Grafana is bad")]}
        found, _, problems = self.client(answer).lookup(GRAFANA)
        self.assertEqual((len(found), len(problems)), (1, 1))


if __name__ == "__main__":
    unittest.main()
