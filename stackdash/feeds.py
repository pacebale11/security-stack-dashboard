"""Look up everything public databases say about one tool.

NVD is the main source, because each record carries the affected version ranges (NVD's own
analysis, or the vendor's while NVD's is pending). GitHub advisories add packages; CISA KEV and
cvemon say which CVEs are exploited or trending. The parse_* functions are pure, for tests.
"""
from __future__ import annotations

import logging
import os
import re
import time
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone

from secalerts import http, sources

from . import versions
from .catalog import Watch, norm

log = logging.getLogger(__name__)

RECENT_DAYS = 119   # NVD allows at most 120 days per date filter
PAGE = 2000
HUGE = 6000         # products with more CVEs than this (the Linux kernel) get recent ones only
MAX_PAGES = 6
NO_GITHUB = "GitHub advisories could not be read, so only NVD was used."
UNSTATED = {"", "n/a", "na", "-", "*", "all", "all versions", "unspecified", "unknown", "0"}


class SourceError(Exception):
    pass


# --------------------------------------------------------------- parsing ---
def _cpe_matches(criteria: str, cpes: tuple[str, ...]) -> bool:
    parts = re.split(r"(?<!\\):", criteria)
    if len(parts) < 6:
        return False
    part, vendor, product = parts[2:5]
    for c in cpes:
        want = c.split(":")
        w_part, w_vendor, w_product = want if len(want) == 3 else ("*", *want)
        if w_part in ("*", part) and w_vendor in ("*", vendor) and w_product == product:
            return True
    return False


def nvd_block(cve: dict, watch: Watch) -> dict | None:
    """Affected ranges from NVD's own analysis."""
    ranges, names = [], set()
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                criteria = m.get("criteria") or ""
                if not m.get("vulnerable") or not _cpe_matches(criteria, watch.cpes):
                    continue
                parts = re.split(r"(?<!\\):", criteria)
                names.add(parts[4].replace("_", " "))
                version, update = parts[5].replace("\\", ""), parts[6].replace("\\", "") if len(parts) > 6 else "*"
                if version not in ("*", "-"):
                    ranges.append(versions.make_range(exact=version + (f"-{update}" if update not in ("*", "-") else "")))
                    continue
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                end = m.get("versionEndIncluding") or m.get("versionEndExcluding")
                ranges.append(versions.make_range(start, "versionStartIncluding" in m, end, "versionEndIncluding" in m))
    if not ranges:
        return None
    return {"source": "nvd", "names": sorted(names), "default": "no", "ranges": _unique(ranges), "not": []}


def _unique(items: list[dict]) -> list[dict]:
    out: list[dict] = []
    for i in items:
        if i not in out:
            out.append(i)
    return out


def _vendor_range(v: dict) -> dict | None:
    """One entry of a CVE record's version list. {} means "stated, but not usable"."""
    if v.get("versionType") == "git":
        return None
    text = str(v.get("version") or "").strip()
    less, less_eq = v.get("lessThan"), v.get("lessThanOrEqual")
    fixed = next((c.get("at") for c in v.get("changes") or [] if c.get("status") == "unaffected"), None)
    end = fixed or less or less_eq
    if end and end not in ("*", "unspecified"):
        start = None if text.lower() in UNSTATED else text
        return versions.make_range(start, True, str(end), not fixed and not less)
    if text.lower() in UNSTATED:
        return {}
    if end == "*":
        return versions.make_range(text)
    expr = versions.parse_expression(text)
    if expr is not None:
        return expr
    if re.search(r"[\s,<>]", text):
        return {}
    return versions.make_range(exact=text)


def _is_tool(d: dict, watch: Watch) -> bool:
    """Is this product in a CVE record the tool we are looking for?"""
    vendor, product = norm(d.get("vendor")), norm(d.get("product"))
    if vendor in watch.vendors:
        return True
    if str(d.get("vendor") or "").startswith("@"):
        return False  # an npm scope: "@langchain redis" is a client, not Redis
    names = {product, f"{vendor} {product}".strip()}
    if not watch.known and vendor and product.startswith(vendor + " "):
        names.add(product[len(vendor) + 1:])  # "Sonatype Nexus Repository"; for known tools this finds "Spring Vault"
    return bool(names & watch.products)


def vendor_blocks(cve: dict, watch: Watch) -> tuple[list[dict], bool]:
    """(ranges the vendor states for this tool, whether the record names any product at all)."""
    blocks, named, repackaged = [], False, False
    for source in cve.get("affected") or []:
        for d in source.get("affectedData") or []:
            if norm(d.get("product")) in ("", "n a", "unspecified"):
                continue
            named = True
            if not _is_tool(d, watch):
                repackaged |= norm(d.get("product")).startswith(watch.downstream) if watch.downstream else False
                continue
            hit, clear = [], []
            for v in d.get("versions") or []:
                r = _vendor_range(v)
                if r is None:
                    continue
                if v.get("status") == "affected":
                    hit.append(r)
                elif v.get("status") == "unaffected" and r:
                    clear.append(r)
            default = "affected" if d.get("defaultStatus") == "affected" and (hit or clear) else "no"
            blocks.append({"source": "vendor", "names": [str(d.get("product"))[:80]], "default": default,
                           "ranges": _unique(hit), "not": _unique(clear)})
    # Only a repackaged version is listed: the text decides, as if no product was named.
    return blocks, named and not (repackaged and not blocks)


def mentions(text: str, word: str) -> bool:
    return bool(word) and re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", text or "", re.I) is not None


_INTRO = re.compile(r"^[\w .,:()/-]{1,80}? (?:is an?|is the|are) (?:\w|-)+")


def headline(text: str, limit: int = 160) -> str:
    """The first sentence that says something, since NVD records have no title."""
    text = re.sub(r"\s+", " ", text or "").strip()
    text = re.sub(r"^issue summary:\s*", "", text, flags=re.I)
    sentences = re.split(r"(?<=[a-z0-9)\]'\"])\. (?=[A-Z])", text)
    if len(sentences) > 1 and _INTRO.match(sentences[0]) and re.search(
            r"open[- ]source|platform|database|toolkit|framework|system|library|server for", sentences[0], re.I):
        sentences = sentences[1:]  # "Prometheus is an open-source monitoring system."
    if len(sentences) > 1 and re.fullmatch(r"A (?:flaw|vulnerability) was (?:found|discovered) in .{1,40}", sentences[0]):
        sentences = sentences[1:]  # "A flaw was found in Keycloak."
    first = sentences[0].rstrip(".")
    return first if len(first) <= limit else first[:limit].rsplit(" ", 1)[0] + "…"


def parse_nvd_item(item: dict, watch: Watch) -> dict | None:
    """One NVD result -> a record for this tool, or None if it is about something else."""
    found = sources.parse_nvd({"vulnerabilities": [item]})
    if not found:
        return None
    cve, f = item["cve"], found[0]
    text = next((d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    own = nvd_block(cve, watch)
    vendor, named = vendor_blocks(cve, watch)
    blocks = [own] if own else vendor
    if not blocks:
        if named or cve.get("configurations") or not mentions(text, watch.keyword):
            return None  # it names the affected products, and ours is not one of them
        blocks = [{"source": "text", "names": [], "default": "no", "ranges": [], "not": []}]
    return {"key": f.key, "cve": f.cve, "title": headline(text), "summary": text[:900], "severity": f.severity,
            "cvss": f.cvss, "published": f.published, "links": {"nvd": f.url}, "blocks": blocks}


def parse_github(items: list[dict], packages: tuple[str, ...]) -> list[dict]:
    wanted = {p.lower() for p in packages}
    out = []
    for raw, f in zip(items, sources.parse_ghsa(items)):
        if raw.get("withdrawn_at"):
            continue
        ranges, names = [], set()
        for v in raw.get("vulnerabilities") or []:
            pkg = v.get("package") or {}
            if f"{pkg.get('ecosystem')}:{pkg.get('name')}".lower() not in wanted:
                continue
            names.add(pkg["name"])
            r = versions.parse_expression(v.get("vulnerable_version_range") or "")
            patched = v.get("first_patched_version")
            if isinstance(patched, dict):
                patched = patched.get("identifier")
            if r is not None and patched and "exact" not in r and r.get("end_incl", True):
                r["end"], r["end_incl"] = patched, False  # "<= 1.2" fixed in 1.3
            ranges.append(r or {})
        if ranges:
            out.append({"key": f.key, "cve": f.cve, "title": f.title[:200], "summary": f.summary, "severity": f.severity,
                        "cvss": f.cvss, "published": f.published, "links": {"github": f.url},
                        "blocks": [{"source": "github", "names": sorted(names), "default": "no",
                                    "ranges": _unique(ranges), "not": []}]})
    return out


def combine(records: list[dict]) -> dict[str, dict]:
    """Join what several sources say about the same CVE."""
    out: dict[str, dict] = {}
    for r in records:
        have = out.get(r["key"])
        if have is None:
            out[r["key"]] = r
            continue
        have["links"].update(r["links"])
        have["blocks"] += [b for b in r["blocks"] if b not in have["blocks"]]
        if "github" in r["links"]:
            have["title"] = r["title"]  # GitHub writes real headlines
        have["severity"] = have["severity"] or r["severity"]
        have["cvss"] = have["cvss"] or r["cvss"]
    return out


# -------------------------------------------------------------- fetching ---
class Client:
    """NVD with its rate limit respected: 5 requests per 30 seconds without a key."""

    def __init__(self, get_json=http.get_json, sleep=time.sleep):
        self.get_json, self.sleep = get_json, sleep
        self._last = 0.0

    def nvd(self, **params) -> dict:
        key = os.environ.get("NVD_API_KEY")
        url = f"{sources.NVD_API}?{urllib.parse.urlencode(params, safe=':*')}"
        if "keywordSearch" in params:
            url += "&keywordExactMatch"
        error: Exception | None = None
        for attempt in range(4):
            wait = (0.7 if key else 6.2) - (time.monotonic() - self._last)
            if wait > 0 and self._last:
                self.sleep(wait)
            try:
                return self.get_json(url, {"apiKey": key} if key else {}, timeout=120)
            except (OSError, ValueError) as e:  # URLError and HTTPError are OSErrors
                error = e
                if isinstance(e, urllib.error.HTTPError) and e.code == 404:
                    break
                self.sleep(5 * (attempt + 1))
            finally:
                self._last = time.monotonic()
        raise SourceError(f"NVD did not answer ({error})")

    def _pages(self, first: dict, **params) -> list[dict]:
        items = list(first.get("vulnerabilities") or [])
        total = int(first.get("totalResults") or 0)
        for _ in range(MAX_PAGES - 1):
            if len(items) >= total:
                break
            more = self.nvd(**params, startIndex=len(items)).get("vulnerabilities") or []
            if not more:
                break
            items += more
        if len(items) < total:
            raise SourceError(f"NVD has {total} results and only {len(items)} could be read")
        return items

    def lookup(self, watch: Watch, now: datetime | None = None) -> tuple[dict[str, dict], set[str], list[str]]:
        """(records for the tool, CVEs checked and found to be about something else, problems)."""
        now = now or datetime.now(timezone.utc)
        fmt = "%Y-%m-%dT%H:%M:%S.000Z"
        recent = {"pubStartDate": (now - timedelta(days=RECENT_DAYS)).strftime(fmt), "pubEndDate": now.strftime(fmt)}
        items: list[dict] = []
        problems: list[str] = []
        for cpe in watch.cpes:
            params = {"virtualMatchString": "cpe:2.3:" + (cpe if cpe.count(":") == 2 else
                                                          ("*:" if cpe.startswith("*") else "a:") + cpe)}
            first = self.nvd(**params, resultsPerPage=PAGE)
            if int(first.get("totalResults") or 0) > HUGE:
                params |= recent
                problems.append("This product has too many CVEs to read in full, so only the last 4 months are checked.")
                first = self.nvd(**params, resultsPerPage=PAGE)
            items += self._pages(first, **params, resultsPerPage=PAGE)
        if watch.keyword:  # new CVEs that NVD has not linked to a product yet
            params = {"keywordSearch": watch.keyword, **recent, "resultsPerPage": PAGE}
            items += self._pages(self.nvd(**params), **params)

        for reporter in watch.reporters:
            params = {"sourceIdentifier": reporter, **recent, "resultsPerPage": PAGE}
            items += self._pages(self.nvd(**params), **params)

        records, rejected = [], set()
        for item in items:
            cve = str(((item or {}).get("cve") or {}).get("id") or "").upper()
            rec = parse_nvd_item(item, watch)
            if rec:
                records.append(rec)
            elif cve:
                rejected.add(cve)
        for pkg in watch.packages:
            try:
                records += self.github(pkg)
            except (OSError, ValueError) as e:
                log.warning("github %s: %s", pkg, e)
                problems.append(NO_GITHUB)
        found = combine(records)
        return found, rejected - set(found), sorted(set(problems))

    def github(self, package: str) -> list[dict]:
        ecosystem, name = package.split(":", 1)
        query = urllib.parse.urlencode({"type": "reviewed", "ecosystem": ecosystem, "affects": name, "per_page": 100})
        return parse_github(self.get_json(f"{sources.GHSA_API}?{query}", http.github_headers()), (package,))

    def signals(self) -> tuple[dict | None, dict | None, list[str]]:
        """(exploited CVEs, trending CVEs, problems). None means "keep what we had"."""
        kev = trending = None
        problems = []
        try:
            kev = {f.key: {"added": f.published, "ransomware": f.ransomware, "advisory": f.advisory, "name": f.title}
                   for f in sources.parse_kev(self.get_json(sources.KEV_JSON), since_days=100_000)}
        except Exception as e:
            log.warning("cisa_kev: %s", e)
            problems.append("The CISA exploited list could not be read.")
        try:
            trending = {f.key: {"hype": f.hype, "url": f.url,
                                "text": re.sub(r"^.*?Hype Score:\s*[\d.]+\s*-\s*", "", f.summary)}
                        for f in sources.fetch_cvemon() if f.cve}
        except Exception as e:
            log.warning("cvemon: %s", e)
            problems.append("The trending list could not be read.")
        return kev, trending, problems


def from_trending(trending: dict, watch: Watch, known: set[str]) -> list[dict]:
    """Trending CVEs that mention the tool before NVD has them."""
    return [{"key": k, "cve": k, "title": headline(t["text"]) or k, "summary": t["text"], "severity": None, "cvss": None,
             "published": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"), "links": {"cvemon": t["url"]},
             "blocks": [{"source": "text", "names": [], "default": "no", "ranges": [], "not": []}]}
            for k, t in trending.items() if k not in known and mentions(t["text"], watch.keyword)]
