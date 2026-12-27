"""Decide which findings touch which tools."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from secalerts import engine
from secalerts.models import Finding

from . import versions
from .versions import AFFECTED, CHECK, NO

UNSURE_DAYS = 365      # an old CVE that can't be checked is noise, a recent one is worth a look
NO_VERSION_DAYS = 120


def assess_block(version: str, b: dict) -> str:
    mine = versions.parse(version)
    if mine is None:
        return CHECK
    known = [r for r in b["ranges"] if r]
    vague = len(known) < len(b["ranges"])
    cleared = [versions.in_range(mine, r) for r in b["not"] if r]
    if AFFECTED in cleared:  # inside a range the vendor calls unaffected
        return NO
    if b["default"] == "affected":
        return CHECK if CHECK in cleared else AFFECTED
    if not known:
        return CHECK
    got = versions.assess(version, known, loose_exact=b["source"] == "vendor")
    return CHECK if got == NO and vague else got


def assess(version: str, blocks: list[dict]) -> str:
    results = [assess_block(version, b) for b in blocks]
    if AFFECTED in results:
        return AFFECTED
    if CHECK in results and not _has_solid_no(blocks, results):
        return CHECK
    return NO if results else CHECK


def _has_solid_no(blocks: list[dict], results: list[str]) -> bool:
    """A clear "no" from one source settles it only if the unsure one is a different source."""
    unsure = {b["source"] for b, r in zip(blocks, results) if r == CHECK}
    clear = {b["source"] for b, r in zip(blocks, results) if r == NO}
    return bool(clear - unsure)


def fixed_version(version: str, blocks: list[dict]) -> str:
    mine = versions.parse(version)
    if mine is None:
        return ""
    options = [versions.fixed_in(version, b["ranges"]) for b in blocks if assess_block(version, b) != NO]
    for b in blocks:
        if b["default"] == "affected":
            starts = [(versions.parse(r.get("start") or r.get("exact")), r.get("start") or r.get("exact")) for r in b["not"]]
            later = [(v, s) for v, s in starts if v and mine < v]
            if later:
                options.append(min(later, key=lambda x: x[0].key())[1])
    options = [o for o in options if o]
    # Sources can disagree; the highest is the one that satisfies all of them.
    return max(options, key=lambda o: versions.parse(o).key()) if options else ""


def _age_days(stamp: str | None, now: datetime) -> float:
    try:
        when = datetime.fromisoformat((stamp or "").replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    return (now - (when if when.tzinfo else when.replace(tzinfo=timezone.utc))) / timedelta(days=1)


def findings(tools: list[dict], records: dict[str, dict[str, dict]], kev: dict, trending: dict,
             handled: dict[str, str] | None = None, now: datetime | None = None) -> list[dict]:
    """tools need id, name, version, env, watch; records are {watch: {cve: record}}."""
    now = now or datetime.now(timezone.utc)
    handled = handled or {}
    out: dict[str, dict] = {}
    for tool in tools:
        for key, r in records.get(tool["watch"], {}).items():
            status = assess(tool["version"], r["blocks"])
            age = _age_days(r["published"], now)
            if status == NO or status == CHECK and age > (UNSURE_DAYS if tool["version"] else NO_VERSION_DAYS):
                continue
            f = out.get(key)
            if f is None:
                k, t = kev.get(key), trending.get(key)
                links = {**r["links"], **({"cvemon": t["url"]} if t else {})}
                if k:
                    links["cisa_kev"] = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                f = out[key] = {
                    "key": key, "cve": r["cve"], "title": r["title"] or key, "summary": r["summary"],
                    "severity": {"moderate": "medium"}.get(r["severity"], r["severity"]), "cvss": r["cvss"],
                    "published": r["published"], "first_seen": r.get("first_seen"), "links": links,
                    "exploited": bool(k), "exploited_at": k["added"] if k else None,
                    "ransomware": bool(k and k["ransomware"]), "advisory": k["advisory"] if k else "",
                    "hype": t["hype"] if t else None, "hits": [],
                }
                done = handled.get(key)
                # Newly exploited after you set it aside: bring it back.
                f["handled"] = bool(done) and not (k and (k["added"] or "") > done[:10])
                f["score"] = engine.score(as_finding(f))
            why = ""
            if status == CHECK:
                why = ("text" if all(b["source"] == "text" for b in r["blocks"]) else
                       "version" if versions.parse(tool["version"]) else "no_version")
            f["hits"].append({"tool": tool["id"], "status": status, "why": why, "fixed": fixed_version(tool["version"], r["blocks"]),
                              "names": sorted({n for b in r["blocks"] for n in b["names"]
                                               if assess_block(tool["version"], b) != NO})[:4]})
    for f in out.values():
        f["status"] = AFFECTED if any(h["status"] == AFFECTED for h in f["hits"]) else CHECK
    return sorted(out.values(), key=lambda f: (f["score"], f["published"] or ""), reverse=True)


def label(tool: dict) -> str:
    return " ".join(x for x in (tool["name"], tool["version"], f"({tool['env']})" if tool["env"] else "") if x)


def as_finding(f: dict, tools: dict[int, dict] | None = None) -> Finding:
    """The alert program's own type, so its scoring and Slack messages can be reused."""
    out = Finding(key=f["key"], cve=f["cve"], title=f["title"], url=f["links"].get("nvd") or next(iter(f["links"].values()), ""),
                  summary=f["summary"], sources=set(f["links"]), links=dict(f["links"]), hype=f["hype"],
                  in_kev=f["exploited"], ransomware=f["ransomware"], severity=f["severity"], cvss=f["cvss"],
                  advisory=f["advisory"], score=f.get("score", 0.0))
    for h in f["hits"] if tools else []:
        tool = tools[h["tool"]]
        out.watch_hits.append(label(tool) + ("" if h["status"] == AFFECTED else " - check version"))
        if h["fixed"]:
            out.fixed_in[tool["name"]] = h["fixed"]
    return out
