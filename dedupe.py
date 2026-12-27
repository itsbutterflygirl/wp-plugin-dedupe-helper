#!/usr/bin/env python3
"""Dedupe helper: before reporting a WordPress plugin issue, check whether it
is already public or already fixed.

Sources (public, passive):
  - wordpress.org plugin API: current version + changelog section
  - your own notes file of known CVEs / advisories (JSON)

Usage:
    python3 dedupe.py <plugin-slug> --version 1.2.3 --keywords "stripe payment bypass"
    python3 dedupe.py <plugin-slug> --offline examples/plugin_info.json --keywords xss

Verdict is a triage aid, not proof: always read matching records yourself.
Only research plugins in a local lab / authorised scope.
"""
import argparse, json, re, sys, urllib.request

API = "https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&slug={slug}"

def fetch_plugin(slug):
    req = urllib.request.Request(API.format(slug=slug),
        headers={"User-Agent": "wp-plugin-dedupe-helper/1.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode("utf-8", "replace"))

def strip_html(text):
    return re.sub(r"<[^>]+>", " ", text or "")

def changelog_entries(info):
    """Split wp.org changelog HTML into [(version, text), ...] newest first."""
    html = (info.get("sections") or {}).get("changelog", "")
    parts = re.split(r"<h4[^>]*>\s*v?([\d][\d.]*)\s*</h4>", html)
    entries = []
    for i in range(1, len(parts) - 1, 2):
        entries.append((parts[i], strip_html(parts[i + 1]).strip()))
    return entries

def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:4])

def keyword_hits(text, keywords):
    low = text.lower()
    return [k for k in keywords if k.lower() in low]

SECURITY_WORDS = ["security", "xss", "csrf", "sql injection", "auth bypass",
    "privilege", "vulnerab", "cve-", "sanitiz", "escaping", "nonce", "permission"]

def analyse(info, tested_version, keywords, known=None):
    current = info.get("version")
    entries = changelog_entries(info)
    flags = []
    if tested_version and current and version_tuple(tested_version) < version_tuple(current):
        flags.append(f"STALE: tested {tested_version} < current {current} — retest on current before reporting.")
    matches = []
    for ver, text in entries:
        hits = keyword_hits(text, keywords)
        sec = keyword_hits(text, SECURITY_WORDS)
        if hits or sec:
            matches.append({"version": ver, "keyword_hits": hits,
                            "security_hits": sec, "excerpt": text[:220]})
    known_matches = []
    for rec in (known or []):
        if keyword_hits(json.dumps(rec), keywords):
            known_matches.append(rec)
    if known_matches:
        flags.append("KNOWN RECORD matches your keywords — read it; likely duplicate.")
    if any(m["keyword_hits"] for m in matches):
        flags.append("CHANGELOG mentions your keywords — check if already fixed.")
    verdict = "REVIEW MATCHES BEFORE REPORTING" if flags else "NO PUBLIC MATCH FOUND (still verify manually)"
    return {"plugin": info.get("name"), "slug": info.get("slug"),
            "current_version": current, "tested_version": tested_version,
            "verdict": verdict, "flags": flags,
            "changelog_matches": matches, "known_matches": known_matches}

def render(r):
    lines = [f"{r['plugin']} ({r['slug']}) — current {r['current_version']}, tested {r['tested_version']}",
             f"Verdict: {r['verdict']}"]
    lines += [f"  ! {f}" for f in r["flags"]]
    for m in r["changelog_matches"]:
        lines.append(f"  changelog {m['version']}: hits={m['keyword_hits'] or m['security_hits']} :: {m['excerpt']}")
    for k in r["known_matches"]:
        lines.append(f"  known record: {k}")
    return "\n".join(lines)

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("slug")
    p.add_argument("--version", help="version you tested in your lab")
    p.add_argument("--keywords", default="", help="comma-separated issue keywords")
    p.add_argument("--offline", help="saved wp.org API JSON file (no network)")
    p.add_argument("--known", help="JSON list of known CVE/advisory records")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    info = json.load(open(a.offline)) if a.offline else fetch_plugin(a.slug)
    known = json.load(open(a.known)) if a.known else []
    kw = [k.strip() for k in a.keywords.split(",") if k.strip()]
    r = analyse(info, a.version, kw, known)
    print(json.dumps(r, indent=2) if a.json else render(r))
    return 0

if __name__ == "__main__":
    sys.exit(main())
