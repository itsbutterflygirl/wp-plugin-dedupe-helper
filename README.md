# wp-plugin-dedupe-helper 🦋

Before reporting a WordPress plugin issue, check it is not already public or already fixed. This CLI pulls the **public wordpress.org plugin API** (current version + changelog), flags stale tested versions, and matches your issue keywords against changelog entries and your own known-CVE notes.

Passive public data only — no testing of live sites. Research belongs in a local lab or authorised scope.

## Usage

```bash
# live public lookup
python3 dedupe.py <plugin-slug> --version 1.2.3 --keywords "stripe,payment bypass"

# offline from saved API JSON + your known-records file
python3 dedupe.py example-plugin --offline examples/plugin_info.json \
    --version 1.9.0 --keywords "stored xss" --known examples/known.json
```

## Demo output

```
Example Plugin (example-plugin) — current 2.0.0, tested 1.9.0
Verdict: REVIEW MATCHES BEFORE REPORTING
  ! STALE: tested 1.9.0 < current 2.0.0 — retest on current before reporting.
  ! KNOWN RECORD matches your keywords — read it; likely duplicate.
  ! CHANGELOG mentions your keywords — check if already fixed.
  changelog 2.0.0: hits=['stored xss'] :: Security: fixed stored XSS in settings page (CVE-2026-0000).
```

## What it checks

- Tested version vs current wp.org version (stale = kill or retest)
- Changelog entries matching your keywords or security-fix language
- Your own `known.json` list of CVE/advisory records

The verdict is triage, not proof — read matching records yourself (Patchstack / Wordfence databases too) before drafting a report.

## Tests

```bash
python3 -m pytest tests/ -q
```

By [Himanshu Kumari](https://itsbutterflygirl.github.io) — cybersecurity researcher.
