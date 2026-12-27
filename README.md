<div align="center">

# 🔁 wp-plugin-dedupe-helper 🦋

### Prove a WordPress plugin issue isn't already public or fixed — before you report it.

![Python](https://img.shields.io/badge/Python-3-3776AB?style=flat-square&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-e63b7a?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-6_tests_passing-2dd4ee?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-7a3be6?style=flat-square)

**By [Himanshu Kumari](https://itsbutterflygirl.github.io)** · Ethical Hacker · [GitHub](https://github.com/itsbutterflygirl) · [Credits & Reviews](https://itsbutterflygirl.github.io/credits.html)

</div>

---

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

---

<div align="center">

Built by [**Himanshu Kumari 🦋**](https://itsbutterflygirl.github.io) — ethical hacker & cybersecurity researcher.
Authorized testing only · Proof, not promises.

[🌐 Portfolio](https://itsbutterflygirl.github.io) · [🏆 Credits & Reviews](https://itsbutterflygirl.github.io/credits.html) · [⭐ Work With Me](https://github.com/itsbutterflygirl/itsbutterflygirl/issues/1)

</div>
