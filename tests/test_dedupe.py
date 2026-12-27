import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from dedupe import analyse, changelog_entries, version_tuple

INFO = json.load(open(os.path.join(os.path.dirname(__file__), "..", "examples", "plugin_info.json")))
KNOWN = json.load(open(os.path.join(os.path.dirname(__file__), "..", "examples", "known.json")))

def test_changelog_parse():
    e = changelog_entries(INFO)
    assert [v for v, _ in e] == ["2.0.0", "1.9.0"]
    assert "stored XSS" in e[0][1]

def test_stale_version_flagged():
    r = analyse(INFO, "1.9.0", ["export"])
    assert any(f.startswith("STALE") for f in r["flags"])

def test_keyword_match_flagged():
    r = analyse(INFO, "2.0.0", ["stored xss"])
    assert any("CHANGELOG" in f for f in r["flags"])

def test_known_record_match():
    r = analyse(INFO, "2.0.0", ["stored xss"], KNOWN)
    assert r["known_matches"] and "REVIEW" in r["verdict"]

def test_clean_verdict():
    r = analyse(INFO, "2.0.0", ["payment bypass"])
    assert not any("CHANGELOG" in f or "KNOWN" in f for f in r["flags"])

def test_version_tuple():
    assert version_tuple("3.7.3.1") > version_tuple("3.7.3")
