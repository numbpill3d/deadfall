"""AI and discovery safety tests. Offline: no provider or network is contacted."""
import os
import tempfile
from pathlib import Path

base = Path(tempfile.mkdtemp(prefix="deadfall-test-"))
os.environ["HUNT_BASE"] = str(base)
os.environ["DEADFALL_DB"] = str(base / "t.db")

from dfall import ai, core, discover  # noqa: E402

(base / "web").mkdir()
(base / "web" / "scope.md").write_text("## In scope\n- *.acme.com\n## Out of scope\n- admin.acme.com\n")
info = core.parse_scope(base / "web" / "scope.md")

red = ai.Redactor(True)
text = red("probe https://api.acme.com/v1 and admin.shop.acme.co.uk at 8.8.8.8")
assert "acme" not in text and "8.8.8.8" not in text, text
assert red.restore(text) == "probe https://api.acme.com/v1 and admin.shop.acme.co.uk at 8.8.8.8"
assert ai.Redactor(False)("api.acme.com") == "api.acme.com"

assets = {1: "https://api.acme.com/login", 2: "https://admin.acme.com/", 3: "https://evil.example/"}
findings = {7: {"id": 7}}
raw = {"summary": "s", "next_steps": ["a", 5], "priorities": [
    {"asset_id": 1, "vuln_class": "IDOR", "why": "w", "manual_test": "t", "confidence": "high"},
    {"asset_id": 2, "vuln_class": "x", "why": "w", "manual_test": "t", "confidence": "high"},
    {"asset_id": 3, "vuln_class": "x", "why": "w", "manual_test": "t", "confidence": "high"},
    {"asset_id": 99, "vuln_class": "x", "why": "w", "manual_test": "t", "confidence": "high"},
    {"asset": "https://new.acme.com", "vuln_class": "x"}, "junk"],
    "finding_notes": [{"finding_id": 7, "verdict": "bogus", "why": "w"}, {"finding_id": 8, "verdict": "likely-real"}]}
out = ai.validate(raw, assets, findings, info.scope, ai.Redactor(False))
assert [p["asset"] for p in out["priorities"]] == ["https://api.acme.com/login"], out["priorities"]
assert out["dropped"] == 6 and out["finding_notes"][0]["verdict"] == "needs-check" and out["next_steps"] == ["a"]
assert ai._extract('```json\n{"a": 1}\n```') == {"a": 1}
try:
    ai._extract("no json here")
    raise SystemExit("junk accepted")
except ai.AIError:
    pass

cfg = {"provider": "anthropic"}
assert ai.consent_needed("web", cfg) and not ai.consent_needed("web", {"provider": "ollama"})
assert not ai.consent_needed("web", {"provider": "openai-compatible", "base_url": "http://127.0.0.1:1234/v1"})
ai.CONFIG = base / "ai.json"
ai.save_config(cfg)
try:
    ai.analyze("web")
    raise SystemExit("cloud analysis ran without consent")
except core.NotAuthorized:
    pass
ai.grant_consent("web", cfg)
assert not ai.consent_needed("web", cfg)
try:
    ai.complete({"provider": "openai-compatible", "base_url": "http://127.0.0.1:9/v1"}, "s", "p")
    raise SystemExit("dead endpoint did not raise")
except ai.AIError:
    pass

prog = discover.normalize("intigriti", {"handle": "x", "name": "X", "url": "u", "status": "open", "max_bounty": {"value": 10},
    "targets": {"in_scope": [{"endpoint": "<your-own>.vendor.com", "type": "url"}, {"endpoint": "https://*.ok.test.com/*", "type": "url"},
                             {"endpoint": "api.test.com/v2/*", "type": "api"}, {"endpoint": "com.test.app", "type": "android"}],
                "out_of_scope": [{"endpoint": "api.*.test.com", "type": "url"}]}})
lines = discover.scope_lines(prog["in"], prog["out"])
assert "com.test.app" not in lines["in"], "mobile package must never become a host rule"
assert lines["out"] == [r"re:^api\..*\.test\.com$"]
assert prog["auto"] == 1 and core.classify_token("<your-own>.vendor.com")[0] == "manual"
assert discover.normalize("hackerone", {"handle": "c", "submission_state": "paused", "targets": {}}) is None
print("ai + discover tests: PASS")
assert discover.unenforceable(["/self-service-*", "re:^a.*$", "*.ok.com", "api.*.x.com"]) == ["/self-service-*", "api.*.x.com"]
print("unenforceable check: PASS")

# A host excluded under a non-web type must still be denied after import.
p2 = discover.normalize("hackerone", {"handle": "acme", "name": "Acme", "submission_state": "open", "offers_bounties": True,
    "targets": {"in_scope": [{"asset_identifier": "*.acme.com", "asset_type": "WILDCARD", "eligible_for_submission": True},
                             {"asset_identifier": "legacy.acme.com", "asset_type": "URL", "eligible_for_submission": False}],
                "out_of_scope": [{"asset_identifier": "status.acme.com", "asset_type": "OTHER"},
                                 {"asset_identifier": "Third-party services", "asset_type": "OTHER"}]}})
l2 = discover.scope_lines(p2["in"], p2["out"])
(base / "imp").mkdir()
(base / "imp" / "scope.md").write_text("## In scope\n" + "".join(f"- {t}\n" for t in l2["in"]) +
                                       "## Out of scope\n" + "".join(f"- {t}\n" for t in l2["out"]))
s2 = core.parse_scope(base / "imp" / "scope.md").scope
assert s2.in_scope_host("www.acme.com")
assert not s2.in_scope_host("status.acme.com"), "OTHER-typed exclusion leaked"
assert not s2.in_scope_host("legacy.acme.com"), "ineligible asset leaked"
assert "Third-party" not in " ".join(l2["out"])
r = ai.Redactor(True)
assert "app.js" in r("load app.js from api.acme.com") and str(Path.home()) not in r(f"{Path.home()}/x.sol")
ai_cfg = {"provider": "anthropic", "redact": False}
assert ai.consent_needed("web", ai_cfg), "turning redaction off must ask again"
print("import deny + consent level: PASS")
