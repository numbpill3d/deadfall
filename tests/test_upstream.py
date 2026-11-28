"""Upstream change alerts against a fake local dataset. No network."""
import json, os, sys, time
import tempfile
F = tempfile.mkdtemp(prefix="deadfall-upstream-")
os.environ["HUNT_BASE"] = F + "/targets"; os.environ["DEADFALL_DB"] = F + "/d.db"
os.environ["DEADFALL_DISCOVER_SOURCE"] = "file://" + F + "/{}.json"
os.makedirs(F + "/targets", exist_ok=True)
from dfall import discover, core, pipeline
sent = []
pipeline.notify = lambda title, body, critical=False: sent.append((title, critical))
def write(h1):
    for p in discover.PLATFORMS:
        json.dump(h1 if p == "hackerone" else [], open(f"{F}/{p}.json", "w"))
def prog(handle, ins, outs=()):
    return {"handle": handle, "name": handle.title(), "submission_state": "open", "offers_bounties": True,
            "url": f"https://hackerone.com/{handle}",
            "targets": {"in_scope": [{"asset_identifier": a, "asset_type": "WILDCARD" if a.startswith("*") else "URL", "eligible_for_submission": True} for a in ins],
                        "out_of_scope": [{"asset_identifier": a, "asset_type": "URL"} for a in outs]}}
write([prog("alpha", ["*.alpha.test", "app.alpha.test"]), prog("beta", ["*.beta.test"])])
discover.sync()
assert discover.search(q="kind") == [], "keyword must not match JSON keys"
a = discover.import_program("hackerone:alpha"); b = discover.import_program("hackerone:beta")
core.arm(a); core.arm(b)
cfg = core.load_cfg(a); cfg["watch"] = True; core.save_cfg(a, cfg)
discover.save_alert({"bounty": "paid", "kind": "any", "min_auto": 1})
time.sleep(1.2)
# alpha shrinks (asset removed + new exclusion); beta grows; gamma appears
write([prog("alpha", ["*.alpha.test"], ["admin.alpha.test"]), prog("beta", ["*.beta.test", "api.beta.test"]),
       prog("gamma", ["*.gamma.test"])])
discover.sync()
cfg_a = core.load_cfg(a)
print("alpha:", core.posture(a)[0], "watch", cfg_a["watch"], "upstream file", (core.eng_dir(a) / "scope.upstream.md").exists())
print("beta:", core.posture(b)[0])
print("scope.md untouched:", "app.alpha.test" in (core.eng_dir(a) / "scope.md").read_text())
print("notifications:", sent)
assert core.posture(a)[0] == "UNARMED" and not cfg_a["watch"], "shrink must disarm"
assert core.posture(b)[0] == "ARMED", "growth must not change arm state"
assert any("disarmed" in t and c for t, c in sent) and any("1 new program" in t for t, c in sent)
time.sleep(1.2)
discover.sync()
assert len(sent) == 3, f"repeat alerts: {sent}"
write([prog("beta", ["*.beta.test", "api.beta.test"])])
discover.sync()
print("beta after alpha closes:", core.posture(b)[0], "| last:", sent[-1])
print("upstream alerts: PASS")
assert any("alpha" in t for t, c in sent[3:]), f"closed program not reported: {sent}"
assert core.posture(b)[0] == "ARMED"
print("closure reported: PASS")

# A STALE target must also lose its arm record on shrink, or lowering the rate would re-arm it.
write([prog("delta", ["*.delta.test", "www.delta.test"])])
discover.sync()
d = discover.import_program("hackerone:delta"); core.arm(d)
cfg = core.load_cfg(d); cfg["rate"] = 50; core.save_cfg(d, cfg)
assert core.posture(d)[0] == "STALE"
write([prog("delta", ["*.delta.test"])])
discover.sync()
cfg = core.load_cfg(d); cfg["rate"] = 10; core.save_cfg(d, cfg)
assert core.posture(d)[0] == "UNARMED", "stale target re-armed after upstream shrink"
print("stale shrink: PASS")
