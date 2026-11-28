"""Authorization tests. No network traffic leaves this machine."""
import os
import tempfile
from pathlib import Path

base = Path(tempfile.mkdtemp(prefix="deadfall-test-"))
os.environ["HUNT_BASE"] = str(base)
os.environ["DEADFALL_DB"] = str(base / "t.db")

from dfall import core  # noqa: E402


def make(name, body):
    (base / name).mkdir()
    (base / name / "scope.md").write_text(body)
    return core.parse_scope(base / name / "scope.md")


def arm(name):
    core.arm(name)


info = make("web", """## In scope
- exact.example.com — main
- *.wild.example.com
- https://app.example.net/
- https://path.example.org/only/here
- example.com:8443
- 0.0.0.0/0
- 8.8.8.0/24
## Out of scope
- admin.wild.example.com
""")
s = info.scope
assert s.in_scope_host("exact.example.com")
assert not s.in_scope_host("sub.exact.example.com"), "plain host must not admit subdomains"
assert s.in_scope_host("a.wild.example.com")
assert not s.in_scope_host("wild.example.com"), "wildcard must not admit apex"
assert not s.in_scope_host("admin.wild.example.com"), "deny wins"
assert not s.in_scope_host("x.admin.wild.example.com"), "deny covers children"
assert s.in_scope_host("https://app.example.net/x")
assert not s.in_scope_host("path.example.org"), "path-limited rule is manual"
assert not s.in_scope_host("example.com"), "port-limited rule is manual"
assert not s.in_scope_host("1.1.1.1"), "oversized CIDR refused"
assert s.in_scope_host("8.8.8.8")
assert not s.in_scope_host("exact.example.com.evil.test")
assert len(info.manual) == 3

code = make("audit", """## IN SCOPE (repo x/y @ abc, path src)
- src/adapters/midnight/MidnightAdapter.sol
- src/adapters/midnight/interfaces/*
## OUT OF SCOPE
- morpho-org/midnight (dependency)
- Vault V2 core
""")
assert not code.network, "source paths must never become network targets"
assert core.posture("audit")[0] == "CODE"

assert core.posture("web")[0] == "UNARMED"
for name in ("web", "audit"):
    try:
        core.Gate(name)
        raise SystemExit(f"{name}: gate opened without arming")
    except core.NotAuthorized:
        pass
arm("web")
gate = core.Gate("web")
assert core.posture("web")[0] == "ARMED"
assert not gate._ip_ok("127.0.0.1"), "loopback needs an explicit rule"
assert not gate._ip_ok("10.1.2.3")
assert not gate._ip_ok("169.254.169.254"), "cloud metadata refused"
assert not gate._ip_ok("::ffff:127.0.0.1"), "mapped loopback refused"
assert gate._ip_ok("8.8.8.8")
assert not gate.allow("https://not-in-scope.invalid/")

with (base / "web" / "scope.md").open("a") as fh:
    fh.write("- extra.example.com\n")
assert core.posture("web")[0] == "STALE", "editing scope must disarm"
try:
    core.Gate("web")
    raise SystemExit("stale scope opened the gate")
except core.NotAuthorized:
    pass

make("loop", "## In scope\n- 127.0.0.1\n")
cfg = core.load_cfg("loop")
cfg["seeds"] = ["http://127.0.0.1:18999"]
core.save_cfg("loop", cfg)
arm("loop")
lg = core.Gate("loop")
assert lg.allow("http://127.0.0.1:18999/x"), "seeded origin allowed"
for other in ("http://127.0.0.1:3000/", "http://127.0.0.1:8080/", "https://127.0.0.1:631/", "127.0.0.1", "http://127.0.0.1/"):
    assert not lg.allow(other), f"unseeded local service reachable: {other}"
    assert not lg.in_scope(other), f"unseeded local result accepted: {other}"
assert not lg.is_public_host("127.0.0.1")

make("bad","## In scope\n- ok.example.com\n## Out of scope\n- api.*.example.com\n")
assert core.posture("bad")[0] == "BLOCKED", "unenforceable deny must block"
print("gate tests: PASS")

# Arming records rate and seeds; raising rate or changing seeds needs a re-arm, lowering is fine.
make("rated", "## In scope\n- rated.example.com\n")
cfg = core.load_cfg("rated"); cfg["rate"] = 10; core.save_cfg("rated", cfg); core.arm("rated")
assert core.posture("rated")[0] == "ARMED"
cfg = core.load_cfg("rated"); cfg["rate"] = 5; core.save_cfg("rated", cfg)
assert core.posture("rated")[0] == "ARMED", "lowering rate must not disarm"
cfg["rate"] = 50; core.save_cfg("rated", cfg)
assert core.posture("rated")[0] == "STALE", "raising rate past armed rate must disarm"
cfg["rate"] = 10; cfg["seeds"] = ["http://127.0.0.1:3000"]; core.save_cfg("rated", cfg)
assert core.posture("rated")[0] == "STALE", "new seed after arming must disarm"
assert core.valid_header("X-Bug-Bounty: me") and not core.valid_header("X: a\r\nHost: evil") and not core.valid_header("bad name: x")
print("arm record tests: PASS")
