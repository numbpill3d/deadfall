"""Deadfall core: paths, authorization gate, state store, read models."""
from __future__ import annotations

import concurrent.futures as futures
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
DATA = ROOT / "data"
WORDLISTS = ROOT / "wordlists"
TEMPLATES = DATA / "nuclei-templates"
TARGETS = Path(os.environ.get("HUNT_BASE", Path.home() / "Targets"))
DB_PATH = Path(os.environ.get("DEADFALL_DB", DATA / "deadfall.db"))
SCOPE_ENGINE = Path(os.environ.get("DEADFALL_SCOPE_ENGINE", Path.home() / "tools/Claude-BugHunter/engine/scope.py"))
PORT = int(os.environ.get("DEADFALL_PORT", "8737"))
CONFIG_NAME = ".deadfall.json"
SEVERITIES = ("critical", "high", "medium", "low", "info")
TRIAGE = ("new", "triaging", "valid", "reported", "dupe", "fp")
TOOLS = ("subfinder", "dnsx", "httpx", "naabu", "katana", "nuclei", "ffuf", "gau",
         "dalfox", "interactsh-client", "arjun", "wafw00f", "uro", "semgrep",
         "anew", "unfurl", "qsreplace")
SYSTEM_TOOLS = ("gitleaks", "trufflehog", "nmap", "sqlmap", "jq")
DEFAULTS = {"rate": 10, "headers": [], "seeds": [], "watch": False, "repos": [], "armed": None}

_HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]")


class NotAuthorized(Exception):
    """Raised whenever active work is not explicitly authorized. Always fail closed."""


def clean(value, limit: int = 300) -> str:
    """Target-controlled text must never carry terminal escapes or bidi tricks."""
    return _CTRL.sub(" ", str(value if value is not None else ""))[:limit].strip()


def _engine():
    if not SCOPE_ENGINE.exists():
        raise NotAuthorized(f"scope engine missing: {SCOPE_ENGINE}")
    spec = importlib.util.spec_from_file_location("cbh_scope", SCOPE_ENGINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for attr in ("Scope", "_section_of", "_match", "_host_of"):
        if not hasattr(mod, attr):
            raise NotAuthorized(f"scope engine API changed: {attr} missing")
    return mod


@dataclass
class ScopeInfo:
    scope: object | None = None
    exact: list = field(default_factory=list)
    wildcards: list = field(default_factory=list)
    cidrs: list = field(default_factory=list)
    regexes: list = field(default_factory=list)
    denied: list = field(default_factory=list)
    manual: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def network(self) -> bool:
        return bool(self.exact or self.wildcards or self.cidrs or self.regexes)


def _bullets(path: Path, engine):
    section = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("#"):
            found = engine._section_of(line)
            if found:
                section = found
            elif len(line) - len(line.lstrip("#")) <= 2:
                section = None
            continue
        if section and line[:2] in ("- ", "* "):
            parts = line[2:].split()
            if parts:
                token = parts[0].strip("`\"',;").replace("**", "")
                if token and token[0] not in "([":
                    yield section, token


def _literal_ip(text: str):
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


def classify_token(token: str) -> tuple[str, str]:
    """How an in-scope rule will be enforced: exact, wildcard, cidr, regex, manual, or error.

    Shared by the scope gate and the program importer so their counts always agree.
    """
    low = token.lower()
    if low.startswith("re:"):
        try:
            re.compile(token[3:])
            return "regex", token
        except re.error:
            return "error", token
    if "/" in low and "://" not in low:
        try:
            net = ipaddress.ip_network(low, strict=False)
        except ValueError:
            return "manual", token
        if net.prefixlen < (16 if net.version == 4 else 48):
            return "manual", token
        return "cidr", str(net)
    try:
        parts = urlsplit(low if "://" in low else "//" + low)
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        return "manual", token
    if parts.path not in ("", "/") or parts.query or port:
        return "manual", token
    if host.startswith("*.") and _HOST.match(host[2:]):
        return "wildcard", host[2:]
    if _literal_ip(host) or _HOST.match(host):
        return "exact", host
    return "manual", token


def parse_scope(path: Path) -> ScopeInfo:
    """Strict reading of scope.md for automation.

    A plain host means exactly that host. Only an explicit *.domain admits
    subdomains. Path- or port-limited rules cannot be enforced by these tools,
    so they are listed for manual testing and never automated.
    """
    info = ScopeInfo()
    if not path.exists():
        info.errors.append("scope.md missing")
        return info
    engine = _engine()
    allow = []
    for section, token in _bullets(path, engine):
        low = token.lower()
        if section == "out":
            if "*" in low.replace("*.", "", 1) if low.startswith("*.") else "*" in low:
                if not low.startswith("re:"):
                    info.errors.append(f"deny rule cannot be enforced: {token}")
            info.denied.append(token)
            continue
        kind, value = classify_token(token)
        if kind == "error":
            info.errors.append(f"bad regex: {token}")
        elif kind == "regex":
            info.regexes.append(value)
            allow.append(value)
        elif kind == "cidr":
            info.cidrs.append(value)
            allow.append(value)
        elif kind == "wildcard":
            info.wildcards.append(value)
            allow.append("*." + value)
        elif kind == "exact":
            info.exact.append(value)
            allow.append("re:^" + re.escape(value) + "$")
        else:
            info.manual.append(token)
    info.scope = engine.Scope(in_scope=allow, out_of_scope=info.denied)
    return info


def eng_dir(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name.startswith("."):
        raise ValueError(f"bad engagement name: {name!r}")
    return TARGETS / name


def load_cfg(name: str) -> dict:
    cfg = dict(DEFAULTS)
    path = eng_dir(name) / CONFIG_NAME
    if path.exists():
        try:
            cfg.update(json.loads(path.read_text()))
        except ValueError:
            cfg["armed"] = None
    cfg["rate"] = max(1, min(int(cfg.get("rate") or 10), 100))
    return cfg


def save_cfg(name: str, cfg: dict) -> None:
    path = eng_dir(name) / CONFIG_NAME
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2) + "\n")
    tmp.chmod(0o600)
    tmp.replace(path)


def scope_hash(name: str) -> str:
    path = eng_dir(name) / "scope.md"
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""


def arm(name: str, program_url: str = "") -> None:
    """Record authorization for the exact scope.md now on disk. Callers must get typed confirmation."""
    state, _ = posture(name)
    if state not in ("UNARMED", "STALE", "ARMED"):
        raise NotAuthorized(f"{name} cannot be armed while {state}")
    cfg = load_cfg(name)
    cfg["armed"] = {"sha256": scope_hash(name), "at": time.strftime("%FT%TZ", time.gmtime()),
                    "program_url": program_url, "rate": cfg["rate"], "seeds": sorted(cfg.get("seeds") or [])}
    save_cfg(name, cfg)


_HEADER = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}:[ \t]?[^\r\n\x00]{1,256}$")


def valid_header(header: str) -> bool:
    """Name: value, token-only name, no line breaks. Values may be secrets, so never log them."""
    return bool(_HEADER.match(header.strip()))


def ai_latest(name: str) -> dict | None:
    conn = db()
    row = conn.execute("SELECT * FROM ai_runs WHERE eng=? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
    conn.close()
    if not row:
        return None
    out = dict(row)
    out["result"] = json.loads(row["result"]) if row["result"] else None
    return out


def activity(name: str, buckets: int = 24) -> list[int]:
    """Change events per hour for the last day, oldest first."""
    now = time.time()
    counts = [0] * buckets
    conn = db()
    for (ts,) in conn.execute("SELECT ts FROM events WHERE eng=? AND level='delta' AND ts>?",
                              (name, now - buckets * 3600)):
        counts[min(buckets - 1, buckets - 1 - int((now - ts) / 3600))] += 1
    conn.close()
    return counts


def posture(name: str) -> tuple[str, ScopeInfo]:
    """CODE, UNARMED, ARMED, STALE (scope changed since arming) or BLOCKED."""
    try:
        info = parse_scope(eng_dir(name) / "scope.md")
    except NotAuthorized as exc:
        return "BLOCKED", ScopeInfo(errors=[str(exc)])
    if info.errors:
        return "BLOCKED", info
    if not info.network:
        return "CODE", info
    cfg = load_cfg(name)
    armed = cfg.get("armed")
    if not armed:
        return "UNARMED", info
    if armed.get("sha256") != scope_hash(name):
        return "STALE", info
    # Arming authorized a rate and a set of seeds. Raising the rate or changing seeds needs a re-arm.
    # Records from before rates were stored count as armed at the default rate with no seeds.
    if cfg["rate"] > armed.get("rate", DEFAULTS["rate"]):
        return "STALE", info
    if sorted(cfg.get("seeds") or []) != armed.get("seeds", []):
        return "STALE", info
    return "ARMED", info


class Gate:
    """Every network target passes here. Deny wins, default deny, DNS is checked."""

    def __init__(self, name: str):
        state, self.info = posture(name)
        if state != "ARMED":
            raise NotAuthorized(f"{name} is {state}; run: deadfall arm {name}")
        self.scope = self.info.scope
        self.engine = _engine()
        self.blocked = 0
        self._dns: dict[str, bool] = {}
        self.seed_origins = {o for o in map(self._origin, load_cfg(name).get("seeds") or []) if o[1]}

    @staticmethod
    def _origin(target: str):
        """(host, port) with the scheme default applied. Port is None if unknowable."""
        try:
            parts = urlsplit(target if "://" in target else "//" + target)
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
            return (parts.hostname or "").lower().rstrip("."), port
        except ValueError:
            return "", None

    def _port_locked_ok(self, target: str) -> bool:
        """A non-public address may be touched only at an origin named as a seed.

        Scoping 127.0.0.1 or a LAN IP must never reach whatever else listens there.
        """
        host, port = self._origin(target)
        addr = _literal_ip(host)
        if addr is None or (getattr(addr, "ipv4_mapped", None) or addr).is_global:
            return True
        return (host, port) in self.seed_origins

    def in_scope(self, target: str) -> bool:
        ok = self.scope.in_scope_host(target) and self._port_locked_ok(target)
        self.blocked += not ok
        return ok

    def crawl_scope(self) -> list[str]:
        """Regexes that pin a crawler to seeded private origins before it sends a request."""
        pinned = []
        for host, port in sorted(self.seed_origins):
            addr = _literal_ip(host)
            if addr is not None and not (getattr(addr, "ipv4_mapped", None) or addr).is_global:
                pinned.append(rf"^https?://{re.escape(host)}:{port}(/|\?|#|$)")
        return pinned

    def is_public_host(self, host: str) -> bool:
        addr = _literal_ip(host)
        return addr is None or (getattr(addr, "ipv4_mapped", None) or addr).is_global

    def _ip_ok(self, ip: str) -> bool:
        if any(self.engine._match(rule, ip) for rule in self.scope.out_of_scope):
            return False
        addr = ipaddress.ip_address(ip.split("%")[0])
        mapped = getattr(addr, "ipv4_mapped", None) or addr
        return mapped.is_global or self.scope.in_scope_host(str(mapped))

    def _resolves_safely(self, host: str) -> bool:
        if host not in self._dns:
            if _literal_ip(host):
                self._dns[host] = self._ip_ok(host.strip("[]"))
            else:
                try:
                    ips = {r[4][0] for r in socket.getaddrinfo(host, None)}
                    self._dns[host] = bool(ips) and all(self._ip_ok(ip) for ip in ips)
                except OSError:
                    self._dns[host] = False
        return self._dns[host]

    def allow(self, target: str) -> bool:
        """True only if in scope and every resolved address is safe to touch."""
        if not self.in_scope(target):
            return False
        host = self.engine._host_of(target)
        ok = self._resolves_safely(host)
        if ok and not _literal_ip(host):
            # A name that resolves to a private address gets the same port lock.
            try:
                private = any(not self.is_public_host(r[4][0].split("%")[0]) for r in socket.getaddrinfo(host, None))
            except OSError:
                private = True
            ok = not private or self._origin(target) in self.seed_origins
        self.blocked += not ok
        return ok

    def filter(self, targets) -> list[str]:
        items = sorted({t.strip() for t in targets if t and t.strip()})
        with futures.ThreadPoolExecutor(max_workers=24) as pool:
            verdicts = list(pool.map(self.allow, items))
        return [t for t, ok in zip(items, verdicts) if ok]


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, eng TEXT, profile TEXT, status TEXT,
  stage TEXT DEFAULT '', progress TEXT DEFAULT '', pid INTEGER, started REAL, ended REAL, blocked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, eng TEXT, run_id INTEGER,
  level TEXT, kind TEXT, msg TEXT);
CREATE TABLE IF NOT EXISTS assets(eng TEXT, kind TEXT, value TEXT, meta TEXT DEFAULT '{}',
  first_seen REAL, last_seen REAL, PRIMARY KEY(eng, kind, value));
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, eng TEXT, fp TEXT, severity TEXT,
  title TEXT, target TEXT, tool TEXT, detail TEXT, status TEXT DEFAULT 'new',
  first_seen REAL, last_seen REAL, UNIQUE(eng, fp));
CREATE TABLE IF NOT EXISTS ai_runs(id INTEGER PRIMARY KEY, eng TEXT, ts REAL, provider TEXT, model TEXT,
  redacted INTEGER, status TEXT, result TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS programs(key TEXT PRIMARY KEY, platform TEXT, handle TEXT, name TEXT, url TEXT,
  bounty INTEGER, max_payout INTEGER, data TEXT, auto INTEGER, wild INTEGER, kinds TEXT, scope_sha TEXT,
  first_seen REAL, scope_changed REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS ev_eng ON events(eng, id);
CREATE INDEX IF NOT EXISTS as_seen ON assets(eng, kind, first_seen);
"""


def db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    return conn


def engagements() -> list[str]:
    if not TARGETS.exists():
        return []
    return sorted(p.name for p in TARGETS.iterdir()
                  if p.is_dir() and not p.name.startswith(".") and (p / "scope.md").exists())


def pid_alive(pid) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        return "deadfall" in Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="ignore")
    except OSError:
        return False


def stop_runs(name: str) -> int:
    """SIGTERM every live run for a target. Runs record their own stopped status."""
    import signal
    conn = db()
    reap(conn)
    count = 0
    for row in conn.execute("SELECT pid FROM runs WHERE eng=? AND status='running'", (name,)).fetchall():
        if pid_alive(row["pid"]):
            os.kill(row["pid"], signal.SIGTERM)
            count += 1
    conn.close()
    return count


def reap(conn) -> None:
    for row in conn.execute("SELECT id, pid FROM runs WHERE status='running'").fetchall():
        if not pid_alive(row["pid"]):
            conn.execute("UPDATE runs SET status='crashed', ended=? WHERE id=?", (time.time(), row["id"]))
    conn.commit()


HEAT = [(re.compile(r"(^|[./_-])(admin|internal|staging|stage|dev|debug|test|uat|jenkins|grafana|kibana|vpn|sso|auth|graphql|swagger|actuator|backup|console|gitlab)([./_-]|$)", re.I), 30),
        (re.compile(r"(^|[./_-])(api|upload|oauth|token|payment|billing|account|export|import|webhook)([./_-]|$)", re.I), 15)]


def heat(value: str, meta: dict, first_seen: float) -> int:
    """Rank attack surface by what usually pays: fresh, sensitive, access-controlled."""
    score = sum(weight for pattern, weight in HEAT if pattern.search(value))
    if time.time() - first_seen < 86400 * 3:
        score += 25
    if meta.get("status") in (401, 403):
        score += 15
    if str(meta.get("status", "")).startswith("5"):
        score += 10
    return min(score + min(len(meta.get("tech") or []) * 2, 10), 100)


def state(eng: str | None = None) -> dict:
    conn = db()
    reap(conn)
    names = engagements()
    out = []
    for name in names:
        status, info = posture(name)
        counts = {r["kind"]: r["n"] for r in conn.execute(
            "SELECT kind, count(*) n FROM assets WHERE eng=? GROUP BY kind", (name,))}
        sev = {s: 0 for s in SEVERITIES}
        for r in conn.execute("SELECT severity, count(*) n FROM findings WHERE eng=? "
                              "AND status NOT IN ('fp','dupe') GROUP BY severity", (name,)):
            sev[r["severity"]] = r["n"]
        run = conn.execute("SELECT * FROM runs WHERE eng=? ORDER BY id DESC LIMIT 1", (name,)).fetchone()
        fresh = conn.execute("SELECT count(*) FROM events WHERE eng=? AND level='delta' AND ts>?",
                             (name, time.time() - 86400)).fetchone()[0]
        open_new = conn.execute("SELECT count(*) FROM findings WHERE eng=? AND status='new'", (name,)).fetchone()[0]
        ai_row = conn.execute("SELECT id, ts, provider, model, status FROM ai_runs WHERE eng=? ORDER BY id DESC LIMIT 1",
                              (name,)).fetchone()
        out.append({"name": name, "posture": status, "counts": counts, "severity": sev,
                    "deltas_24h": fresh, "untriaged": open_new, "watch": bool(load_cfg(name).get("watch")),
                    "manual_rules": len(info.manual), "errors": info.errors,
                    "ai": dict(ai_row) if ai_row else None,
                    "run": dict(run) if run else None})
    where, args = ("WHERE eng=?", (eng,)) if eng else ("", ())
    rank = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
    findings = [dict(r) for r in conn.execute(
        f"SELECT id, eng, severity, title, target, tool, detail, status, first_seen FROM findings {where} "
        f"ORDER BY status='fp', status='dupe', {rank}, first_seen DESC LIMIT 200", args)]
    events = [dict(r) for r in conn.execute(
        f"SELECT id, ts, eng, level, kind, msg FROM events {where} ORDER BY id DESC LIMIT 80", args)]
    surface = []
    rows = conn.execute(f"SELECT eng, kind, value, meta, first_seen FROM assets {where} "
                        f"{'AND' if where else 'WHERE'} kind IN ('service','endpoint','url','host') "
                        "ORDER BY last_seen DESC LIMIT 4000", args)
    for r in rows:
        meta = json.loads(r["meta"] or "{}")
        surface.append({"eng": r["eng"], "kind": r["kind"], "value": r["value"], "status": meta.get("status"),
                        "title": meta.get("title", ""), "tech": meta.get("tech") or [],
                        "heat": heat(r["value"], meta, r["first_seen"]), "first_seen": r["first_seen"]})
    surface.sort(key=lambda a: -a["heat"])
    kv = dict(conn.execute("SELECT k, v FROM kv").fetchall())
    try:
        matches = json.loads(kv.get("saved_matches") or "{}").get("count", 0)
    except ValueError:
        matches = 0
    discover = {"synced": float(kv["discover_synced"]) if "discover_synced" in kv else None,
                "alert": "saved_search" in kv, "new_matches": matches}
    conn.close()
    return {"ts": time.time(), "engagements": out, "findings": findings, "events": events,
            "surface": surface[:150], "tools": tool_health(), "discover": discover}


_tool_cache = (0.0, {})


def tool_health() -> dict:
    global _tool_cache
    if time.time() - _tool_cache[0] > 60:
        have = {t: (BIN / t).exists() for t in TOOLS}
        path = os.environ.get("PATH", "") + ":" + str(Path.home() / "bin")
        for tool in SYSTEM_TOOLS:
            have[tool] = any((Path(p) / tool).exists() for p in path.split(":") if p)
        _tool_cache = (time.time(), have)
    return _tool_cache[1]
