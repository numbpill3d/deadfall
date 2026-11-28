"""Scope-gated hunting pipeline. Results are stored as deltas against prior runs."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from . import core
from .core import BIN, WORDLISTS, Gate, clean
from .templates import BLOCKED_TAGS, SAFE_LIST

PROFILES = {
    "passive": ["subdomains", "history", "resolve"],
    "standard": ["subdomains", "resolve", "probe", "crawl", "jsdrift", "nuclei"],
    "deep": ["subdomains", "history", "resolve", "ports", "probe", "crawl", "jsdrift", "content", "nuclei"],
}
ENDPOINT = re.compile(r"""["'`]((?:/|https?://)[A-Za-z0-9_\-./{}:?=&%]{3,180})["'`]""")
SECRET_PATTERNS = {
    "AWS access key ID": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b"),
    "Stripe live key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
    "Private key block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Cancelled(Exception):
    pass


class Run:
    def __init__(self, eng: str, profile: str, gate: Gate | None):
        self.eng, self.profile, self.gate = eng, profile, gate
        self.cfg = core.load_cfg(eng)
        self.rate = self.cfg["rate"]
        self.conn = core.db()
        self.baseline = self.conn.execute(
            "SELECT 1 FROM runs WHERE eng=? AND status IN ('done','partial') LIMIT 1", (eng,)).fetchone() is not None
        cur = self.conn.execute("INSERT INTO runs(eng,profile,status,pid,started) VALUES(?,?,?,?,?)",
                                (eng, profile, "running", os.getpid(), time.time()))
        self.id = cur.lastrowid
        self.conn.commit()
        self.proc = None
        self.cancelled = False
        self.failed = []
        self.new_counts: dict[str, int] = {}
        self.tmp = Path(tempfile.mkdtemp(prefix=f"deadfall-{self.id}-"))
        signal.signal(signal.SIGTERM, self._cancel)
        signal.signal(signal.SIGINT, self._cancel)

    def _cancel(self, *_):
        self.cancelled = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def log(self, msg, level="info", kind="run"):
        self.conn.execute("INSERT INTO events(ts,eng,run_id,level,kind,msg) VALUES(?,?,?,?,?,?)",
                          (time.time(), self.eng, self.id, level, kind, clean(msg, 500)))
        self.conn.commit()

    def stage(self, name, progress=""):
        blocked = self.gate.blocked if self.gate else 0
        self.conn.execute("UPDATE runs SET stage=?, progress=?, blocked=? WHERE id=?",
                          (name, progress, blocked, self.id))
        self.conn.commit()

    def asset(self, kind, value, meta=None, drift=()):
        value = clean(value, 600)
        meta = {k: v for k, v in (meta or {}).items() if v not in (None, "", [])}
        now = time.time()
        row = self.conn.execute("SELECT meta FROM assets WHERE eng=? AND kind=? AND value=?",
                                (self.eng, kind, value)).fetchone()
        if row is None:
            self.conn.execute("INSERT INTO assets VALUES(?,?,?,?,?,?)",
                              (self.eng, kind, value, json.dumps(meta), now, now))
            self.new_counts[kind] = self.new_counts.get(kind, 0) + 1
            if self.baseline and kind in ("host", "service", "port", "js", "endpoint"):
                self.log(f"new {kind}: {value}", "delta", kind)
            return True
        old = json.loads(row["meta"] or "{}")
        changed = [k for k in drift if k in meta and old.get(k) != meta.get(k) and k in old]
        if changed:
            self.log(f"changed {kind} {value}: " + ", ".join(f"{k} {old.get(k)} -> {meta.get(k)}" for k in changed),
                     "delta", "drift")
        self.conn.execute("UPDATE assets SET meta=?, last_seen=? WHERE eng=? AND kind=? AND value=?",
                          (json.dumps({**old, **meta}), now, self.eng, kind, value))
        return False

    def finding(self, severity, title, target, tool, detail=""):
        severity = severity if severity in core.SEVERITIES else "info"
        fp = hashlib.sha256(f"{tool}|{title}|{target}".encode()).hexdigest()[:24]
        now = time.time()
        cur = self.conn.execute(
            "INSERT INTO findings(eng,fp,severity,title,target,tool,detail,first_seen,last_seen) "
            "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(eng,fp) DO UPDATE SET last_seen=excluded.last_seen",
            (self.eng, fp, severity, clean(title, 200), clean(target, 500), tool, clean(detail, 1000), now, now))
        self.conn.commit()
        known = self.conn.execute("SELECT first_seen FROM findings WHERE eng=? AND fp=?", (self.eng, fp)).fetchone()
        if known and known[0] == now:
            self.new_counts["finding"] = self.new_counts.get("finding", 0) + 1
            self.log(f"[{severity}] {clean(title, 120)} @ {clean(target, 160)}", "delta", "finding")
            if severity in ("critical", "high"):
                notify(f"Deadfall {severity}: {self.eng}", f"{clean(title, 90)}\n{clean(target, 120)}", critical=True)
        return cur

    def values(self, kind):
        return [r[0] for r in self.conn.execute("SELECT value FROM assets WHERE eng=? AND kind=?", (self.eng, kind))]

    def tool(self, name, args, on_line=None, timeout=1800):
        exe = BIN / name
        if not exe.exists():
            found = shutil.which(name) or str(Path.home() / "bin" / name)
            exe = Path(found)
        if not exe.exists():
            self.log(f"{name} not installed, stage skipped", "warn")
            self.failed.append(name)
            return False
        if self.cancelled:
            raise Cancelled
        err = (self.tmp / f"{name}.err").open("w")
        self.proc = subprocess.Popen([str(exe), *map(str, args)], stdout=subprocess.PIPE, stderr=err,
                                     stdin=subprocess.DEVNULL, text=True, errors="replace")
        deadline = time.time() + timeout
        try:
            for line in self.proc.stdout:
                if time.time() > deadline:
                    self.proc.terminate()
                    self.log(f"{name} hit its {timeout}s limit", "warn")
                    self.failed.append(name)
                    break
                if on_line and line.strip():
                    try:
                        on_line(line.strip())
                    except (ValueError, KeyError, TypeError):
                        continue
            code = self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = -9
        finally:
            err.close()
            self.conn.commit()
        if self.cancelled:
            raise Cancelled
        if code != 0:
            tail = (self.tmp / f"{name}.err").read_text(errors="replace")[-200:]
            self.log(f"{name} exited {code}: {tail}", "warn")
            self.failed.append(name)
            return False
        return True

    def listfile(self, name, items):
        path = self.tmp / name
        path.write_text("\n".join(items) + "\n")
        return path

    def headers(self):
        out = []
        for header in self.cfg.get("headers") or []:
            out += ["-H", header]
        return out

    def seed_hosts(self):
        info = self.gate.info
        return sorted(set(info.exact) | set(info.wildcards))

    def st_subdomains(self):
        for host in self.seed_hosts():
            if self.gate.scope.in_scope_host(host):
                self.asset("host", host)
        apexes = self.gate.info.wildcards
        if not apexes:
            self.log("no wildcard rules, subdomain discovery skipped")
            return

        def on_line(line):
            host = json.loads(line).get("host", "").lower().rstrip(".")
            if host and self.gate.in_scope(host):
                self.asset("host", host)
        self.tool("subfinder", ["-dL", self.listfile("apex.txt", apexes), "-silent", "-json", "-duc", "-timeout", 20],
                  on_line, 900)

    def st_history(self):
        hosts = [h for h in self.seed_hosts() if not core._literal_ip(h)]
        if not hosts:
            return

        def on_line(line):
            if self.gate.in_scope(line):
                self.asset("url", line, {"source": "archive"})
        for host in hosts[:25]:
            self.tool("gau", ["--threads", 2, "--blacklist", "png,jpg,jpeg,gif,svg,woff,woff2,css,ico", host],
                      on_line, 300)

    def st_resolve(self):
        hosts = [h for h in self.values("host") if not core._literal_ip(h)]
        if not hosts:
            return

        def on_line(line):
            row = json.loads(line)
            host = row.get("host", "").lower()
            if self.gate.in_scope(host):
                self.asset("host", host, {"a": sorted(row.get("a") or []), "cname": row.get("cname") or []},
                           drift=("cname",))
                for cname in row.get("cname") or []:
                    if not self.gate.scope.in_scope_host(cname):
                        self.asset("cname", f"{host} -> {cname}")
        self.tool("dnsx", ["-l", self.listfile("resolve.txt", hosts), "-silent", "-json", "-a", "-cname",
                           "-retry", 2, "-rl", max(self.rate * 5, 50), "-duc"], on_line, 600)

    def live_inputs(self):
        hosts = self.values("host") + self.values("port") + list(self.cfg.get("seeds") or [])
        return self.gate.filter(hosts)

    def st_ports(self):
        targets = [h for h in self.gate.filter(self.values("host")) if self.gate.is_public_host(h)]
        if not targets:
            self.log("port scan skipped: no public hosts")
            return

        def on_line(line):
            row = json.loads(line)
            host, port = row.get("host") or row.get("ip"), row.get("port")
            if host and port and self.gate.in_scope(host):
                self.asset("port", f"{host}:{port}")
        self.tool("naabu", ["-list", self.listfile("ports.txt", targets), "-s", "c", "-top-ports", 100, "-ec",
                            "-rate", min(self.rate * 10, 300), "-json", "-silent", "-duc"], on_line, 1800)

    def st_probe(self):
        targets = self.live_inputs()
        if not targets:
            self.log("nothing live to probe", "warn")
            return

        def on_line(line):
            row = json.loads(line)
            url = row.get("url", "")
            if not self.gate.in_scope(url):
                return
            meta = {"status": row.get("status_code"), "title": clean(row.get("title"), 120),
                    "tech": [clean(t, 40) for t in (row.get("tech") or [])][:12],
                    "server": clean(row.get("webserver"), 60)}
            self.asset("service", url, meta, drift=("status", "title", "tech", "server"))
        self.tool("httpx", ["-l", self.listfile("probe.txt", targets), "-silent", "-json", "-title", "-tech-detect",
                            "-status-code", "-web-server", "-rl", self.rate, "-t", 10, "-timeout", 8, "-retries", 1,
                            "-duc", "-nc", *self.headers()], on_line, 1200)

    def services(self):
        return self.gate.filter(self.values("service"))

    def st_crawl(self):
        targets = self.services()
        if not targets:
            return

        def on_line(line):
            row = json.loads(line)
            url = row.get("request", {}).get("endpoint", "")
            if not url or not self.gate.in_scope(url):
                return
            status = row.get("response", {}).get("status_code")
            path = urlsplit(url).path.lower()
            kind = "js" if path.endswith((".js", ".mjs")) else "url"
            self.asset(kind, url, {"status": status})
        pinned = []
        for pattern in self.gate.crawl_scope():
            pinned += ["-cs", pattern]
        self.tool("katana", ["-list", self.listfile("crawl.txt", targets), "-jsonl", "-silent", "-d", 2, "-jc",
                             "-fs", "fqdn", *pinned, "-rl", self.rate, "-c", 5, "-p", 2, "-timeout", 10, "-ct", 600,
                             "-duc", "-nc", *self.headers()], on_line, 900)

    def st_jsdrift(self):
        files = self.gate.filter(self.values("js"))[:150]
        opener = urllib.request.build_opener(_NoRedirect)
        delay = 1 / max(self.rate, 1)
        for index, url in enumerate(files):
            if self.cancelled:
                raise Cancelled
            self.stage("jsdrift", f"{index + 1}/{len(files)}")
            request = urllib.request.Request(url, headers=dict(
                h.split(":", 1) for h in (self.cfg.get("headers") or []) if ":" in h) | {"User-Agent": "deadfall/1.0"})
            try:
                with opener.open(request, timeout=10) as response:
                    body = response.read(2_000_000).decode("utf-8", errors="replace")
            except (urllib.error.URLError, OSError, ValueError):
                continue
            digest = hashlib.sha256(body.encode()).hexdigest()[:16]
            self.asset("js", url, {"sha": digest}, drift=("sha",))
            for match in set(ENDPOINT.findall(body)):
                endpoint = urljoin(url, match)
                if self.gate.scope.in_scope_host(endpoint):
                    self.asset("endpoint", endpoint, {"from": url})
            for label, pattern in SECRET_PATTERNS.items():
                for hit in set(pattern.findall(body)):
                    tag = hashlib.sha256(hit.encode()).hexdigest()[:10]
                    self.finding("high", f"Possible {label} in JavaScript", url, "jsdrift",
                                 f"Value withheld from storage. Fingerprint {tag}. Confirm manually and do not use it.")
            time.sleep(delay)

    def st_content(self):
        wordlist = WORDLISTS / "common.txt"
        for base in self.services()[:10]:
            def on_line(line):
                row = json.loads(line)
                url = row.get("url", "")
                if url and self.gate.in_scope(url):
                    self.asset("url", url, {"status": row.get("status"), "source": "ffuf"})
            self.stage("content", base)
            self.tool("ffuf", ["-u", base.rstrip("/") + "/FUZZ", "-w", wordlist, "-rate", self.rate, "-t", 5, "-ac",
                               "-json", "-s", "-mc", "200,204,301,302,307,401,403", "-maxtime", 300,
                               *self.headers()], on_line, 330)

    def st_nuclei(self):
        targets = self.services()
        if not targets:
            return

        def on_line(line):
            row = json.loads(line)
            info = row.get("info", {})
            at = row.get("matched-at") or row.get("host") or ""
            if at and self.gate.in_scope(at):
                self.finding(info.get("severity", "info"), info.get("name") or row.get("template-id"), at, "nuclei",
                             f"template {row.get('template-id')} matcher {row.get('matcher-name', '-')}")
        if not SAFE_LIST.exists() or SAFE_LIST.stat().st_size == 0:
            self.log("nuclei refused: read-only template allowlist is missing", "error")
            self.failed.append("nuclei")
            return
        self.tool("nuclei", ["-l", self.listfile("nuclei.txt", targets), "-t", SAFE_LIST, "-jsonl", "-silent", "-duc",
                             "-ni", "-dr", "-pt", "http", "-s", "low,medium,high,critical",
                             "-etags", ",".join(sorted(BLOCKED_TAGS)),
                             "-rl", self.rate, "-c", 10, "-bs", 10, "-timeout", 8, "-retries", 1, "-nc",
                             *self.headers()], on_line, 3600)

    def execute(self, stages):
        status = "done"
        try:
            self.log(f"{self.profile} run started")
            for name in stages:
                if self.cancelled:
                    raise Cancelled
                self.stage(name)
                started = time.time()
                try:
                    getattr(self, f"st_{name}")()
                finally:
                    self.conn.commit()
                self.log(f"{name} finished in {time.time() - started:.0f}s")
            status = "partial" if self.failed else "done"
        except Cancelled:
            status = "stopped"
        except Exception as exc:  # recorded for the monitor, never hidden
            status = "failed"
            self.log(f"run failed: {type(exc).__name__}: {exc}", "error")
        finally:
            blocked = self.gate.blocked if self.gate else 0
            self.conn.execute("UPDATE runs SET status=?, stage='', progress='', ended=?, blocked=? WHERE id=?",
                              (status, time.time(), blocked, self.id))
            self.conn.commit()
            shutil.rmtree(self.tmp, ignore_errors=True)
        summary = ", ".join(f"{v} {k}" for k, v in sorted(self.new_counts.items())) or "no new assets"
        self.log(f"{status}: {summary}; {blocked} out-of-scope targets refused")
        if self.baseline and self.new_counts:
            notify(f"Deadfall: {self.eng}", summary)
        return status

    def code_scan(self, repos):
        status = "done"
        try:
            for repo in repos:
                self.stage("secrets", repo.name)
                report = self.tmp / "gitleaks.json"
                self.tool("gitleaks", ["dir", repo, "--no-banner", "--redact", "--exit-code", 0,
                                       "--report-format", "json", "--report-path", report])
                if report.exists():
                    for row in json.loads(report.read_text() or "[]"):
                        self.finding("high", f"Secret pattern: {row.get('RuleID')}",
                                     f"{row.get('File')}:{row.get('StartLine')}", "gitleaks", "Value redacted.")

                def hog(line):
                    row = json.loads(line)
                    src = row.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
                    if row.get("DetectorName"):
                        self.finding("medium", f"Unverified secret: {row['DetectorName']}",
                                     f"{src.get('file')}:{src.get('line')}", "trufflehog", "Not verified, value not stored.")
                self.tool("trufflehog", ["filesystem", repo, "--json", "--no-verification", "--no-update"], hog, 900)
                self.stage("sast", repo.name)
                configs = ["--config", "p/security-audit"]
                if next(repo.rglob("*.sol"), None):
                    configs += ["--config", "p/smart-contracts"]
                report = self.tmp / "semgrep.json"
                self.tool("semgrep", ["scan", *configs, "--metrics=off", "--json", "--quiet", "--timeout", 20,
                                      "--output", report, repo], None, 1500)
                if report.exists():
                    level = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
                    for row in json.loads(report.read_text() or "{}").get("results", []):
                        extra = row.get("extra", {})
                        self.finding(level.get(extra.get("severity"), "low"), row.get("check_id", "").split(".")[-1],
                                     f"{row.get('path')}:{row.get('start', {}).get('line')}", "semgrep",
                                     clean(extra.get("message"), 700))
            status = "partial" if self.failed else "done"
        except Cancelled:
            status = "stopped"
        except Exception as exc:
            status = "failed"
            self.log(f"code scan failed: {type(exc).__name__}: {exc}", "error")
        finally:
            self.conn.execute("UPDATE runs SET status=?, stage='', progress='', ended=? WHERE id=?",
                              (status, time.time(), self.id))
            self.conn.commit()
            shutil.rmtree(self.tmp, ignore_errors=True)
        self.log(f"code scan {status}: " + (", ".join(f"{v} {k}" for k, v in self.new_counts.items()) or "nothing new"))
        return status


def notify(title, body, critical=False):
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "-a", "Deadfall", "-u", "critical" if critical else "normal", title, body],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def _lock(eng):
    path = core.DATA / "locks"
    path.mkdir(parents=True, exist_ok=True)
    handle = (path / f"{eng}.lock").open("w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise core.NotAuthorized(f"{eng} already has a run in progress") from None
    return handle


def run(eng, profile="standard"):
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile}")
    gate = Gate(eng)
    lock = _lock(eng)
    try:
        return Run(eng, profile, gate).execute(PROFILES[profile])
    finally:
        lock.close()


def code(eng, paths=None):
    cfg = core.load_cfg(eng)
    repos = [Path(p).expanduser().resolve() for p in (paths or cfg.get("repos") or [])]
    if not repos or not all(p.is_dir() for p in repos):
        raise ValueError("give a local repo directory, or set repos in .deadfall.json")
    lock = _lock(eng)
    try:
        return Run(eng, "code", None).code_scan(repos)
    finally:
        lock.close()
