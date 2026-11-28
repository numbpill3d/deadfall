"""Find bug bounty programs from the public bounty-targets-data dataset.

Read-only: this downloads a dataset from GitHub. It never resolves, probes, or contacts a program's assets.
Imported programs become unarmed engagements.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
import urllib.request
from pathlib import Path

from . import core

import fcntl
import os

SOURCE = os.environ.get("DEADFALL_DISCOVER_SOURCE",
                        "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{}_data.json")
PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack")
CACHE = core.DATA / "programs"
AUTOMATABLE = {"web", "wildcard", "api", "cidr"}
KINDS = ("wildcard", "web", "api", "cidr", "mobile", "source", "contract", "hardware", "other")
TYPE_MAP = {
    "url": "web", "website": "web", "web-application": "web", "wildcard": "wildcard", "api": "api",
    "cidr": "cidr", "ip_address": "cidr", "iprange": "cidr", "network": "cidr",
    "apple_store_app_id": "mobile", "google_play_app_id": "mobile", "other_apk": "mobile", "other_ipa": "mobile",
    "testflight": "mobile", "android": "mobile", "ios": "mobile", "mobile-application": "mobile",
    "mobile-application-android": "mobile", "mobile-application-ios": "mobile",
    "source_code": "source", "smart_contract": "contract", "hardware": "hardware", "iot": "hardware", "device": "hardware",
}


def _kind(asset: str, raw_type) -> str:
    kind = TYPE_MAP.get(str(raw_type or "").lower(), "other")
    if kind in ("web", "api", "other") and asset.strip().lstrip("htps:/").startswith("*."):
        return "wildcard"
    return kind


def _money(value) -> int:
    if isinstance(value, dict):
        value = value.get("value")
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


def normalize(platform: str, raw: dict) -> dict | None:
    """One program in a common shape, or None if it is closed."""
    targets = raw.get("targets") or {}
    if platform == "hackerone":
        if raw.get("submission_state") != "open":
            return None
        listed = targets.get("in_scope") or []
        ins = [(t.get("asset_identifier", ""), t.get("asset_type")) for t in listed if t.get("eligible_for_submission", True)]
        # Assets listed but not eligible for submission must be excluded, not silently dropped.
        outs = [(t.get("asset_identifier", ""), t.get("asset_type")) for t in targets.get("out_of_scope") or []]
        outs += [(t.get("asset_identifier", ""), t.get("asset_type")) for t in listed
                 if not t.get("eligible_for_submission", True)]
        handle, bounty, payout = raw.get("handle"), bool(raw.get("offers_bounties")), 0
        url = raw.get("url") or f"https://hackerone.com/{handle}"
    elif platform == "bugcrowd":
        ins = [(t.get("target") or t.get("uri") or "", t.get("type")) for t in targets.get("in_scope") or []]
        outs = [(t.get("target") or t.get("uri") or "", t.get("type")) for t in targets.get("out_of_scope") or []]
        url = raw.get("url", "")
        handle = url.rstrip("/").rsplit("/", 1)[-1] or raw.get("name", "")
        payout = _money(raw.get("max_payout"))
        bounty = payout > 0
    elif platform == "intigriti":
        if str(raw.get("status", "open")).lower() != "open":
            return None
        ins = [(t.get("endpoint", ""), t.get("type")) for t in targets.get("in_scope") or []]
        outs = [(t.get("endpoint", ""), t.get("type")) for t in targets.get("out_of_scope") or []]
        handle, url = raw.get("handle", ""), raw.get("url", "")
        payout = _money(raw.get("max_bounty"))
        bounty = payout > 0
    elif platform == "yeswehack":
        if raw.get("disabled"):
            return None
        ins = [(t.get("target", ""), t.get("type")) for t in targets.get("in_scope") or []]
        outs = [(t.get("target", ""), t.get("type")) for t in targets.get("out_of_scope") or []]
        handle = raw.get("id", "")
        url = f"https://yeswehack.com/programs/{handle}"
        payout = _money(raw.get("max_bounty"))
        bounty = payout > 0
    else:
        return None
    if not handle:
        return None
    in_scope = [{"asset": core.clean(a, 300), "kind": _kind(a, t)} for a, t in ins if a and str(a).strip()]
    out_scope = [{"asset": core.clean(a, 300), "kind": _kind(a, t)} for a, t in outs if a and str(a).strip()]
    lines = scope_lines(in_scope, out_scope)
    auto = sum(1 for token in lines["in"] if core.classify_token(token)[0] != "manual")
    return {"key": f"{platform}:{handle}", "platform": platform, "handle": core.clean(handle, 120),
            "name": core.clean(raw.get("name") or handle, 120), "url": core.clean(url, 300), "bounty": bounty,
            "max_payout": payout, "in": in_scope, "out": out_scope, "auto": auto,
            "wild": sum(1 for a in in_scope if a["kind"] == "wildcard"),
            "kinds": sorted({a["kind"] for a in in_scope})}


def _token(asset: str) -> str:
    """Reduce a program asset to one scope token. Ambiguous text stays as-is and becomes manual-only."""
    text = asset.strip().split()[0] if asset.strip() else ""
    text = re.sub(r"^[a-z]+://", "", text, flags=re.I)
    text = re.sub(r"/\*?$", "", text)
    return text


def _deny_token(asset: str) -> str:
    """A deny rule must be enforceable. Odd wildcards become a broader anchored regex, never dropped."""
    token = _token(asset)
    host = token.split("/")[0]
    if "*" in host.replace("*.", "", 1 if host.startswith("*.") else 0) or ("*" in host and not host.startswith("*.")):
        return "re:^" + re.escape(host).replace(r"\*", ".*") + "$"
    return host or token


def unenforceable(out_tokens) -> list[str]:
    """Deny rules the scope gate will reject, which leave an imported target BLOCKED until edited."""
    bad = []
    for token in out_tokens:
        low = token.lower()
        if low.startswith("re:"):
            continue
        if "*" in (low[2:] if low.startswith("*.") else low):
            bad.append(token)
    return bad


def _host_like(asset: str) -> bool:
    token = _token(asset)
    host = token.split("/")[0]
    return "*" in token or core.classify_token(host)[0] in ("exact", "wildcard", "cidr")


def scope_lines(in_scope, out_scope) -> dict:
    """Allow only automatable kinds. Deny anything host-like regardless of its declared kind:
    a broader deny is always safe, and a dropped deny could let a wildcard admit an excluded host."""
    ins = [_token(a["asset"]) for a in in_scope if a["kind"] in AUTOMATABLE]
    outs = [_deny_token(a["asset"]) for a in out_scope if a["kind"] in AUTOMATABLE or _host_like(a["asset"])]
    return {"in": [t for t in ins if t], "out": list(dict.fromkeys(t for t in outs if t))}


def _sync_lock():
    path = core.DATA / "locks"
    path.mkdir(parents=True, exist_ok=True)
    handle = (path / "discover.lock").open("w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise RuntimeError("a program sync is already running") from None
    return handle


def sync(progress=None) -> dict:
    lock = _sync_lock()
    try:
        prev = status()["synced"]
        counts = _sync(progress)
        check_imports()
        saved_alerts(prev)
        return counts
    finally:
        lock.close()


def _sync(progress=None) -> dict:
    CACHE.mkdir(parents=True, exist_ok=True)
    conn = core.db()
    now = time.time()
    baseline = conn.execute("SELECT v FROM kv WHERE k='discover_baseline'").fetchone()
    counts = {}
    for platform in PLATFORMS:
        if progress:
            progress(f"downloading {platform}")
        path = CACHE / f"{platform}.json"
        request = urllib.request.Request(SOURCE.format(platform), headers={"User-Agent": "deadfall"})
        with urllib.request.urlopen(request, timeout=120) as response:
            body = response.read(80_000_000)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(body)
        tmp.replace(path)
        programs = json.loads(body)
        seen = 0
        for raw in programs if isinstance(programs, list) else []:
            prog = normalize(platform, raw) if isinstance(raw, dict) else None
            if not prog:
                continue
            seen += 1
            sha = hashlib.sha256(json.dumps([prog["in"], prog["out"]], sort_keys=True).encode()).hexdigest()[:16]
            old = conn.execute("SELECT scope_sha FROM programs WHERE key=?", (prog["key"],)).fetchone()
            data = json.dumps({"in": prog["in"], "out": prog["out"]})
            if old is None:
                conn.execute("INSERT INTO programs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (prog["key"], platform, prog["handle"], prog["name"], prog["url"], int(prog["bounty"]),
                              prog["max_payout"], data, prog["auto"], prog["wild"], ",".join(prog["kinds"]), sha,
                              now, None, now))
            else:
                changed = old["scope_sha"] != sha and baseline is not None
                conn.execute("UPDATE programs SET name=?, url=?, bounty=?, max_payout=?, data=?, auto=?, wild=?, kinds=?, "
                             "scope_sha=?, scope_changed=CASE WHEN ? THEN ? ELSE scope_changed END, last_seen=? WHERE key=?",
                             (prog["name"], prog["url"], int(prog["bounty"]), prog["max_payout"], data, prog["auto"],
                              prog["wild"], ",".join(prog["kinds"]), sha, int(changed), now, now, prog["key"]))
        counts[platform] = seen
    if baseline is None:
        conn.execute("INSERT INTO kv VALUES('discover_baseline', ?)", (str(now),))
    conn.execute("INSERT OR REPLACE INTO kv VALUES('discover_synced', ?)", (str(now),))
    conn.commit()
    conn.close()
    return counts


def status() -> dict:
    conn = core.db()
    kv = dict(conn.execute("SELECT k, v FROM kv").fetchall())
    total = conn.execute("SELECT count(*) FROM programs").fetchone()[0]
    conn.close()
    return {"synced": float(kv["discover_synced"]) if "discover_synced" in kv else None,
            "baseline": float(kv["discover_baseline"]) if "discover_baseline" in kv else None, "programs": total}


def imported() -> dict:
    out = {}
    for name in core.engagements():
        key = (core.load_cfg(name).get("program") or {}).get("key")
        if key:
            out[key] = name
    return out


def search(q="", platforms=PLATFORMS, bounty="any", kind="any", min_auto=1, min_payout=0, fresh_days=0,
           hide_imported=False, sort="score", limit=300) -> list[dict]:
    conn = core.db()
    kv = dict(conn.execute("SELECT k, v FROM kv").fetchall())
    synced = float(kv.get("discover_synced", 0))
    baseline = float(kv.get("discover_baseline", 0))
    rows = conn.execute("SELECT * FROM programs WHERE last_seen>=?", (synced,)).fetchall()
    conn.close()
    have = imported()
    now = time.time()
    q = q.strip().lower()
    out = []
    for r in rows:
        kinds = set((r["kinds"] or "").split(","))
        if r["platform"] not in platforms or r["auto"] < min_auto or (min_payout and r["max_payout"] < min_payout):
            continue
        if (bounty == "paid" and not r["bounty"]) or (bounty == "vdp" and r["bounty"]):
            continue
        if kind != "any" and kind not in kinds:
            continue
        if hide_imported and r["key"] in have:
            continue
        if q:
            scope = json.loads(r["data"])
            haystack = " ".join([r["name"], r["handle"]] + [a["asset"] for a in scope["in"] + scope["out"]]).lower()
            if q not in haystack:
                continue
        is_new = r["first_seen"] > baseline
        changed = bool(r["scope_changed"])
        fresh_ts = max(r["first_seen"] if is_new else 0, r["scope_changed"] or 0)
        if fresh_days and (not fresh_ts or now - fresh_ts > fresh_days * 86400):
            continue
        score = (30 if r["bounty"] else 0) + min(r["wild"], 5) * 6 + min(r["auto"], 20)
        score += 25 if is_new and now - r["first_seen"] < 14 * 86400 else 15 if changed and now - r["scope_changed"] < 14 * 86400 else 0
        score += 15 if r["max_payout"] >= 10000 else 8 if r["max_payout"] >= 3000 else 0
        out.append({"key": r["key"], "platform": r["platform"], "name": r["name"], "url": r["url"], "bounty": bool(r["bounty"]),
                    "max_payout": r["max_payout"], "auto": r["auto"], "wild": r["wild"], "kinds": sorted(kinds - {""}),
                    "fresh": "new" if is_new else "changed" if changed else "", "fresh_ts": fresh_ts,
                    "imported": have.get(r["key"]), "score": min(score, 100), "first_seen": r["first_seen"]})
    keyfn = {"score": lambda p: (-p["score"], p["name"].lower()), "payout": lambda p: (-p["max_payout"], -p["score"]),
             "fresh": lambda p: (-p["fresh_ts"], -p["score"]), "name": lambda p: p["name"].lower(),
             "assets": lambda p: (-p["auto"], -p["score"])}[sort]
    return sorted(out, key=keyfn)[:limit]


def program(key: str) -> dict | None:
    conn = core.db()
    r = conn.execute("SELECT * FROM programs WHERE key=?", (key,)).fetchone()
    conn.close()
    if not r:
        return None
    return {**dict(r), **json.loads(r["data"])}


def import_program(key: str, name: str | None = None) -> str:
    prog = program(key)
    if not prog:
        raise ValueError(f"unknown program {key}; sync first")
    name = name or re.sub(r"[^a-z0-9._-]+", "-", f"{prog['handle']}".lower()).strip("-.")[:40] or "program"
    base, n = name, 2
    while core.eng_dir(name).exists():
        name, n = f"{base}-{n}", n + 1
    hunt = Path.home() / ".claude/scripts/hunt.sh"
    subprocess.run(["bash", "-c", 'source "$0"; hunt "$1"', str(hunt), name], check=True, capture_output=True)
    body = render_scope(prog)
    (core.eng_dir(name) / "scope.md").write_text(body)
    cfg = core.load_cfg(name)
    cfg["armed"] = None
    cfg["program"] = {"key": key, "platform": prog["platform"], "url": prog["url"],
                      "imported": time.strftime("%Y-%m-%d"), "lines": scope_lines(prog["in"], prog["out"])}
    core.save_cfg(name, cfg)
    return name


def render_scope(prog: dict, note: str = "") -> str:
    lines = scope_lines(prog["in"], prog["out"])
    other_in = [a for a in prog["in"] if a["kind"] not in AUTOMATABLE]
    other_out = [a for a in prog["out"] if a["kind"] not in AUTOMATABLE]
    day = time.strftime("%Y-%m-%d")
    body = [f"# Scope: {prog['name']}", "", f"Platform: {prog['platform']}", f"Program: {prog['url']}",
            note or f"Imported from bounty-targets-data on {day}. Verify every line against the program page before arming.",
            "Program rules (rate limits, banned techniques, required headers) are not in the dataset: read them.", "",
            "## In scope"]
    body += [f"- {t}" for t in lines["in"]] or ["- (none automatable)"]
    body += ["", "## Out of scope"]
    body += [f"- {t}" for t in lines["out"]] or ["- (none listed)"]
    if other_in:
        body += ["", "## Other assets, test by hand"] + [f"  {a['kind']}: {a['asset']}" for a in other_in[:200]]
    if other_out:
        body += ["", "## Other exclusions"] + [f"  {a['kind']}: {a['asset']}" for a in other_out[:200]]
    return "\n".join(body) + "\n"


def _event(eng, level, msg):
    conn = core.db()
    conn.execute("INSERT INTO events(ts,eng,run_id,level,kind,msg) VALUES(?,?,?,?,?,?)",
                 (time.time(), eng, None, level, "upstream", core.clean(msg, 500)))
    conn.commit()
    conn.close()


def check_imports() -> list[str]:
    """Compare each imported target with the program's current published scope.

    A shrink (asset removed, new exclusion, program closed) disarms an armed target: Deadfall must not keep
    testing something that may no longer be authorized. scope.md is never rewritten; the new published
    scope goes to scope.upstream.md for review.
    """
    from .pipeline import notify
    messages = []
    synced = status()["synced"] or 0
    for name in core.engagements():
        cfg = core.load_cfg(name)
        meta = cfg.get("program") or {}
        if not meta.get("key") or "lines" not in meta:
            continue
        prog = program(meta["key"])
        closed = prog is None or prog["last_seen"] < synced
        new = {"in": [], "out": []} if closed else scope_lines(prog["in"], prog["out"])
        old = meta["lines"]
        removed = sorted(set(old["in"]) - set(new["in"]))
        added_in = sorted(set(new["in"]) - set(old["in"]))
        added_out = sorted(set(new["out"]) - set(old["out"]))
        if not (removed or added_in or added_out or closed):
            continue
        if not closed:
            (core.eng_dir(name) / "scope.upstream.md").write_text(render_scope(
                prog, note=f"Published scope as of {time.strftime('%Y-%m-%d')}. Compare with scope.md; this file is not used."))
        shrink = closed or removed or added_out
        if shrink:
            what = "program closed or removed from the dataset" if closed else ", ".join(
                [f"removed {len(removed)} asset(s)"] * bool(removed) + [f"added {len(added_out)} exclusion(s)"] * bool(added_out))
            if cfg.get("armed"):
                # Any arm record goes, even a STALE one: STALE can revert to ARMED without a new confirmation.
                cfg["armed"] = None
                cfg["watch"] = False
                core.save_cfg(name, cfg)
                stopped = core.stop_runs(name)
                msg = (f"{name}: published scope shrank ({what}). Disarmed"
                       + (f" and stopped {stopped} running scan(s)" if stopped else "")
                       + ". Review scope.upstream.md before re-arming.")
                _event(name, "error", msg)
                notify(f"Deadfall: {name} disarmed", msg, critical=True)
            else:
                msg = f"{name}: published scope shrank ({what}). Review scope.upstream.md."
                _event(name, "warn", msg)
                notify(f"Deadfall: {name} scope changed", msg)
        else:
            msg = f"{name}: program added {len(added_in)} in-scope asset(s). See scope.upstream.md."
            _event(name, "delta", msg)
            notify(f"Deadfall: {name} scope grew", msg)
        messages.append(msg)
        meta["lines"] = new
        meta["upstream_changed"] = time.time()
        cfg["program"] = meta
        core.save_cfg(name, cfg)
    return messages


def save_alert(filters: dict | None) -> None:
    conn = core.db()
    if filters:
        conn.execute("INSERT OR REPLACE INTO kv VALUES('saved_search', ?)", (json.dumps(filters),))
    else:
        conn.execute("DELETE FROM kv WHERE k='saved_search'")
    conn.commit()
    conn.close()


def saved_filters() -> dict | None:
    conn = core.db()
    row = conn.execute("SELECT v FROM kv WHERE k='saved_search'").fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def saved_alerts(prev_sync) -> list[dict]:
    """New programs since the previous sync that match the saved search. One combined notification."""
    from .pipeline import notify
    filters = saved_filters()
    st = status()
    if not filters or not prev_sync or not st["baseline"]:
        return []
    filters = {**filters, "platforms": tuple(filters.get("platforms") or PLATFORMS)}
    hits = [p for p in search(**{**filters, "limit": 2000}) if p["first_seen"] > prev_sync + 1
            and p["first_seen"] > st["baseline"]]
    conn = core.db()
    conn.execute("INSERT OR REPLACE INTO kv VALUES('saved_matches', ?)",
                 (json.dumps({"ts": time.time(), "names": [p["name"] for p in hits][:20], "count": len(hits)}),))
    conn.commit()
    conn.close()
    if hits:
        names = ", ".join(p["name"] for p in hits[:4]) + (f" and {len(hits) - 4} more" if len(hits) > 4 else "")
        notify(f"Deadfall: {len(hits)} new program(s) match your alert", names)
    return hits


def maybe_sync(max_age: float = 12 * 3600) -> str:
    """Timer entry point: refresh program data when stale. Never touches program assets."""
    st = status()
    if not st["synced"]:
        return "program search not used yet; nothing to refresh"
    if time.time() - st["synced"] < max_age:
        return "program data fresh"
    try:
        counts = sync()
    except RuntimeError as exc:
        return str(exc)
    except OSError as exc:
        return f"program sync failed: {exc}"
    return f"synced {sum(counts.values())} programs"
