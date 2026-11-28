"""Deadfall command line."""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import core, pipeline


def cmd_new(args):
    core.eng_dir(args.name)
    hunt = Path.home() / ".claude/scripts/hunt.sh"
    subprocess.run(["bash", "-c", 'source "$0"; hunt "$1"', str(hunt), args.name], check=True)
    print(f"Fill in {core.eng_dir(args.name) / 'scope.md'}, then run: deadfall arm {args.name}")


def show_scope(info):
    for label, rows in (("exact hosts", info.exact), ("wildcards (subdomains only)", [f"*.{w}" for w in info.wildcards]),
                        ("CIDR", info.cidrs), ("regex", info.regexes), ("DENY", info.denied),
                        ("manual only, never automated", info.manual), ("ERRORS", info.errors)):
        if rows:
            print(f"\n{label}:")
            for row in rows:
                print(f"  {row}")


def cmd_arm(args):
    state, info = core.posture(args.name)
    show_scope(info)
    if state == "BLOCKED":
        sys.exit("\nCannot arm: fix the errors above.")
    if state == "CODE":
        sys.exit("\nNo network targets in scope.md. This is a code engagement: use deadfall code.")
    print(f"\nArming allows automated requests to the targets above at {core.load_cfg(args.name)['rate']} req/s.")
    print("Confirm the program permits automated testing of these assets.")
    answer = input(f"Type the engagement name ({args.name}) to authorize: ").strip()
    if answer != args.name:
        sys.exit("Not armed.")
    cfg = core.load_cfg(args.name)
    for field, value in (("rate", args.rate), ("watch", args.watch or None)):
        if value is not None:
            cfg[field] = value
    if args.header:
        bad = [h.split(":", 1)[0] for h in args.header if not core.valid_header(h)]
        if bad:
            sys.exit(f"Not armed: invalid header(s) {bad}. Use 'Name: value'.")
        cfg["headers"] = [h.strip() for h in args.header]
    if args.seed:
        cfg["seeds"] = args.seed
    core.save_cfg(args.name, cfg)
    core.arm(args.name, args.program_url or "")
    print(f"ARMED {args.name}. Editing scope.md, raising the rate, or changing seeds disarms it.")


def cmd_disarm(args):
    cfg = core.load_cfg(args.name)
    cfg["armed"] = None
    cfg["watch"] = False
    core.save_cfg(args.name, cfg)
    print(f"Disarmed {args.name}.")


def cmd_check(args):
    state, info = core.posture(args.name)
    if not info.scope:
        sys.exit(f"{state}: {info.errors}")
    worst = 0
    for target in args.targets:
        reason = info.scope.reject_reason(target)
        print(f"{'IN ' if reason is None else 'OUT'} {target}" + (f"  ({reason})" if reason else ""))
        worst |= reason is not None
    sys.exit(worst)


def cmd_run(args):
    print(pipeline.run(args.name, args.profile))


def cmd_code(args):
    print(pipeline.code(args.name, args.path))


def cmd_stop(args):
    print(f"Stop sent to {core.stop_runs(args.name)} run(s).")


def cmd_watch(_args):
    """Timer entry point. Program data is checked first, so a shrunk scope disarms before any scan runs."""
    from . import discover
    print(discover.maybe_sync())
    for name in core.engagements():
        if core.load_cfg(name).get("watch") and core.posture(name)[0] == "ARMED":
            try:
                print(name, pipeline.run(name, "passive"))
            except core.NotAuthorized as exc:
                print(name, exc)


def cmd_status(args):
    data = core.state()
    if args.json:
        print(json.dumps(data, indent=2))
        return
    print(f"{'TARGET':24}{'STATE':10}{'C/H/M/L':12}{'HOSTS':7}{'WEB':6}{'NEW24H':8}LAST RUN")
    for e in data["engagements"]:
        s, c, r = e["severity"], e["counts"], e["run"]
        sev = f"{s['critical']}/{s['high']}/{s['medium']}/{s['low']}"
        print(f"{e['name'][:23]:24}{e['posture']:10}{sev:12}{c.get('host', 0):<7}{c.get('service', 0):<6}"
              f"{e['deltas_24h']:<8}{(r['profile'] + ' ' + r['status']) if r else '-'}")


def cmd_doctor(_args):
    health = core.tool_health()
    for name, ok in sorted(health.items()):
        print(f"{'ok     ' if ok else 'MISSING'} {name}")
    print(f"{'ok     ' if core.SCOPE_ENGINE.exists() else 'MISSING'} scope engine")
    print(f"{'ok     ' if core.TEMPLATES.exists() else 'MISSING'} nuclei templates")
    missing = [k for k in ("nmap", "sqlmap") if not health.get(k)]
    if missing:
        print("\nOptional system packages:\n  sudo pacman -S --needed " + " ".join(missing))


def cmd_update(_args):
    from . import templates
    subprocess.run([str(core.BIN / "nuclei"), "-update-templates", "-ud", str(core.TEMPLATES), "-silent"], check=True)
    print(f"{templates.build()} read-only templates allowed")


def cmd_ai(args):
    from . import ai
    cfg = ai.load_config()
    if ai.consent_needed(args.name, cfg):
        if not sys.stdin.isatty():
            sys.exit(f"refused: sending {args.name} data to {ai.LABELS.get(cfg.get('provider'))} needs consent. "
                     "Run this command in a terminal, or approve it in the TUI.")
        print(f"This sends collected recon for {args.name} to {ai.LABELS.get(cfg.get('provider'))}.")
        print("Hostnames are replaced with aliases" if cfg.get("redact", True) else "Hostnames are sent as-is")
        print("Check that the program allows sharing data with third-party services.")
        if input("Type yes to allow this for this target: ").strip().lower() != "yes":
            sys.exit("Not sent.")
        ai.grant_consent(args.name, cfg)
    status = ai.analyze(args.name)
    latest = core.ai_latest(args.name)
    if status != "done":
        sys.exit(f"AI analysis failed: {latest['error'] if latest else 'unknown error'}")
    result = latest["result"]
    print(result["summary"] + "\n")
    for p in result["priorities"]:
        print(f"[{p['confidence']}] {p['vuln_class']}: {p['asset']}\n    why: {p['why']}\n    test: {p['manual_test']}")
    for step in result["next_steps"]:
        print(f"- {step}")


def cmd_ai_setup(_args):
    from . import ai
    providers = ai.detect()
    for i, p in enumerate(providers, 1):
        print(f"{i}. {ai.LABELS[p['id']]:<30} {'ready' if p['ready'] else '     '}  {p['detail']}")
    choice = providers[int(input("Choose a provider number: ")) - 1]
    cfg = {"provider": choice["id"], "redact": True}
    if choice["models"]:
        print("Models: " + ", ".join(choice["models"]))
    cfg["model"] = input(f"Model [{ai.DEFAULT_MODEL.get(choice['id']) or 'default'}]: ").strip() or ai.DEFAULT_MODEL.get(choice["id"], "")
    if choice["id"] == "openai-compatible":
        cfg["base_url"] = input("Base URL (ending in /v1): ").strip()
    if choice["id"] in ("anthropic", "openai-compatible"):
        import getpass
        env = input("Environment variable that holds the key (leave empty to paste a key): ").strip()
        if env:
            cfg["key_env"] = env
        else:
            key = getpass.getpass("API key (saved to ~/.config/deadfall, mode 600): ").strip()
            if key:
                ai.save_key(choice["id"], key)
    ai.save_config(cfg)
    if input("Send a short test prompt now? [y/N] ").strip().lower() == "y":
        try:
            print(ai.test(cfg))
        except ai.AIError as exc:
            print(f"test failed: {exc}")
    print("Saved.")


def cmd_discover(args):
    from . import discover
    if args.sync or not discover.status()["synced"]:
        print("synced:", discover.sync())
    if args.import_key:
        name = discover.import_program(args.import_key)
        print(f"Imported as {name} (not armed). Verify {core.eng_dir(name) / 'scope.md'} against the program page.")
        return
    rows = discover.search(q=args.q or "", bounty=args.bounty, kind=args.kind, min_auto=args.min_assets,
                           min_payout=args.min_payout, fresh_days=args.fresh_days, sort=args.sort,
                           platforms=tuple(args.platform) if args.platform else discover.PLATFORMS)
    print(f"{'SCORE':6}{'PLATFORM':11}{'PROGRAM':34}{'AUTO':6}{'WILD':6}{'PAYOUT':9}KEY")
    for p in rows[:args.limit]:
        payout = f"${p['max_payout']:,}" if p["max_payout"] else ("paid" if p["bounty"] else "vdp")
        print(f"{p['score']:<6}{p['platform']:11}{p['name'][:32]:34}{p['auto']:<6}{p['wild']:<6}{payout:9}{p['key']}")


def cmd_findings(args):
    for f in core.state(args.name)["findings"]:
        print(f"#{f['id']:<5}{f['severity']:9}{f['status']:10}{f['title'][:50]:52}{f['target'][:70]}")


def cmd_triage(args):
    if args.status not in core.TRIAGE:
        sys.exit(f"status must be one of {core.TRIAGE}")
    conn = core.db()
    changed = conn.execute("UPDATE findings SET status=? WHERE id=?", (args.status, args.id)).rowcount
    conn.commit()
    print("updated" if changed else "no such finding")


def cmd_draft(args):
    conn = core.db()
    row = conn.execute("SELECT * FROM findings WHERE id=?", (args.id,)).fetchone()
    if not row:
        sys.exit("no such finding")
    folder = core.eng_dir(row["eng"]) / "findings"
    folder.mkdir(exist_ok=True)
    number = len(list(folder.glob("finding-*.md"))) + 1
    latest = core.ai_latest(row["eng"]) or {}
    note = next((n for n in ((latest.get("result") or {}).get("finding_notes") or [])
                 if n["finding_id"] == row["id"]), None)
    ai_line = (f"**AI note ({latest.get('provider')}):** {note['verdict']}: {note['why']}\n" if note else "")
    slug = re.sub(r"[^a-z0-9]+", "-", row["title"].lower()).strip("-")[:40]
    path = folder / f"finding-{number:02d}-{slug}.md"
    path.write_text(f"""# {row['title']}

**Status:** DRAFT, unvalidated scanner lead
**Suggested severity:** {row['severity']}
**Asset:** `{row['target']}`
**Source:** {row['tool']} ({row['detail']})
{ai_line}
## Validation gate
- [ ] Reproduced by hand, not just by the scanner
- [ ] Asset confirmed in scope on the program page today
- [ ] Real impact shown against an account I own
- [ ] Not a known issue, duplicate, or listed exclusion
- [ ] Evidence redacted

## Summary

## Steps to reproduce

## Impact

## Remediation
""")
    conn.execute("UPDATE findings SET status='triaging' WHERE id=?", (args.id,))
    conn.commit()
    print(path)


def cmd_export(args):
    """Self-contained HTML snapshot. Target names and URLs are removed by default."""
    data = core.state()
    if not args.include_targets:
        names = {e["name"]: f"target-{i + 1}" for i, e in enumerate(data["engagements"])}
        for e in data["engagements"]:
            e["name"] = names[e["name"]]
            e["errors"] = []
        data["findings"] = [{"id": f["id"], "eng": names.get(f["eng"], "?"), "severity": f["severity"],
                             "title": "withheld", "target": "withheld", "tool": f["tool"], "status": f["status"],
                             "first_seen": f["first_seen"]} for f in data["findings"]]
        data["events"], data["surface"], data["discover"] = [], [], {}
        for e in data["engagements"]:
            e["ai"] = None
    html = (core.ROOT / "web/index.html").read_text()
    blob = json.dumps(data).replace("<", "\\u003c")
    Path(args.output).write_text(html.replace("/*SNAPSHOT*/", f"window.DEADFALL_SNAPSHOT={blob};"))
    print(args.output)


def main():
    parser = argparse.ArgumentParser(prog="deadfall", description="Scope-gated bug bounty monitor")
    sub = parser.add_subparsers(dest="cmd")
    def add(name, fn, *names, **kw):
        p = sub.add_parser(name, **kw)
        for n in names:
            p.add_argument(n)
        p.set_defaults(fn=fn)
        return p
    add("new", cmd_new, "name", help="create an engagement folder")
    p = add("arm", cmd_arm, "name", help="authorize active testing")
    p.add_argument("--program-url"); p.add_argument("--rate", type=int)
    p.add_argument("--watch", action="store_true"); p.add_argument("--header", action="append")
    p.add_argument("--seed", action="append")
    add("disarm", cmd_disarm, "name")
    p = add("check", cmd_check, "name", help="test targets against scope"); p.add_argument("targets", nargs="+")
    p = add("run", cmd_run, "name"); p.add_argument("-p", "--profile", default="standard", choices=pipeline.PROFILES)
    p = add("code", cmd_code, "name", help="secret + SAST scan of local repos"); p.add_argument("path", nargs="*")
    add("stop", cmd_stop, "name")
    add("watch", cmd_watch)
    p = add("status", cmd_status); p.add_argument("--json", action="store_true")
    add("doctor", cmd_doctor)
    add("update", cmd_update, help="refresh nuclei templates and rebuild the read-only allowlist")
    add("ai", cmd_ai, "name", help="AI analysis of collected data (advisory, never touches targets)")
    add("ai-setup", cmd_ai_setup, help="choose and connect an AI provider")
    p = add("discover", cmd_discover, help="search public bug bounty programs")
    p.add_argument("q", nargs="?"); p.add_argument("--sync", action="store_true")
    p.add_argument("--platform", action="append", choices=("hackerone", "bugcrowd", "intigriti", "yeswehack"))
    p.add_argument("--bounty", default="any", choices=("any", "paid", "vdp"))
    p.add_argument("--kind", default="any", choices=("any", "wildcard", "web", "api", "cidr", "mobile", "source", "contract"))
    p.add_argument("--min-assets", type=int, default=1); p.add_argument("--min-payout", type=int, default=0)
    p.add_argument("--fresh-days", type=int, default=0)
    p.add_argument("--sort", default="score", choices=("score", "payout", "fresh", "name", "assets"))
    p.add_argument("--limit", type=int, default=25); p.add_argument("--import", dest="import_key", metavar="KEY")
    add("findings", cmd_findings, "name")
    add("triage", cmd_triage, "id", "status")
    add("draft", cmd_draft, "id", help="write a report draft for a finding")
    p = add("export", cmd_export, "output", help="write a shareable HTML snapshot")
    p.add_argument("--include-targets", action="store_true")
    add("serve", lambda _a: __import__("dfall.server").server.serve())
    p = add("tui", lambda a: __import__("dfall.tui").tui.main(intro=not a.no_intro))
    p.add_argument("--no-intro", action="store_true", help="skip the startup animation")
    args = parser.parse_args()
    if not args.cmd:
        from .tui import main as tui
        return tui()
    try:
        args.fn(args)
    except (core.NotAuthorized, ValueError) as exc:
        sys.exit(f"refused: {exc}")
