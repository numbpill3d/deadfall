"""Deadfall terminal interface: monochrome, guided, quietly animated."""
from __future__ import annotations

import json
import math
import os
import random
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

from rich.style import Style
from rich.text import Text
from textual.app import App, ComposeResult, ScreenStackError, SuspendNotSupported
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.coordinate import Coordinate
from textual.css.query import NoMatches
from textual.screen import ModalScreen, Screen
from textual.theme import Theme
from textual.widgets import Button, Checkbox, ContentSwitcher, DataTable, Input, Label, OptionList, Select, Static
from textual.widgets.option_list import Option

from . import ai, core, discover
from .pipeline import PROFILES
from .templates import SAFE_LIST

LOGO = [
    "██████╗ ███████╗ █████╗ ██████╗ ███████╗ █████╗ ██╗     ██╗     ",
    "██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██║     ██║     ",
    "██║  ██║█████╗  ███████║██║  ██║█████╗  ███████║██║     ██║     ",
    "██║  ██║██╔══╝  ██╔══██║██║  ██║██╔══╝  ██╔══██║██║     ██║     ",
    "██████╔╝███████╗██║  ██║██████╔╝██║     ██║  ██║███████╗███████╗",
    "╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝",
]
SMALL_LOGO = ["D E A D F A L L"]
TAGLINE = "scope-gated recon  /  change detection  /  triage"
SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
SPARK = "▁▂▃▄▅▆▇█"
VIEWS = (("v-brief", "Brief"), ("v-findings", "Findings"), ("v-surface", "Surface"),
         ("v-activity", "Activity"), ("v-tools", "Tools"), ("v-ai", "AI"))
CONF = {"high": f"bold #f4f4f4", "medium": "#c4c4c4", "low": "#8a8a8a"}
VERDICT = {"likely-real": ("REAL?", "bold #f4f4f4"), "needs-check": ("CHECK", "#c4c4c4"),
           "likely-false-positive": ("FP?", "#6e6e6e")}
PROGRAM_HOSTS = ("hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com")
POSTURE = {"ARMED": ("●", "armed", "#f4f4f4"), "CODE": ("◇", "code audit", "#a8a8a8"),
           "UNARMED": ("○", "not armed", "#707070"), "STALE": ("◐", "scope changed", "#e0e0e0"),
           "BLOCKED": ("×", "scope error", "#ffffff")}
SEV = {"critical": ("CRIT", "bold #000000 on #f4f4f4"), "high": ("HIGH", "bold #f4f4f4"),
       "medium": ("MED ", "#c4c4c4"), "low": ("LOW ", "#8a8a8a"), "info": ("INFO", "#5c5c5c")}
PROFILE_TEXT = {
    "passive": ("Passive", "Third-party sources and DNS. No HTTP requests to the target."),
    "standard": ("Standard", "Probe, crawl, diff JavaScript, run read-only checks."),
    "deep": ("Deep", "Adds port scan and content discovery. Noisy, check program rules first."),
}
DIM, MID, TEXT, HI = "#5c5c5c", "#8a8a8a", "#c4c4c4", "#f4f4f4"


def gray(level: float) -> str:
    n = max(0, min(255, int(level)))
    return f"#{n:02x}{n:02x}{n:02x}"


def ago(ts) -> str:
    if not ts:
        return "-"
    delta = max(0, time.time() - ts)
    for size, unit in ((86400, "d"), (3600, "h"), (60, "m")):
        if delta >= size:
            return f"{int(delta / size)}{unit}"
    return f"{int(delta)}s"


def keycap(text: Text, key: str, label: str) -> None:
    text.append(f" {key} ", style="bold #0a0a0a on #c4c4c4")
    text.append(f" {label}   ", style=MID)


def rule(text: Text, title: str, width: int) -> None:
    text.append(title.upper(), style=f"bold {MID}")
    text.append(" " + "─" * max(0, width - len(title) - 1) + "\n", style="#2a2a2a")


class Splash(ModalScreen):
    """Slab drops, logo resolves, real startup checks report. Any key skips."""

    IMPACT, END = 0.52, 2.75
    DEFAULT_CSS = "Splash { background: #0a0a0a; align: center middle; } #stage { width: 100%; height: 100%; }"

    def __init__(self):
        super().__init__()
        self.checks = []
        self.done = False
        rng = random.Random(7)
        self.dust = [(rng.uniform(-30, 30), rng.uniform(-7, -1), rng.uniform(.35, .95), rng.choice("·.'˙:"))
                     for _ in range(80)]
        self.jitter = [rng.random() for _ in range(997)]

    def compose(self) -> ComposeResult:
        yield Static("", id="stage", markup=False)

    def on_mount(self):
        self.t0 = time.monotonic()
        self.set_interval(1 / 24, self.frame)
        self.run_worker(self.boot, thread=True)

    def boot(self):
        tools = core.tool_health()
        try:
            with socket.create_connection(("127.0.0.1", core.PORT), timeout=.2):
                api = "online"
        except OSError:
            api = "offline"
        allowed = len(SAFE_LIST.read_text().splitlines()) if SAFE_LIST.exists() else 0
        self.checks = [("scope engine", "ready" if core.SCOPE_ENGINE.exists() else "MISSING"),
                       ("toolchain", f"{sum(tools.values())}/{len(tools)}"),
                       ("read-only checks", f"{allowed:,}" if allowed else "MISSING"),
                       ("targets", str(len(core.engagements()))), ("monitor api", api)]

    def frame(self):
        elapsed = time.monotonic() - self.t0
        if elapsed >= self.END:
            return self.finish()
        self.query_one("#stage").update(self.scene(self.size.width, self.size.height, elapsed))

    def scene(self, w: int, h: int, t: float) -> Text:
        logo = LOGO if w >= len(LOGO[0]) + 2 and h >= 18 else SMALL_LOGO
        lw, lh = len(logo[0]), len(logo)
        lx, ly = max(0, (w - lw) // 2), max(1, (h - lh - 10) // 2)
        ground = ly + lh
        shake = 1 if self.IMPACT <= t < self.IMPACT + .09 else 0
        chars = [[" "] * w for _ in range(h)]
        lum = [[0] * w for _ in range(h)]

        def put(x, y, ch, level):
            y += shake
            if 0 <= x < w and 0 <= y < h:
                chars[y][x], lum[y][x] = ch, level

        reach = min(1, t / .3) * (lw / 2 + 4)
        for x in range(int(w / 2 - reach), int(w / 2 + reach)):
            put(x, ground, "─", 58)
        if t < self.IMPACT:
            top = int((ground - 2) * (t / self.IMPACT) ** 2)
            for x in range(lx, lx + lw):
                for row, (ch, level) in enumerate((("▄", 210), ("█", 235))):
                    put(x, top + row, ch, level)
                for trail in range(1, 4):
                    if (x + trail) % (trail + 2) == 0:
                        put(x, top - trail, "░", 70 - trail * 15)
            put(w // 2, ground - 1, "╱", 120)
        else:
            since = t - self.IMPACT
            mid = lx + lw / 2
            for y, line in enumerate(logo):
                for i, ch in enumerate(line):
                    if ch == " ":
                        continue
                    x = lx + i
                    wobble = self.jitter[(x * 31 + y * 17) % 997]
                    reveal = .06 + .62 * abs(x - mid) / (lw / 2) + wobble * .12
                    if since < reveal:
                        put(x, ly + y, "░▒▓"[int(wobble * 3)], 45 + since * 110)
                    else:
                        settled = 238 if ch == "█" else 92
                        flash = max(0, 1 - (since - reveal) / .22)
                        put(x, ly + y, ch, settled + (255 - settled) * flash)
            for vx, vy, life, ch in self.dust:
                if since < life:
                    put(int(w / 2 + vx * since * 1.6), int(ground + vy * since + 14 * since ** 2),
                        ch, 150 * (1 - since / life))
            shown = int(max(0, since - .55) * 70)
            line = TAGLINE[:shown]
            for i, ch in enumerate(line):
                put((w - len(TAGLINE)) // 2 + i, ground + 2, ch, 125)
            for row, (label, value) in enumerate(self.checks):
                start = .95 + row * .11
                if since >= start:
                    fade = min(1, (since - start) / .16)
                    row_text = f"{label:.<28} {value:>8}"
                    x0 = (w - len(row_text)) // 2
                    for i, ch in enumerate(row_text):
                        level = 70 if ch == "." else 150 if i < len(label) else 235
                        put(x0 + i, ground + 4 + row, ch, level * fade)
        fade = min(1, (self.END - t) / .24)
        out = Text(no_wrap=True)
        for y in range(h):
            x = 0
            while x < w:
                level = lum[y][x]
                end = x
                while end < w and lum[y][end] == level:
                    end += 1
                out.append("".join(chars[y][x:end]), style=gray(level * fade) if level else None)
                x = end
            if y < h - 1:
                out.append("\n")
        return out

    def finish(self):
        if not self.done:
            self.done = True
            self.dismiss(None)

    def on_key(self, event):
        event.stop()
        self.finish()

    def on_click(self):
        self.finish()


class Modal(ModalScreen):
    BINDINGS = [("escape", "cancel", "Cancel")]

    def action_cancel(self):
        self.dismiss(None)


class RunMenu(Modal):
    def __init__(self, name):
        super().__init__()
        self.target = name

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(Text(f"Run scan on {self.target}", style=f"bold {HI}"), markup=False)
            options = []
            for key, (title, about) in PROFILE_TEXT.items():
                prompt = Text(title + "\n", style=f"bold {HI}")
                prompt.append(about + "\n", style=MID)
                options.append(Option(prompt, id=key))
            yield OptionList(*options, id="menu")
            yield Static(Text("↑↓ choose   enter start   esc cancel", style=DIM), markup=False)

    def on_option_list_option_selected(self, event):
        self.dismiss(event.option.id)


class ArmDialog(Modal):
    def __init__(self, name, info, rate):
        super().__init__()
        self.target, self.info, self.rate = name, info, rate

    def compose(self) -> ComposeResult:
        summary = Text(f"Authorize {self.target}\n\n", style=f"bold {HI}")
        groups = (("Exact hosts", self.info.exact), ("Subdomains of", self.info.wildcards), ("CIDR", self.info.cidrs),
                  ("Regex", self.info.regexes), ("Denied", self.info.denied), ("Manual only", self.info.manual))
        for label, rows in groups:
            if rows:
                summary.append(f"{label}\n", style=MID)
                for row in rows[:6]:
                    summary.append(f"  {core.clean(row, 56)}\n", style=TEXT)
                if len(rows) > 6:
                    summary.append(f"  and {len(rows) - 6} more\n", style=DIM)
        upstream = core.eng_dir(self.target) / "scope.upstream.md"
        if upstream.exists() and upstream.stat().st_mtime > (core.eng_dir(self.target) / "scope.md").stat().st_mtime:
            summary.append("\nThe program's published scope changed since this scope.md was written. "
                           "Compare it with scope.upstream.md first.\n", style=f"bold {HI}")
        summary.append(f"\nAutomated requests at up to {self.rate}/s. Confirm the program allows this.\n", style=TEXT)
        summary.append("Type the target name to authorize.", style=MID)
        with Vertical(classes="dialog"):
            yield VerticalScroll(Static(summary, markup=False), id="scope-list")
            yield Input(placeholder=self.target, id="confirm")
            yield Static(Text("enter authorize   esc cancel", style=DIM), id="arm-note", markup=False)

    def on_mount(self):
        self.query_one("#confirm").focus()

    def on_input_submitted(self, event):
        if event.value.strip() == self.target:
            self.dismiss(True)
        else:
            self.query_one("#arm-note").update(Text("Name does not match. Not armed.", style=f"bold {HI}"))


class Prompt(Modal):
    def __init__(self, title, about, placeholder=""):
        super().__init__()
        self.heading, self.about, self.placeholder = title, about, placeholder

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(Text(self.heading, style=f"bold {HI}"), markup=False)
            yield Static(Text(self.about, style=MID), markup=False)
            yield Input(placeholder=self.placeholder, id="answer")
            yield Static(Text("enter confirm   esc cancel", style=DIM), markup=False)

    def on_mount(self):
        self.query_one("#answer").focus()

    def on_input_submitted(self, event):
        self.dismiss(event.value.strip() or None)


class ProviderWizard(Modal):
    """Choose and connect an AI provider. Only tool-less providers are offered."""

    def __init__(self):
        super().__init__()
        self.providers = []
        self.choice = None

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog wide"):
            yield Static(Text("Connect an AI provider", style=f"bold {HI}"), markup=False)
            yield Static(Text("AI reads what Deadfall collected and suggests what to test by hand. "
                              "It never runs tools or sends requests to targets.", style=MID), markup=False)
            yield OptionList(id="providers")
            with Vertical(id="pform"):
                yield Label("Model", classes="field")
                yield Select([], id="model-select", allow_blank=True, prompt="choose a model")
                yield Input(id="model-input", placeholder="default")
                yield Label("Base URL", classes="field base")
                yield Input(id="base-url", placeholder="https://host/v1", classes="base")
                yield Label("API key", classes="field key")
                yield Input(id="key-env", placeholder="environment variable name, e.g. ANTHROPIC_API_KEY", classes="key")
                yield Input(id="key", password=True, placeholder="or paste a key (stored mode 600)", classes="key")
                yield Checkbox("Hide hostnames from cloud providers", value=True, id="redact")
                yield Static("", id="wiz-status", markup=False)
                with Horizontal(classes="buttons"):
                    yield Button("Test", id="wiz-test")
                    yield Button("Save", id="wiz-save", classes="primary")
                    yield Button("Cancel", id="wiz-cancel")

    def on_mount(self):
        self.query_one("#pform").display = False
        self.run_worker(self._detect, thread=True)

    def _detect(self):
        found = ai.detect()
        self.app.call_from_thread(self._fill, found)

    def _fill(self, found):
        self.providers = found
        menu = self.query_one("#providers")
        current = ai.load_config().get("provider")
        for p in found:
            line = Text(("● " if p["ready"] else "○ ") + ai.LABELS[p["id"]], style=f"bold {HI}" if p["ready"] else TEXT)
            if p["id"] == current:
                line.append("  current", style=MID)
            line.append("\n  " + p["detail"] + ("" if p["local"] else "  ·  data leaves this machine") + "\n", style=MID)
            menu.add_option(Option(line, id=p["id"]))
        menu.focus()

    def on_option_list_option_selected(self, event):
        self.choice = next(p for p in self.providers if p["id"] == event.option.id)
        cid = self.choice["id"]
        cfg = ai.load_config() if ai.load_config().get("provider") == cid else {}
        self.query_one("#providers").display = False
        self.query_one("#pform").display = True
        models = self.choice["models"]
        select, typed = self.query_one("#model-select"), self.query_one("#model-input")
        select.display, typed.display = bool(models), not models
        if models:
            select.set_options([(m, m) for m in models])
            wanted = cfg.get("model") or ai.DEFAULT_MODEL.get(cid)
            if wanted in models:
                select.value = wanted
        typed.value = cfg.get("model", "")
        typed.placeholder = "default model of your Claude Code login" if cid == "claude-cli" else "model name"
        for widget in self.query(".base"):
            widget.display = cid == "openai-compatible"
        for widget in self.query(".key"):
            widget.display = cid in ("anthropic", "openai-compatible")
        self.query_one("#base-url").value = cfg.get("base_url", "")
        self.query_one("#key-env").value = cfg.get("key_env", "")
        self.query_one("#redact").display = not self.choice["local"]
        self.query_one("#redact").value = cfg.get("redact", True)
        note = {"claude-cli": "Runs claude -p with every tool disabled and your settings and hooks skipped.",
                "anthropic": "Uses claude-opus-5-5 with refusal fallback turned on.",
                "ollama": "Private. Small local models give rougher suggestions and can take minutes."}.get(cid, "")
        self.query_one("#wiz-status").update(Text(note, style=MID))

    def _cfg(self) -> dict:
        cid = self.choice["id"]
        select = self.query_one("#model-select")
        model = (select.value if select.display and select.value not in (Select.BLANK, None) else
                 self.query_one("#model-input").value.strip())
        cfg = {"provider": cid, "model": model or ai.DEFAULT_MODEL.get(cid, ""),
               "redact": self.query_one("#redact").value}
        if cid == "openai-compatible":
            cfg["base_url"] = self.query_one("#base-url").value.strip()
        if self.query_one("#key-env").value.strip():
            cfg["key_env"] = self.query_one("#key-env").value.strip()
        key = self.query_one("#key").value.strip()
        if key:
            ai.save_key(cid, key)
            self.query_one("#key").value = ""
        return cfg

    def on_button_pressed(self, event):
        if event.button.id == "wiz-cancel":
            self.dismiss(None)
            return
        if not self.choice:
            return
        cfg = self._cfg()
        if event.button.id == "wiz-save":
            ai.save_config(cfg)
            self.dismiss(True)
            return
        self.query_one("#wiz-status").update(Text("Testing, this sends one short prompt...", style=TEXT))
        self.run_worker(lambda: self._test(cfg), thread=True)

    def _test(self, cfg):
        try:
            message, style = f"Connected: {ai.test(cfg)}", f"bold {HI}"
        except ai.AIError as exc:
            message, style = f"Failed: {exc}", TEXT
        self.app.call_from_thread(self.query_one("#wiz-status").update, Text(core.clean(message, 300), style=style))


class Consent(Modal):
    def __init__(self, name, cfg):
        super().__init__()
        self.target, self.cfg = name, cfg

    def compose(self) -> ComposeResult:
        text = Text(f"Send {self.target} data to {ai.LABELS.get(self.cfg.get('provider'))}?\n\n", style=f"bold {HI}")
        text.append("Deadfall sends the top assets, scanner findings, and recent changes for this target. ", style=TEXT)
        text.append("Domains and IPs are replaced with aliases, but URL paths, subdomain labels, page titles, and "
                    "finding titles are still sent and can identify the program. " if self.cfg.get("redact", True)
                    else "Hostnames are sent as they are. ", style=HI)
        text.append("\n\nMany programs forbid sharing findings with third parties. Check the program rules first. "
                    "A local Ollama model keeps everything on this machine.", style=MID)
        with Vertical(classes="dialog"):
            yield Static(text, markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Allow for this target", id="allow", classes="primary")
                yield Button("Cancel", id="deny")

    def on_button_pressed(self, event):
        self.dismiss(event.button.id == "allow")


class Discover(Screen):
    """Search public program scopes. Reads a dataset only; never touches program assets."""

    BINDINGS = [("escape", "back", "Back"), ("ctrl+s", "search", "Search")]
    KINDS = [("Any type", "any"), ("Wildcard domains", "wildcard"), ("Web apps", "web"), ("APIs", "api"),
             ("IP ranges", "cidr"), ("Mobile", "mobile"), ("Source code", "source"), ("Smart contracts", "contract")]

    def __init__(self):
        super().__init__()
        self.rows = []

    def compose(self) -> ComposeResult:
        yield Static("", id="dhdr", markup=False)
        with Horizontal(id="dbody"):
            with VerticalScroll(id="filters"):
                yield Label("Search", classes="field")
                yield Input(id="dq", placeholder="name, domain, keyword")
                yield Button("Search", id="dgo", classes="primary")
                yield Label("Platforms", classes="field")
                for platform in discover.PLATFORMS:
                    yield Checkbox(platform.capitalize(), value=True, id=f"pf-{platform}")
                yield Label("Rewards", classes="field")
                yield Select([("Any", "any"), ("Pays bounties", "paid"), ("VDP, no bounty", "vdp")], value="paid",
                             allow_blank=False, id="dbounty")
                yield Label("Has asset type", classes="field")
                yield Select(self.KINDS, value="any", allow_blank=False, id="dkind")
                yield Label("Min testable assets", classes="field")
                yield Input("1", id="dauto", type="integer")
                yield Label("Min payout, USD", classes="field")
                yield Input("0", id="dpay", type="integer")
                yield Label("Freshness", classes="field")
                yield Select([("Any time", 0), ("New or changed, 7 days", 7), ("New or changed, 30 days", 30)],
                             value=0, allow_blank=False, id="dfresh")
                yield Label("Sort by", classes="field")
                yield Select([("Best match", "score"), ("Most testable assets", "assets"), ("Highest payout", "payout"),
                              ("Newest", "fresh"), ("Name", "name")], value="score", allow_blank=False, id="dsort")
                yield Checkbox("Hide already imported", value=False, id="dhide")
                yield Button("Apply filters", id="dgo2")
                yield Button("Alert me on new matches", id="dalert")
                yield Button("Sync program data", id="dsync")
            with Vertical(id="dresults"):
                yield DataTable(id="progs", cursor_type="row")
                yield Static("", id="pdetail", markup=False)
                with Horizontal(classes="buttons"):
                    yield Button("Import as target", id="dimport", classes="primary")
                    yield Button("Open program page", id="dopen")
                    yield Button("Back", id="dback")

    def on_mount(self):
        self.query_one("#progs").add_columns("SCORE", "PLATFORM", "PROGRAM", "TESTABLE", "WILD", "PAYOUT", "FRESH")
        self._header("")
        self._alert_label()
        if discover.status()["synced"]:
            self.action_search()
        else:
            self._sync()
        self.query_one("#dq").focus()

    def _header(self, note):
        st = discover.status()
        out = Text("DISCOVER PROGRAMS", style=f"bold {HI}")
        if st["synced"]:
            out.append(f"   {st['programs']} open programs, synced {ago(st['synced'])} ago", style=MID)
            if abs((st["baseline"] or 0) - st["synced"]) < 60:
                out.append("   freshness tracking starts after the next sync", style=DIM)
        else:
            out.append("   not synced yet", style=MID)
        if note:
            out.append(f"   {note}", style=TEXT)
        out.append("\nSource: public bounty-targets-data. Searching never contacts any program asset.", style=DIM)
        if discover.saved_filters():
            out.append("   alert on, checked every 12 hours", style=MID)
        self.query_one("#dhdr").update(out)

    def _alert_label(self):
        self.query_one("#dalert").label = "Remove new-match alert" if discover.saved_filters() else "Alert me on new matches"

    def _filters(self) -> dict:
        def number(widget_id):
            try:
                return max(0, int(self.query_one(widget_id).value or 0))
            except ValueError:
                return 0
        return {"q": self.query_one("#dq").value, "bounty": self.query_one("#dbounty").value,
                "platforms": tuple(p for p in discover.PLATFORMS if self.query_one(f"#pf-{p}").value),
                "kind": self.query_one("#dkind").value, "min_auto": number("#dauto"), "min_payout": number("#dpay"),
                "fresh_days": self.query_one("#dfresh").value, "sort": self.query_one("#dsort").value,
                "hide_imported": self.query_one("#dhide").value}

    def action_search(self):
        filters = self._filters()
        self._header("searching")
        self.run_worker(lambda: self.app.call_from_thread(self._show, discover.search(**filters)),
                        thread=True, exclusive=True, group="search")

    def _sync(self):
        self._header("downloading program data")

        def work():
            try:
                counts = discover.sync()
                note = f"synced {sum(counts.values())} programs"
            except Exception as exc:  # shown to the user, never hidden
                note = f"sync failed: {core.clean(exc, 120)}"
            self.app.call_from_thread(self._header, note)
            self.app.call_from_thread(self.action_search)
        self.run_worker(work, thread=True, exclusive=True, group="sync")

    def _show(self, rows):
        self.rows = rows
        table = self.query_one("#progs")
        table.clear()
        for p in rows:
            payout = f"${p['max_payout']:,}" if p["max_payout"] else ("paid" if p["bounty"] else "vdp")
            name = Text(p["name"][:34], style=TEXT)
            if p["imported"]:
                name.append("  ✓", style=HI)
            table.add_row(Text(f"{SPARK[min(7, p['score'] * 8 // 101)]} {p['score']:>3}",
                               style=HI if p["score"] >= 70 else TEXT if p["score"] >= 45 else MID),
                          Text(p["platform"], style=DIM), name, Text(str(p["auto"]), style=TEXT),
                          Text(str(p["wild"] or "-"), style=MID), Text(payout, style=MID),
                          Text(p["fresh"], style=f"bold {HI}" if p["fresh"] else DIM))
        self._header(f"{len(rows)} match")
        self._detail()

    def _current(self):
        table = self.query_one("#progs")
        return self.rows[table.cursor_row] if self.rows and 0 <= table.cursor_row < len(self.rows) else None

    def _detail(self):
        p = self._current()
        out = Text()
        if not p:
            out.append("No programs match these filters.", style=DIM)
            return self.query_one("#pdetail").update(out)
        full = discover.program(p["key"]) or {"in": [], "out": []}
        lines = discover.scope_lines(full["in"], full["out"])
        out.append(p["name"], style=f"bold {HI}")
        out.append(f"   {p['platform']}   {', '.join(p['kinds'])}\n", style=MID)
        testable = [t for t in lines["in"] if core.classify_token(t)[0] != "manual"]
        out.append(f"{p['auto']} testable after arming, {len(full['in']) - len(testable)} other assets for hand testing\n", style=TEXT)
        blocked = discover.unenforceable(lines["out"])
        if blocked:
            out.append(f"Has exclusions Deadfall cannot enforce ({', '.join(blocked[:2])}). "
                       "Edit them into host rules before arming.\n", style=f"bold {HI}")
        out.append("in   ", style=DIM)
        out.append("  ".join(testable[:8]) + (" ..." if len(testable) > 8 else "") + "\n", style=TEXT)
        if lines["out"]:
            out.append("out  ", style=DIM)
            out.append("  ".join(lines["out"][:6]) + (" ..." if len(lines["out"]) > 6 else ""), style=MID)
        if p["imported"]:
            out.append(f"\nAlready imported as {p['imported']}", style=HI)
        self.query_one("#pdetail").update(out)

    def on_data_table_row_highlighted(self, event):
        self._detail()

    def on_input_submitted(self, event):
        self.action_search()

    def on_button_pressed(self, event):
        bid = event.button.id
        if bid in ("dgo", "dgo2"):
            self.action_search()
        elif bid == "dalert":
            if discover.saved_filters():
                discover.save_alert(None)
                self.notify("Alert removed.")
            else:
                filters = {**self._filters(), "platforms": list(self._filters()["platforms"])}
                discover.save_alert(filters)
                self.notify("Alert saved. New programs matching these filters will notify you after each sync.",
                            timeout=6)
            self._alert_label()
            self._header("")
        elif bid == "dsync":
            self._sync()
        elif bid == "dback":
            self.action_back()
        elif bid == "dopen":
            p = self._current()
            if p:
                host = (urlsplit(p["url"]).hostname or "").lower()
                if urlsplit(p["url"]).scheme == "https" and any(host == h or host.endswith("." + h) for h in PROGRAM_HOSTS):
                    subprocess.Popen(["xdg-open", p["url"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
                else:
                    self.notify("That link is not on a known platform domain.", severity="warning")
        elif bid == "dimport":
            p = self._current()
            if not p:
                return
            if p["imported"]:
                return self.notify(f"Already imported as {p['imported']}.")
            try:
                name = discover.import_program(p["key"])
            except (ValueError, subprocess.CalledProcessError) as exc:
                return self.notify(core.clean(exc, 120), severity="error")
            self.app.selected = name
            self.app.notify(f"Imported {name}, not armed. Review its scope, then press a.", timeout=6)
            self.app.reload()
            self.dismiss(name)

    def action_back(self):
        self.dismiss(None)


class TargetSettings(Modal):
    """Rate, program headers, and passive watch. Raising the rate past the armed rate disarms."""

    def __init__(self, name):
        super().__init__()
        self.target = name
        self.cfg = core.load_cfg(name)

    def compose(self) -> ComposeResult:
        headers = self.cfg.get("headers") or []
        armed = self.cfg.get("armed") or {}
        with Vertical(classes="dialog"):
            yield Static(Text(f"Settings for {self.target}", style=f"bold {HI}"), markup=False)
            yield Label("Requests per second (1-100)", classes="field")
            yield Input(str(self.cfg["rate"]), id="s-rate", type="integer")
            if armed.get("rate"):
                yield Static(Text(f"Armed at {armed['rate']}/s. Going higher needs a re-arm.", style=DIM), markup=False)
            yield Label("Required headers", classes="field")
            current = ", ".join(h.split(":", 1)[0] for h in headers) or "none"
            yield Static(Text(f"Current: {current}. Values are hidden. Check the program page for what it requires.",
                              style=DIM), markup=False)
            yield Input(id="s-h1", placeholder="Name: value   (leave empty to keep current)")
            yield Input(id="s-h2", placeholder="Name: value")
            yield Checkbox("Remove current headers", value=False, id="s-clear")
            yield Checkbox("Passive watch every 6 hours (armed targets only)", value=bool(self.cfg.get("watch")), id="s-watch")
            yield Static("", id="s-status", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Save", id="s-save", classes="primary")
                yield Button("Cancel", id="s-cancel")

    def on_button_pressed(self, event):
        if event.button.id == "s-cancel":
            self.dismiss(None)
            return
        status = self.query_one("#s-status")
        try:
            rate = int(self.query_one("#s-rate").value or 0)
        except ValueError:
            rate = 0
        if not 1 <= rate <= 100:
            status.update(Text("Rate must be between 1 and 100.", style=f"bold {HI}"))
            return
        new = [v.strip() for v in (self.query_one("#s-h1").value, self.query_one("#s-h2").value) if v.strip()]
        bad = [h.split(":", 1)[0][:30] for h in new if not core.valid_header(h)]
        if bad:
            status.update(Text(f"Not a valid header: {bad[0]}. Use Name: value.", style=f"bold {HI}"))
            return
        cfg = core.load_cfg(self.target)
        cfg["rate"] = rate
        if self.query_one("#s-clear").value:
            cfg["headers"] = []
        if new:
            cfg["headers"] = new
        cfg["watch"] = self.query_one("#s-watch").value
        core.save_cfg(self.target, cfg)
        state, _ = core.posture(self.target)
        if cfg["watch"] and state != "ARMED":
            cfg["watch"] = False
            core.save_cfg(self.target, cfg)
        self.dismiss(state)


class Help(Modal):
    def compose(self) -> ComposeResult:
        text = Text("Keys\n\n", style=f"bold {HI}")
        for section, rows in (
            ("Move", (("↑↓ / j k", "move in the list"), ("tab", "switch between targets and content"),
                      ("1-6", "Brief, Findings, Surface, Activity, Tools, AI"), ("/", "filter findings and surface"))),
            ("Target", (("n", "new target"), ("d", "discover programs"), ("e", "edit scope"), ("s", "rate, headers, watch"), ("a", "arm target"),
                        ("r / enter", "choose a scan"), ("c", "scan a local repo"), ("i", "AI analysis"),
                        ("x", "stop the running scan"))),
            ("Findings", (("t", "next triage status"), ("v", "mark valid"), ("f", "mark false positive"),
                          ("o", "write report draft"))),
        ):
            text.append(section + "\n", style=f"bold {MID}")
            for key, about in rows:
                text.append(f"  {key:<12}", style=HI)
                text.append(about + "\n", style=TEXT)
            text.append("\n")
        text.append("any key closes", style=DIM)
        with Vertical(classes="dialog"):
            yield Static(text, markup=False)

    def on_key(self, event):
        event.stop()
        self.dismiss(None)


class Deadfall(App):
    TITLE = "DEADFALL"
    ENABLE_COMMAND_PALETTE = False
    CSS = """
    Screen { background: #0a0a0a; color: #c4c4c4; layers: base; }
    #hdr { height: 1; background: #0a0a0a; padding: 0 1; }
    #body { height: 1fr; border-top: solid #2a2a2a; border-bottom: solid #2a2a2a; }
    #rail { width: 32; border-right: solid #2a2a2a; padding: 0 1; }
    #rail-title { height: 2; color: #8a8a8a; text-style: bold; padding-top: 1; }
    #engs { height: 1fr; }
    #card { height: auto; max-height: 9; border-top: solid #2a2a2a; padding-top: 0; }
    #main { width: 1fr; padding: 0 2; }
    #tabs { height: 2; padding-top: 0; }
    #filter { display: none; height: 3; border: solid #4a4a4a; background: #0a0a0a; color: #f4f4f4; }
    #filter.on { display: block; }
    #filter:focus { border: solid #c4c4c4; }
    #views { height: 1fr; }
    #v-findings, #v-surface { height: 1fr; }
    #findings, #surface { height: 1fr; }
    #fdetail { height: auto; max-height: 7; border-top: solid #2a2a2a; }
    #hint { height: 1; padding: 0 1; background: #0a0a0a; }
    DataTable { background: #0a0a0a; color: #c4c4c4; scrollbar-size-vertical: 1; scrollbar-size-horizontal: 0;
                scrollbar-color: #3a3a3a; scrollbar-background: #0a0a0a; background-tint: #000000 0%; }
    DataTable:focus { background-tint: #000000 0%; }
    DataTable > .datatable--header { background: #0a0a0a; color: #5c5c5c; text-style: bold; }
    DataTable > .datatable--cursor { background: #2e2e2e; color: #ffffff; }
    DataTable > .datatable--hover { background: #181818; }
    DataTable:blur > .datatable--cursor { background: #1b1b1b; color: #c4c4c4; }
    VerticalScroll { scrollbar-size-vertical: 1; scrollbar-color: #3a3a3a; scrollbar-background: #0a0a0a; }
    Modal { align: center middle; background: #000000 62%; }
    .dialog { width: 68; max-width: 94%; height: auto; max-height: 90%; background: #101010;
              border: solid #6e6e6e; padding: 1 2; }
    .dialog Static { height: auto; }
    #scope-list { height: auto; max-height: 18; }
    #menu { height: auto; background: #101010; border: none; margin: 1 0; }
    #menu > .option-list--option-highlighted { background: #2e2e2e; color: #ffffff; }
    #menu:focus > .option-list--option-highlighted { background: #3a3a3a; color: #ffffff; }
    .dialog Input { background: #0a0a0a; border: solid #4a4a4a; color: #f4f4f4; margin: 1 0; }
    .dialog Input:focus { border: solid #e0e0e0; }
    #btn-discover { width: 100%; margin-top: 1; }
    #v-ai { height: 1fr; }
    #v-ai > .buttons { height: 3; margin-bottom: 1; }
    #ai-scroll { height: 1fr; }
    Button { background: #141414; color: #c4c4c4; border: tall #2e2e2e; min-width: 10; height: 3; text-style: none; }
    Button:hover { background: #1e1e1e; color: #ffffff; border: tall #5a5a5a; }
    Button:focus { background: #262626; color: #ffffff; border: tall #c4c4c4; text-style: bold; }
    Button.primary { background: #d8d8d8; color: #0a0a0a; border: tall #ffffff; text-style: bold; }
    Button.primary:hover, Button.primary:focus { background: #ffffff; color: #000000; }
    .buttons { height: auto; width: 100%; }
    .buttons Button { margin-right: 1; }
    Checkbox { background: #0a0a0a; color: #c4c4c4; border: none; padding: 0; height: 1; margin: 0 0 0 0; }
    Checkbox:focus { color: #ffffff; text-style: bold; }
    Checkbox > .toggle--button { background: #2a2a2a; color: #0a0a0a; }
    Checkbox.-on > .toggle--button { background: #e0e0e0; color: #0a0a0a; }
    Select { background: #0a0a0a; width: 100%; }
    Select > SelectCurrent { background: #0a0a0a; border: tall #3a3a3a; color: #e0e0e0; }
    Select:focus > SelectCurrent { border: tall #c4c4c4; }
    Select > SelectOverlay { background: #141414; color: #c4c4c4; border: tall #5a5a5a; }
    Input { background: #0a0a0a; border: tall #3a3a3a; color: #f4f4f4; }
    Input:focus { border: tall #c4c4c4; }
    Label.field { color: #6e6e6e; text-style: bold; margin-top: 1; }
    .dialog.wide { width: 84; }
    #providers { height: auto; max-height: 20; background: #101010; border: none; margin: 1 0; }
    #providers > .option-list--option-highlighted { background: #2e2e2e; color: #ffffff; }
    #pform { height: auto; }
    #wiz-status { margin: 1 0; }
    Discover { background: #0a0a0a; }
    #dhdr { height: 3; padding: 0 2; border-bottom: solid #2a2a2a; }
    #dbody { height: 1fr; }
    #filters { width: 36; padding: 0 2 1 2; border-right: solid #2a2a2a; }
    #filters Button { width: 100%; margin-top: 1; }
    #dresults { padding: 0 2; }
    #progs { height: 1fr; }
    #pdetail { height: auto; max-height: 8; border-top: solid #2a2a2a; padding-top: 0; }
    #dresults > .buttons { height: 3; }
    Toast { background: #181818; color: #e0e0e0; border-left: outer #c4c4c4; }
    Toast.-error { border-left: outer #ffffff; }
    Toast.-warning { border-left: outer #8a8a8a; }
    .narrow #rail { width: 24; }
    .tiny #rail { display: none; }
    """
    BINDINGS = [
        ("1", "view(0)", "Brief"), ("2", "view(1)", "Findings"), ("3", "view(2)", "Surface"),
        ("4", "view(3)", "Activity"), ("5", "view(4)", "Tools"), ("6", "view(5)", "AI"),
        ("i", "ai", "AI"), ("p", "providers", "Providers"), ("d", "discover", "Discover"), ("question_mark", "help", "Help"),
        ("slash", "filter", "Filter"), ("escape", "clear_filter", "Clear"), ("n", "new", "New"),
        ("e", "edit", "Edit"), ("a", "arm", "Arm"), ("r", "run_menu", "Run"), ("c", "code", "Code"),
        ("x", "stop", "Stop"), ("s", "settings", "Settings"), ("t", "triage", "Triage"), ("v", "mark('valid')", "Valid"),
        ("f", "mark('fp')", "False"), ("o", "draft", "Draft"), ("j", "move(1)", "Down"), ("k", "move(-1)", "Up"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, intro=True):
        super().__init__()
        self.intro = intro and not os.environ.get("DEADFALL_NO_INTRO")
        self.selected = None
        self.data = {}
        self.spark = []
        self.ai_result = None
        self.view_index = 0
        self.tab_x = 0.0
        self.tab_target = -1
        self.header_cache = ""
        self.data_sig = None
        self.sig_time = 0.0
        self.tick_n = 0
        self.shown = {}
        self.selection_hold = 0.0
        self.needle = ""
        self.finding_rows = []
        self.event_seen = {}
        self.boot_time = time.time()

    def compose(self) -> ComposeResult:
        yield Static("", id="hdr", markup=False)
        with Horizontal(id="body"):
            with Vertical(id="rail"):
                yield Static(Text("TARGETS", style=f"bold {MID}"), id="rail-title", markup=False)
                yield DataTable(id="engs", cursor_type="row", show_header=False)
                yield Static("", id="card", markup=False)
                yield Button("Discover targets", id="btn-discover")
            with Vertical(id="main"):
                yield Static("", id="tabs", markup=False)
                yield Input(placeholder="filter findings and surface", id="filter")
                with ContentSwitcher(initial="v-brief", id="views"):
                    yield VerticalScroll(Static("", id="brief", markup=False), id="v-brief")
                    with Vertical(id="v-findings"):
                        yield DataTable(id="findings", cursor_type="row", cursor_foreground_priority="renderable", cursor_background_priority="renderable")
                        yield Static("", id="fdetail", markup=False)
                    with Vertical(id="v-surface"):
                        yield DataTable(id="surface", cursor_type="row")
                    yield VerticalScroll(Static("", id="activity", markup=False), id="v-activity")
                    yield VerticalScroll(Static("", id="tools", markup=False), id="v-tools")
                    with Vertical(id="v-ai"):
                        with Horizontal(classes="buttons"):
                            yield Button("Run AI analysis", id="btn-ai", classes="primary")
                            yield Button("Providers", id="btn-providers")
                        yield VerticalScroll(Static("", id="aiview", markup=False), id="ai-scroll")
        yield Static("", id="hint", markup=False)

    def on_mount(self):
        self.register_theme(Theme(name="deadfall", primary="#e0e0e0", secondary="#8a8a8a", accent="#f4f4f4",
                                  foreground="#c4c4c4", background="#0a0a0a", surface="#101010", panel="#181818",
                                  warning="#c4c4c4", error="#ffffff", success="#a8a8a8", dark=True))
        self.theme = "deadfall"
        self.query_one("#engs").add_columns("s", "name", "n")
        self.query_one("#findings").add_columns("SEV", "AGE", "STATE", "FINDING", "ASSET")
        self.query_one("#surface").add_columns("HEAT", "KIND", "CODE", "ASSET", "DETAIL")
        self.query_one("#engs").focus()
        self.reload()
        self.set_interval(2.5, self.reload)
        self.set_interval(1 / 8, self.tick)
        if self.intro:
            self.push_screen(Splash())

    def check_action(self, action, parameters):
        """Main-screen keys only act on the main screen. Discover and dialogs keep their own keys."""
        if len(self.screen_stack) > 1 and action not in ("quit", "help"):
            return False
        return True

    def on_resize(self, event):
        self.screen.set_class(event.size.width < 110, "narrow")
        self.screen.set_class(event.size.width < 76, "tiny")

    def reload(self):
        self.run_worker(self._load, thread=True, exclusive=True, group="load")

    def _load(self):
        data = core.state(self.selected)
        spark = core.activity(self.selected) if self.selected else []
        self.ai_result = core.ai_latest(self.selected) if self.selected else None
        try:
            self.call_from_thread(self._apply, data, spark)
        except RuntimeError:  # app closed while loading
            pass

    @property
    def eng(self):
        return next((e for e in self.data.get("engagements", []) if e["name"] == self.selected), None)

    def _apply(self, data, spark):
        try:
            self.data, self.spark = data, spark
            names = [e["name"] for e in data["engagements"]]
            if names and self.selected not in names:
                self.selected = names[0]
                return self.reload()
            # Skip the expensive table repaint unless data changed; refresh ages every 30s.
            signature = hash((self.selected, json.dumps([data["engagements"], data["findings"], data["events"],
                                                         data["surface"], spark, self.ai_result], sort_keys=True)))
            if signature == self.data_sig and time.monotonic() - self.sig_time < 30:
                return
            self.data_sig, self.sig_time = signature, time.monotonic()
            self._paint_rail()
            self._paint_tables()
            self._paint_activity()
            self._paint_tools()
            self._paint_ai()
            self._paint_brief()
            self._paint_hint()
        except NoMatches:  # refresh landed during shutdown
            pass

    def _sync(self, table, rows):
        """Update in place so a refresh never moves the cursor or changes the selection."""
        if table.row_count == len(rows):
            for y, cells in enumerate(rows):
                for x, value in enumerate(cells):
                    table.update_cell_at(Coordinate(y, x), value, update_width=True)
            return
        if table.id == "engs":
            self.selection_hold = time.monotonic() + .4
        row = table.cursor_row
        table.clear()
        for cells in rows:
            table.add_row(*cells)
        if rows:
            table.move_cursor(row=min(row, len(rows) - 1), animate=False)

    def _paint_rail(self):
        table = self.query_one("#engs")
        rows = []
        width = 13 if self.screen.has_class("narrow") else 20
        for e in self.data["engagements"]:
            glyph, _, color = POSTURE[e["posture"]]
            running = e["run"] and e["run"]["status"] == "running"
            mark = Text(SPIN[self.tick_n % len(SPIN)] if running else glyph, style=HI if running else color)
            hot = e["severity"]["critical"] + e["severity"]["high"]
            count = Text(str(e["untriaged"]) if e["untriaged"] else "", style="bold " + HI if hot else MID)
            rows.append((mark, Text(e["name"][:width], style=TEXT), count))
        self._sync(table, rows)
        names = [e["name"] for e in self.data["engagements"]]
        if self.selected in names and table.cursor_row != names.index(self.selected):
            self.selection_hold = time.monotonic() + .4
            table.move_cursor(row=names.index(self.selected), animate=False)
        card = Text()
        e = self.eng
        if e:
            _, label, color = POSTURE[e["posture"]]
            card.append(label + "\n", style=f"bold {color}")
            c = e["counts"]
            card.append(f"{c.get('host', 0)} hosts  {c.get('service', 0)} web\n", style=MID)
            card.append(f"{c.get('url', 0)} urls  {c.get('endpoint', 0)} api\n", style=MID)
            if e["run"]:
                card.append(f"last {e['run']['profile']} {ago(e['run']['ended'] or e['run']['started'])}", style=DIM)
        else:
            card.append("Press n to add a target", style=MID)
        self.query_one("#card").update(card)

    def _matches(self, *values):
        return not self.needle or any(self.needle in str(v).lower() for v in values)

    def _paint_tables(self):
        findings = [f for f in self.data["findings"] if f["eng"] == self.selected
                    and self._matches(f["title"], f["target"], f["severity"], f["status"], f["tool"])]
        self.finding_rows = findings
        rows = []
        for f in findings:
            label, style = SEV.get(f["severity"], SEV["info"])
            closed = f["status"] in ("fp", "dupe")
            title_style = DIM if closed else TEXT
            rows.append((Text(label, style=DIM if closed else style), Text(ago(f["first_seen"]), style=DIM),
                         Text(f["status"], style=DIM if closed else MID), Text(f["title"][:36], style=title_style),
                         Text(f["target"][:44], style=DIM if closed else MID)))
        self._sync(self.query_one("#findings"), rows)
        self._paint_detail()
        surface = [a for a in self.data["surface"] if a["eng"] == self.selected
                   and self._matches(a["value"], a["title"], a["kind"], " ".join(a["tech"]))]
        rows = []
        for a in surface:
            level = SPARK[min(7, a["heat"] * 8 // 100)]
            tone = HI if a["heat"] >= 50 else TEXT if a["heat"] >= 25 else DIM
            rows.append((Text(f"{level} {a['heat']:>3}", style=tone), Text(a["kind"], style=DIM),
                         Text(str(a["status"] or "-"), style=MID), Text(a["value"][:52], style=TEXT if a["heat"] >= 25 else MID),
                         Text((a["title"] or " ".join(a["tech"]))[:24], style=DIM)))
        self._sync(self.query_one("#surface"), rows)

    def _paint_detail(self):
        table = self.query_one("#findings")
        out = Text()
        if self.finding_rows and 0 <= table.cursor_row < len(self.finding_rows):
            f = self.finding_rows[table.cursor_row]
            out.append(f["title"] + "\n", style=f"bold {HI}")
            out.append(f["target"] + "\n", style=TEXT)
            out.append(f"{f['tool']}  {f['detail']}\n", style=MID)
            note = next((n for n in ((self.ai_result or {}).get("result") or {}).get("finding_notes", [])
                         if n["finding_id"] == f["id"]), None)
            if note:
                label, style = VERDICT[note["verdict"]]
                out.append(f"AI {label} ", style=style)
                out.append(note["why"][:160] + "\n", style=MID)
            out.append("Scanner lead. Reproduce by hand before reporting.", style=DIM)
        elif not self.finding_rows:
            out.append("No findings" + (" match this filter." if self.needle else " yet."), style=DIM)
        self.query_one("#fdetail").update(out)

    def _paint_activity(self):
        now = time.time()
        out = Text()
        events = [e for e in self.data.get("events", []) if e["eng"] == self.selected]
        for event in events:
            seen = self.event_seen.setdefault(event["id"], now if self.event_seen else 0)
            age = now - seen
            base = {"delta": 225, "warn": 190, "error": 255}.get(event["level"], 112)
            level = base + (255 - base) * max(0, 1 - age / 3.5)
            mark = {"delta": "▸", "warn": "!", "error": "×"}.get(event["level"], "·")
            out.append(time.strftime("%H:%M:%S ", time.localtime(event["ts"])), style=DIM)
            out.append(f"{mark} ", style=gray(level))
            out.append(event["msg"] + "\n", style=gray(level))
        if not events:
            out.append("Nothing yet. Scan events and changes appear here.", style=DIM)
        self.query_one("#activity").update(out)

    def _paint_tools(self):
        out = Text()
        tools = sorted(self.data.get("tools", {}).items())
        ready = sum(ok for _, ok in tools)
        out.append(f"{ready} of {len(tools)} ready\n\n", style=f"bold {HI}")
        for name, ok in tools:
            out.append("  ● " if ok else "  ○ ", style=TEXT if ok else DIM)
            out.append(f"{name:<22}", style=TEXT if ok else DIM)
            out.append("ready\n" if ok else "missing\n", style=DIM if ok else HI)
        self.query_one("#tools").update(out)

    def _guide(self, e):
        state, run = e["posture"], e["run"]
        if run and run["status"] == "running":
            if run["profile"] == "ai":
                return f"AI analysis running: {run['progress'] or 'starting'}.", [("6", "watch AI tab"), ("x", "stop")]
            return f"Scanning. Stage: {run['stage'] or 'starting'}.", [("x", "stop")]
        if state == "BLOCKED":
            return "This scope has a rule Deadfall cannot enforce. Fix it to continue.", [("e", "edit scope")]
        if state == "CODE":
            return "No web targets in scope. Add hosts, or audit a local repo.", [("c", "scan repo"), ("e", "edit scope")]
        if state == "UNARMED":
            return "Review the scope, then authorize automated testing.", [("a", "arm"), ("e", "edit scope")]
        if state == "STALE":
            return "Scope, rate, or seeds changed since arming. Review them and re-arm.", [("a", "re-arm"), ("e", "edit scope")]
        if e["untriaged"]:
            return (f"{e['untriaged']} finding{'s' if e['untriaged'] != 1 else ''} waiting for review.",
                    [("2", "open findings"), ("i", "ask AI"), ("r", "scan again")])
        if not run:
            return "Armed and ready. Start with a passive scan.", [("r", "choose scan")]
        return "All caught up. Run another scan to catch new changes.", [("r", "choose scan")]

    def _ease(self, key, target):
        now = self.shown.get(key, 0)
        if now != target:
            step = max(1, abs(target - now) // 4)
            now += step if target > now else -step
            self.shown[key] = now
        return now

    def _paint_brief(self):
        e = self.eng
        width = max(30, min(self.query_one("#main").size.width - 5, 92))
        out = Text()
        if not e:
            out.append("\nNo targets yet.\n\n", style=f"bold {HI}")
            keycap(out, "d", "discover programs")
            keycap(out, "n", "create a target by hand")
            self.query_one("#brief").update(out)
            return
        _, label, color = POSTURE[e["posture"]]
        out.append(e["name"], style=f"bold {HI}")
        out.append(f"   {label}\n\n", style=color)
        message, keys = self._guide(e)
        out.append("▸ ", style=HI)
        out.append(message + "\n\n", style=TEXT)
        for key, about in keys:
            keycap(out, key, about)
        out.append("\n\n")
        run = e["run"]
        if run and run["status"] == "running":
            rule(out, "progress", width)
            stages = PROFILES.get(run["profile"]) or (["ai"] if run["profile"] == "ai" else ["secrets", "sast"])
            current = stages.index(run["stage"]) if run["stage"] in stages else 0
            for i, stage in enumerate(stages):
                if i < current:
                    out.append(f"■ {stage}  ", style=MID)
                elif i == current:
                    glow = 185 + 70 * (0.5 + 0.5 * math.sin(self.tick_n / 3))
                    out.append(f"{SPIN[self.tick_n % len(SPIN)]} {stage}  ", style=f"bold {gray(glow)}")
                else:
                    out.append(f"· {stage}  ", style=DIM)
            if run["progress"]:
                out.append(f"\n{core.clean(run['progress'], 70)}", style=DIM)
            out.append("\n\n")
        rule(out, "signal", width)
        sev = e["severity"]
        peak = max(max(sev.values()), 1)
        for name in core.SEVERITIES[:4]:
            shown = self._ease(f"{e['name']}:{name}", sev[name])
            tag, style = SEV[name]
            out.append(tag, style=style)
            out.append(f" {shown:>4}  ", style=TEXT if shown else DIM)
            bar = round(shown / max(peak, 12) * max(10, width - 14))
            out.append("█" * bar, style=TEXT if name in ("critical", "high") else MID if name == "medium" else DIM)
            out.append("\n")
        out.append("\n")
        rule(out, "surface", width)
        c = e["counts"]
        for key, title in (("host", "hosts"), ("service", "web"), ("url", "urls"), ("js", "js"), ("endpoint", "api"), ("port", "ports")):
            out.append(f"{self._ease(e['name'] + ':' + key, c.get(key, 0)):>5} ", style=HI)
            out.append(f"{title}   ", style=MID)
        out.append("\n\n")
        rule(out, "changes, last 24h", width)
        peak_change = max(self.spark or [0])
        for count in self.spark:
            glyph = "·" if not count else SPARK[min(7, math.ceil(count / peak_change * 8) - 1)]
            out.append(glyph * 2, style=TEXT if count else "#333333")
        out.append(f"\n{e['deltas_24h']} changes", style=MID)
        if run and run.get("blocked"):
            out.append(f"   {run['blocked']} out-of-scope targets refused", style=DIM)
        self.query_one("#brief").update(out)

    def _paint_tabs(self):
        out = Text()
        spans = []
        cursor = 0
        for i, (_, name) in enumerate(VIEWS):
            label = f"{i + 1} {name}"
            active = i == self.view_index
            style = Style(color=HI if active else "#6e6e6e", bold=active, meta={"@click": f"app.view({i})"})
            out.append(label, style=style)
            out.append("   ")
            spans.append((cursor, len(label)))
            cursor += len(label) + 3
        target = self.tab_target = spans[self.view_index][0]
        self.tab_x += (target - self.tab_x) * .45
        if abs(target - self.tab_x) < .5:
            self.tab_x = target
        out.append("\n" + " " * round(self.tab_x))
        out.append("▔" * spans[self.view_index][1], style=HI)
        self.query_one("#tabs").update(out)

    def _paint_header(self):
        engs = self.data.get("engagements", [])
        running = sum(1 for e in engs if e["run"] and e["run"]["status"] == "running")
        review = sum(e["untriaged"] for e in engs)
        out = Text()
        sweep = (self.tick_n % 72) - 8
        for i, ch in enumerate("DEADFALL"):
            out.append(ch + " ", style=f"bold {gray(255 if abs(i - sweep) < 1 else 214 if abs(i - sweep) < 2 else 178)}")
        out.append("  ")
        if running:
            out.append(f"{SPIN[self.tick_n % len(SPIN)]} {running} running", style=HI)
        else:
            breath = 92 + 42 * round(2 * (0.5 + 0.5 * math.sin(self.tick_n / 9))) / 2
            out.append("● ", style=gray(breath))
            out.append("idle", style=DIM)
        out.append(f"   {len(engs)} targets   {review} to review", style=MID)
        clock = time.strftime("%H:%M:%S")
        width = self.size.width - 2
        out.append(" " * max(1, width - out.cell_len - len(clock)))
        out.append(clock, style=DIM)
        key = out.markup
        if key != self.header_cache:
            self.header_cache = key
            self.query_one("#hdr").update(out)

    def _paint_ai(self):
        out = Text()
        cfg = ai.load_config()
        e = self.eng
        provider = ai.LABELS.get(cfg.get("provider"), "none")
        out.append("Provider  ", style=DIM)
        out.append(provider + (f"  {cfg['model']}" if cfg.get("model") else ""), style=HI if cfg.get("provider") else MID)
        out.append("   private\n" if cfg.get("provider") and ai.is_local(cfg) else
                   ("   cloud, hostnames hidden\n" if cfg.get("redact", True) else "   cloud, hostnames sent\n")
                   if cfg.get("provider") else "\n", style=MID)
        out.append("Advisory only. AI reads collected data and never touches targets. Verify everything by hand.\n\n", style=DIM)
        if e and e["run"] and e["run"]["profile"] == "ai" and e["run"]["status"] == "running":
            out.append(f"{SPIN[self.tick_n % len(SPIN)]} {e['run']['progress'] or 'working'}\n\n", style=HI)
        latest = self.ai_result
        if not latest:
            out.append("No analysis yet for this target. Scan first, then press i.", style=MID)
            return self.query_one("#aiview").update(out)
        out.append(f"Last run {ago(latest['ts'])} ago with {ai.LABELS.get(latest['provider'], latest['provider'])}", style=DIM)
        out.append("  hostnames hidden\n\n" if latest["redacted"] else "\n\n", style=DIM)
        if latest["status"] != "done":
            out.append("Failed: ", style=f"bold {HI}")
            out.append((latest["error"] or "unknown error") + "\n", style=TEXT)
            return self.query_one("#aiview").update(out)
        result = latest["result"]
        width = max(30, min(self.query_one("#main").size.width - 6, 92))
        out.append(result["summary"] + "\n\n", style=TEXT)
        rule(out, "test these by hand", width)
        for p in result["priorities"]:
            out.append(f"{p['confidence'].upper():<7}", style=CONF[p["confidence"]])
            out.append(p["vuln_class"] + "  ", style=f"bold {HI}")
            out.append(p["asset"] + "\n", style=TEXT)
            out.append(f"       {p['why']}\n", style=MID)
            out.append(f"       try: {p['manual_test']}\n\n", style=TEXT)
        if not result["priorities"]:
            out.append("No priorities returned.\n\n", style=DIM)
        if result["finding_notes"]:
            rule(out, "scanner findings", width)
            for n in result["finding_notes"]:
                label, style = VERDICT[n["verdict"]]
                out.append(f"{label:<7}", style=style)
                out.append(f"#{n['finding_id']}  {n['why']}\n", style=MID)
            out.append("\n")
        if result["next_steps"]:
            rule(out, "next", width)
            for step in result["next_steps"]:
                out.append(f"▸ {step}\n", style=TEXT)
        if result.get("dropped"):
            out.append(f"\n{result['dropped']} items dropped: unknown ids or out of scope.", style=DIM)
        self.query_one("#aiview").update(out)

    def on_button_pressed(self, event):
        actions = {"btn-discover": self.action_discover, "btn-ai": self.action_ai, "btn-providers": self.action_providers}
        if event.button.id in actions:
            actions[event.button.id]()

    def action_settings(self):
        if not self.selected:
            return
        name = self.selected

        def saved(state):
            if state is None:
                return
            if state == "STALE":
                self.notify(f"Saved. {name} needs a re-arm for the new settings (press a).", severity="warning", timeout=6)
            else:
                self.notify("Settings saved.")
            self.reload()
        self.push_screen(TargetSettings(name), saved)

    def action_discover(self):
        self.push_screen(Discover(), lambda _name: self.reload())

    def action_providers(self, then=None):
        def saved(ok):
            self._paint_ai()
            if ok and then:
                then()
        self.push_screen(ProviderWizard(), saved)

    def action_ai(self):
        if not self.selected:
            return self.notify("Add or import a target first.")
        cfg = ai.load_config()
        if not cfg.get("provider"):
            return self.action_providers(then=self.action_ai)
        e = self.eng
        if e and e["run"] and e["run"]["status"] == "running":
            return self.notify("Wait for the current run to finish.", severity="warning")
        name = self.selected

        def start(ok=True):
            if not ok:
                return
            if ai.consent_needed(name, cfg):
                ai.grant_consent(name, cfg)
            self._spawn("ai", name)
            self.notify(f"AI analysis started with {ai.LABELS.get(cfg['provider'])}")
            if self.view_index != 5:
                self.action_view(5)
            self.set_timer(.6, self.reload)
        if ai.consent_needed(name, cfg):
            self.push_screen(Consent(name, cfg), start)
        else:
            start()

    def _paint_hint(self):
        out = Text()
        view = VIEWS[self.view_index][0]
        e = self.eng
        if view == "v-findings":
            pairs = [("t", "triage"), ("v", "valid"), ("f", "false+"), ("o", "draft"), ("/", "filter")]
        elif view == "v-surface":
            pairs = [("↑↓", "move"), ("/", "filter"), ("r", "scan")]
        elif view == "v-ai":
            pairs = [("i", "run analysis"), ("p", "providers"), ("d", "discover")]
        elif e and e["run"] and e["run"]["status"] == "running":
            pairs = [("x", "stop"), ("2", "findings"), ("4", "activity")]
        elif e and e["posture"] == "CODE":
            pairs = [("c", "scan repo"), ("e", "scope"), ("n", "new")]
        elif e and e["posture"] in ("UNARMED", "STALE"):
            pairs = [("a", "arm"), ("e", "scope"), ("n", "new")]
        else:
            pairs = [("r", "scan"), ("s", "settings"), ("e", "scope"), ("n", "new")]
        for key, label in pairs + [("?", "help"), ("q", "quit")]:
            out.append(key, style=f"bold {HI}")
            out.append(f" {label}   ", style=DIM)
        self.query_one("#hint").update(out)

    def tick(self):
        try:
            if not self.app_focus or isinstance(self.screen, Splash):
                return
            self.tick_n += 1
            self._paint_header()
            if self.tab_x != self.tab_target:
                self._paint_tabs()
            e = self.eng
            if not e:
                return
            running = bool(e["run"] and e["run"]["status"] == "running")
            easing = any(self.shown.get(f"{e['name']}:{k}", 0) != v for k, v in e["severity"].items()) or any(
                self.shown.get(f"{e['name']}:{k}", 0) != v for k, v in e["counts"].items())
            if VIEWS[self.view_index][0] == "v-brief" and (running or easing):
                self._paint_brief()
            if running and VIEWS[self.view_index][0] == "v-ai" and self.tick_n % 2 == 0:
                self._paint_ai()
            if running and self.tick_n % 2 == 0:
                self._paint_rail()
            if VIEWS[self.view_index][0] == "v-activity" and any(
                    time.time() - t < 3.6 for t in self.event_seen.values() if t):
                self._paint_activity()
        except (NoMatches, ScreenStackError):  # app is closing
            pass

    def on_data_table_row_highlighted(self, event):
        table = event.data_table.id
        if table == "findings":
            try:
                self._paint_detail()
            except NoMatches:
                pass
        elif table == "engs" and self.data and time.monotonic() >= self.selection_hold:
            engs = self.data["engagements"]
            if 0 <= event.cursor_row < len(engs) and engs[event.cursor_row]["name"] != self.selected:
                self.selected = engs[event.cursor_row]["name"]
                self.event_seen = {}
                self.reload()

    def on_data_table_row_selected(self, event):
        if event.data_table.id == "engs":
            self.action_run_menu()

    def on_input_changed(self, event):
        if event.input.id == "filter":
            self.needle = event.value.strip().lower()
            if self.data:
                self._paint_tables()

    def on_input_submitted(self, event):
        if event.input.id == "filter":
            self._focus_view()

    def action_view(self, index):
        self.view_index = index
        self.query_one("#views").current = VIEWS[index][0]
        self._focus_view()
        self._paint_tabs()
        if self.data:
            self._paint_brief()
            self._paint_activity()
            self._paint_hint()

    def _focus_view(self):
        target = {"v-findings": "#findings", "v-surface": "#surface"}.get(VIEWS[self.view_index][0], "#engs")
        self.query_one(target).focus()

    def action_move(self, delta):
        focused = self.focused
        if isinstance(focused, DataTable):
            focused.move_cursor(row=focused.cursor_row + delta, animate=False)
        elif isinstance(focused, VerticalScroll):
            focused.scroll_relative(y=delta, animate=False)

    def action_help(self):
        self.push_screen(Help())

    def action_filter(self):
        box = self.query_one("#filter")
        box.add_class("on")
        if self.view_index not in (1, 2):
            self.action_view(1)
        box.focus()

    def action_clear_filter(self):
        box = self.query_one("#filter")
        if box.has_class("on"):
            box.value = ""
            box.remove_class("on")
            self.needle = ""
            self._focus_view()

    def action_new(self):
        def created(name):
            if not name:
                return
            try:
                core.eng_dir(name)
            except ValueError:
                return self.notify("Use letters, numbers, dot, dash, or underscore.", severity="error")
            result = subprocess.run([str(core.ROOT / "deadfall"), "new", name], capture_output=True, text=True, check=False)
            if result.returncode:
                return self.notify(core.clean(result.stderr or "Could not create target"), severity="error")
            self.selected = name
            self.notify(f"Created {name}. Add its scope next.")
            self._edit(name)
            self.reload()
        self.push_screen(Prompt("New target", "A short name, such as the program name.", "acme"), created)

    def _edit(self, name):
        path = core.eng_dir(name) / "scope.md"
        try:
            with self.suspend():
                subprocess.run([os.environ.get("EDITOR") or "vim", str(path)], check=False)
        except SuspendNotSupported:
            self.notify(f"Edit {path}", severity="warning")
        self.reload()

    def action_edit(self):
        if self.selected:
            self._edit(self.selected)

    def action_arm(self):
        if not self.selected:
            return
        name = self.selected
        state, info = core.posture(name)
        if state == "CODE":
            return self.notify("No web targets in scope. Press e to add them.", severity="warning")
        if state == "BLOCKED":
            return self.notify("Fix the scope errors first.", severity="error")
        if state == "ARMED":
            return self.notify(f"{name} is already armed.")

        def confirmed(ok):
            if ok:
                try:
                    core.arm(name)
                    self.notify(f"{name} armed. Editing scope disarms it.")
                except core.NotAuthorized as exc:
                    self.notify(str(exc), severity="error")
                self.reload()
        self.push_screen(ArmDialog(name, info, core.load_cfg(name)["rate"]), confirmed)

    def _spawn(self, *args):
        subprocess.Popen([str(core.ROOT / "deadfall"), *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)

    def action_run_menu(self):
        if not self.selected:
            return
        name = self.selected
        state, _ = core.posture(name)
        if state == "CODE":
            return self.action_code()
        if state != "ARMED":
            return self.action_arm() if state in ("UNARMED", "STALE") else self.notify("Fix the scope first.", severity="error")
        e = self.eng
        if e and e["run"] and e["run"]["status"] == "running":
            return self.notify("A scan is already running. Press x to stop it.", severity="warning")

        def chosen(profile):
            if profile:
                self._spawn("run", name, "-p", profile)
                self.notify(f"{PROFILE_TEXT[profile][0]} scan started on {name}")
                self.set_timer(.5, self.reload)
        self.push_screen(RunMenu(name), chosen)

    def action_code(self):
        if not self.selected:
            return
        name = self.selected

        def chosen(path):
            if not path:
                return
            repo = Path(path).expanduser()
            if not repo.is_dir():
                return self.notify("That folder does not exist.", severity="error")
            self._spawn("code", name, str(repo.resolve()))
            self.notify(f"Code scan started on {repo.name}")
            self.set_timer(.5, self.reload)
        self.push_screen(Prompt("Scan local repo", "Secrets and static analysis. Nothing is uploaded.", "~/path/to/repo"), chosen)

    def action_stop(self):
        e = self.eng
        if e and e["run"] and e["run"]["status"] == "running":
            subprocess.run([str(core.ROOT / "deadfall"), "stop", e["name"]], capture_output=True, check=False)
            self.notify("Stopping scan")
            self.set_timer(.5, self.reload)
        else:
            self.notify("Nothing is running.")

    def _finding(self):
        table = self.query_one("#findings")
        if self.view_index == 1 and self.finding_rows and 0 <= table.cursor_row < len(self.finding_rows):
            return self.finding_rows[table.cursor_row]
        if self.view_index != 1:
            self.notify("Open Findings with 2 first.", severity="warning")
        return None

    def _set_status(self, finding, status):
        conn = core.db()
        conn.execute("UPDATE findings SET status=? WHERE id=?", (status, finding["id"]))
        conn.commit()
        conn.close()
        self.notify(f"Marked {status}")
        self.reload()

    def action_mark(self, status):
        finding = self._finding()
        if finding:
            self._set_status(finding, status)

    def action_triage(self):
        finding = self._finding()
        if finding:
            self._set_status(finding, core.TRIAGE[(core.TRIAGE.index(finding["status"]) + 1) % len(core.TRIAGE)])

    def action_draft(self):
        finding = self._finding()
        if finding:
            result = subprocess.run([str(core.ROOT / "deadfall"), "draft", str(finding["id"])], capture_output=True,
                                    text=True, check=False)
            self.notify(core.clean(Path(result.stdout.strip()).name or result.stderr), title="Draft written")
            self.reload()


def main(intro=True):
    Deadfall(intro=intro).run()
