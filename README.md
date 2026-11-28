# Deadfall

Scope-gated bug bounty recon, change detection, and triage with three live views: a TUI, a Plasma widget, and an HTML page.

Deadfall only scans what you have armed for a program, keeps a history of every host, URL and finding, and tells you what changed since the last run. Nothing touches a target until you arm it.

![Brief view](docs/screenshots/brief.png)

| | |
|---|---|
| ![Findings](docs/screenshots/findings.png) | ![AI analysis](docs/screenshots/ai.png) |
| **Findings** with triage state and the AI's verdict | **AI analysis** turns collected recon into a manual-testing plan |
| ![Discover](docs/screenshots/discover.png) | ![Startup](docs/screenshots/intro.png) |
| **Discover** open programs with scope filters | **Startup** checks the scope engine, tools, and allowlist |

![HTML monitor](docs/screenshots/web.png)

*The loopback HTML monitor. All screenshots use made-up `.test` targets.*

## Install

Linux with Python 3.11+, Go, [uv](https://docs.astral.sh/uv/), git, and curl. Optional: gitleaks, trufflehog, nmap, kitty, and KDE Plasma 6 for the widget.

```bash
git clone https://github.com/numbpill3d/deadfall ~/deadfall
cd ~/deadfall && ./install.sh
deadfall doctor
```

`install.sh` creates the venv, installs the ProjectDiscovery tools and friends into `bin/`, fetches four SecLists wordlists, clones the [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) scope engine (MIT) to `~/tools/Claude-BugHunter`, downloads nuclei templates, and builds the read-only allowlist. Set `DEADFALL_SCOPE_ENGINE` to use a different copy. Without the scope engine every target stays blocked, and without the allowlist the nuclei stage refuses to run. Both are deliberate.

The units in `systemd/` and the widget assume the clone lives at `~/deadfall`.

## Start

```bash
deadfall new acme                # creates ~/Targets/acme
vim ~/Targets/acme/scope.md      # paste the program's scope
deadfall arm acme --program-url URL --header 'X-Bug-Bounty: YOUR_HANDLE'
deadfall run acme -p passive     # then standard, then deep
deadfall                         # open the TUI
```

Code audits need no arming: `deadfall code NAME /path/to/repo`.

## Find programs

Press `d` in the TUI, or click **Discover targets**. It searches open programs from the public [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data) dataset. Filters cover platform, bounty or VDP, asset type, minimum testable assets, minimum payout, freshness, and already-imported targets. **Import as target** writes a `scope.md` and leaves the target unarmed. Searching only reads the dataset, and never contacts program assets.

CLI: `deadfall discover --bounty paid --kind wildcard --min-payout 5000`, then `deadfall discover --import bugcrowd:tesla`.

"Testable" counts the assets Deadfall can automate after arming. Mobile, source, and vague assets are listed for testing by hand. Some programs exclude URL paths, which Deadfall cannot enforce. Those targets stay blocked until you rewrite the exclusions as host rules. Freshness ("new", "changed") starts working after the second sync.

## Alerts

- **Upstream scope changes.** Each import stores the program's published scope. On every sync (manual, or every 12 hours from the watch timer once you have used Discover), Deadfall compares the current published scope with that snapshot. If the scope shrank (an asset removed, a new exclusion, or the program closed), an armed target is disarmed and you get a critical notification. If it grew, you get a normal notification. `scope.md` is never rewritten. The new published scope goes to `scope.upstream.md` for you to compare.
- **Saved search.** In Discover, **Alert me on new matches** saves the current filters. After each sync you get one notification listing newly listed programs that match.

## Target settings

Press `s` to set the rate, required headers, and passive watch. Header values are never shown or logged. Lowering the rate is always allowed. Raising it past the armed rate, or changing seeds, needs a re-arm.

## AI analysis

Press `i`, or click **Run AI analysis** in the AI tab. The model reads the top assets, findings, and recent changes Deadfall already collected. It returns test ideas for specific assets and verdicts on scanner findings. It never runs tools and never contacts targets.

- Providers: Ollama (local and private), Claude Code (your login, with every tool disabled), the Anthropic API (`claude-opus-5-5` with refusal fallback on), or any OpenAI-compatible endpoint. Agent CLIs with shell access are deliberately not supported.
- First use opens a setup wizard. CLI: `deadfall ai-setup`, then `deadfall ai NAME`.
- Cloud providers need a one-time consent per target. Hostnames are replaced with aliases by default.
- The model refers to assets by number, so it cannot invent hosts. Every suggestion is checked against scope again before display.

## Profiles

| Profile | Touches target | Stages |
|---|---|---|
| passive | No HTTP to the target | subdomains, archives, DNS |
| standard | Yes | adds probing, crawl, JS diffing, read-only nuclei |
| deep | Yes, noisier | adds top-100 port scan and content discovery |

Check the program rules before `deep`. Many programs restrict scanning or set a rate limit.

## Safety rules enforced in code

- Nothing active runs until `deadfall arm`. Any edit to `scope.md` disarms the engagement.
- Deny wins and the default is deny. A plain host means only that host. Subdomains need `*.domain`.
- Path-limited, port-limited, and very wide CIDR rules are never automated.
- Hosts resolving to private, loopback, or metadata addresses are refused. Private targets are limited to the exact seeded host and port.
- Nuclei uses a generated allowlist of GET/HEAD detection templates. No login, CVE exploit, payload, or out-of-band templates run.
- Detected secrets are never stored, and trufflehog does not test them against live services.

## Views

- TUI: `deadfall`. Press `?` for all keys. `n` new target, `d` discover programs, `i` AI analysis, `p` AI providers, `e` edit scope, `a` arm, `r` or enter choose a scan, `c` scan a repo, `x` stop, `1-6` switch views, `/` filter, `t` triage, `v` valid, `f` false positive, `o` draft report. Any key skips the intro, and `deadfall tui --no-intro` disables it.
- Widget: `kpackagetool6 -t Plasma/Applet -i plasmoid/com.scorn.deadfall`, then add **Deadfall Monitor** from Plasma's widget picker. It reads the same loopback API, so `deadfall-web.service` must be running.
- HTML: <http://127.0.0.1:8737/>. Use it in `kce-html-widget` or an iframe on a local page.
- Shareable snapshot: `deadfall export out.html`. Target names and URLs are removed unless `--include-targets` is passed.

## Maintenance

`deadfall doctor` checks tools. `deadfall update` refreshes templates and rebuilds the allowlist. `deadfall arm NAME --watch` adds an engagement to the passive 6-hour timer. Tests: `PYTHONPATH=. .venv/bin/python tests/test_gate.py`, `tests/test_ai_discover.py`, and `tests/test_upstream.py`.

## Use it responsibly

Only arm targets you are authorized to test, and read each program's rules first. Deadfall enforces scope in code, but you are responsible for what you point it at.

## License

MIT. Wordlists come from [SecLists](https://github.com/danielmiessler/SecLists) (MIT) and the scope engine from [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (MIT).
