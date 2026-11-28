#!/usr/bin/env bash
# Deadfall installer. Safe to re-run: it skips what is already present.
# Needs: python3 (3.11+), go, uv, git, curl. Optional: gitleaks, trufflehog, nmap, jq, kitty, Plasma 6.
set -euo pipefail
here="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "$here"
say() { printf '\033[1m==> %s\033[0m\n' "$*"; }
need() { command -v "$1" >/dev/null || { echo "missing: $1 ($2)"; exit 1; }; }
need python3 "your package manager"
need go "https://go.dev/dl"
need uv "https://docs.astral.sh/uv"
need git "your package manager"
need curl "your package manager"

say "Python venv"
[ -x .venv/bin/python ] || uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -q -r requirements.txt

say "Recon tools into bin/"
mkdir -p bin
export GOBIN="$here/bin"
gotools=(
  github.com/projectdiscovery/subfinder/v2/cmd/subfinder
  github.com/projectdiscovery/dnsx/cmd/dnsx
  github.com/projectdiscovery/httpx/cmd/httpx
  github.com/projectdiscovery/naabu/v2/cmd/naabu
  github.com/projectdiscovery/katana/cmd/katana
  github.com/projectdiscovery/nuclei/v3/cmd/nuclei
  github.com/projectdiscovery/interactsh/cmd/interactsh-client
  github.com/ffuf/ffuf/v2
  github.com/lc/gau/v2/cmd/gau
  github.com/hahwul/dalfox/v2
  github.com/tomnomnom/anew
  github.com/tomnomnom/unfurl
  github.com/tomnomnom/qsreplace
)
for pkg in "${gotools[@]}"; do
  name="$(basename "$pkg")"
  case "$name" in v2|v3) name="$(basename "$(dirname "$pkg")")";; esac
  [ -x "bin/$name" ] && continue
  echo "   $name"
  go install "$pkg@latest" || echo "   failed: $name (naabu needs libpcap headers)"
done
export UV_TOOL_DIR="$here/.uv-tools" UV_TOOL_BIN_DIR="$here/bin"
for tool in arjun wafw00f uro semgrep; do
  [ -x "bin/$tool" ] || uv tool install -q "$tool"
done

say "Wordlists (SecLists, MIT)"
mkdir -p wordlists
seclists=https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery
for f in Web-Content/common.txt Web-Content/raft-medium-directories.txt \
         Web-Content/burp-parameter-names.txt DNS/subdomains-top1million-5000.txt; do
  [ -s "wordlists/$(basename "$f")" ] || curl -fsSL "$seclists/$f" -o "wordlists/$(basename "$f")"
done

say "Scope engine (Claude-BugHunter, MIT)"
engine="${DEADFALL_SCOPE_ENGINE:-$HOME/tools/Claude-BugHunter/engine/scope.py}"
if [ ! -f "$engine" ]; then
  repo="$HOME/tools/Claude-BugHunter"
  git clone -q https://github.com/elementalsouls/Claude-BugHunter.git "$repo"
  git -C "$repo" checkout -q d5f7d0d
fi

say "Nuclei templates and the read-only allowlist"
./deadfall update

say "Command"
mkdir -p "$HOME/.local/bin"
ln -sf "$here/deadfall" "$HOME/.local/bin/deadfall"

cat <<EOF

Done. Optional extras:
  Services (they expect this folder at ~/deadfall):
    cp systemd/* ~/.config/systemd/user/ && systemctl --user daemon-reload
    systemctl --user enable --now deadfall-web.service deadfall-watch.timer
  Plasma widget:
    kpackagetool6 -t Plasma/Applet -i plasmoid/com.scorn.deadfall
  Check everything:
    deadfall doctor
EOF
