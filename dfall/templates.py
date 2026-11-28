"""Builds the nuclei allowlist. A template runs only if it is provably read-only detection."""
from __future__ import annotations

import re

from .core import DATA, TEMPLATES

SAFE_LIST = DATA / "safe-templates.txt"
ALLOWED_DIRS = ("http/exposures", "http/misconfiguration", "http/technologies", "http/exposed-panels", "http/takeovers")
BLOCKED_TAGS = {"default-login", "default-logins", "login", "auth-bypass", "bypass", "brute-force", "bruteforce", "dos",
                "fuzz", "fuzzing", "intrusive", "rce", "sqli", "lfi", "rfi", "ssrf", "xss", "xxe", "ssti", "oast",
                "injection", "traversal", "deserialization", "file-upload", "upload", "exploit", "kev", "vkev", "cve"}
BLOCKED_KEYS = re.compile(r"^\s*(?:-\s*)?(payloads|fuzzing|attack|body|flow|code|javascript|headless|tcp|websocket|"
                          r"self-contained|race|race_count|pipeline|unsafe|cookie-reuse|host-redirects|redirects)\s*:", re.M)
METHOD = re.compile(r"^\s*(?:-\s*)?method:\s*['\"]?([A-Za-z]+)", re.M)
RAW_VERB = re.compile(r"^\s*(?:-\s*\|?\s*)?([A-Z]{3,10}) +\S+ +HTTP/", re.M)
TAGS = re.compile(r"^\s*tags:\s*(.+)$", re.M)
DYNAMIC = re.compile(r"\{\{\s*(username|password|user|pass|interactsh[^}]*|randstr[^}]*)\s*\}\}", re.I)


def is_safe(text: str) -> bool:
    if BLOCKED_KEYS.search(text) or DYNAMIC.search(text):
        return False
    tags = {t.strip().strip("'\"").lower() for m in TAGS.findall(text) for t in m.split(",")}
    if tags & BLOCKED_TAGS or any(t.startswith("cve") for t in tags):
        return False
    methods = {m.upper() for m in METHOD.findall(text)} | set(RAW_VERB.findall(text))
    return bool(methods) and methods <= {"GET", "HEAD"}


def build() -> int:
    safe = []
    for folder in ALLOWED_DIRS:
        for path in sorted((TEMPLATES / folder).rglob("*.yaml")):
            try:
                if is_safe(path.read_text(encoding="utf-8", errors="replace")):
                    safe.append(str(path))
            except OSError:
                continue
    temp = SAFE_LIST.with_suffix(".tmp")
    temp.write_text("\n".join(safe) + "\n")
    temp.replace(SAFE_LIST)
    return len(safe)
