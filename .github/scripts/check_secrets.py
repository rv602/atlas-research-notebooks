#!/usr/bin/env python3
"""Scan notebooks for hardcoded credentials.

Run from the repo root:

    python .github/scripts/check_secrets.py

Exits non-zero if a likely secret is found. The rules below target the ways a
key actually reaches a notebook -- a bare assignment, or an os.environ.get()
fallback -- rather than only the `api_key = "..."` shape.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SKIP_DIRS = {".venv", ".git", "__pycache__", "node_modules"}

# Names that suggest the value is a credential.
SECRET_NAME = r"[A-Za-z_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Za-z_]*"

# A value is a safe placeholder if it looks like an instruction rather than a key.
PLACEHOLDER_HINTS = (
    "your", "here", "xxx", "placeholder", "changeme", "change_me",
    "example", "dummy", "fake", "insert", "replace", "todo", "none",
    "notset", "not_set", "<", ">",
)

RULES: list[tuple[str, re.Pattern[str], int]] = [
    # 1. Any long hex literal. Real keys (FRED, MD5-shaped tokens) look like this;
    #    hex colors are 6-8 chars so they stay clear of the 32 threshold.
    (
        "long hex literal",
        re.compile(r"""['"]([A-Fa-f0-9]{32,})['"]"""),
        1,
    ),
    # 2. os.environ.get('SOMETHING_KEY', '<fallback>') where the fallback is a
    #    real value rather than a placeholder. This is the shape that leaked.
    (
        "os.environ.get() fallback",
        re.compile(
            r"""environ\.get\(\s*['"]""" + SECRET_NAME + r"""['"]\s*,\s*['"]([^'"]{8,})['"]"""
        ),
        1,
    ),
    # 3. Direct assignment of a credential-named variable to a literal.
    (
        "hardcoded assignment",
        re.compile(r"""\b""" + SECRET_NAME + r"""\s*=\s*['"]([^'"]{16,})['"]"""),
        1,
    ),
    # 4. Long unbroken alphanumeric run -- the shape of most vendor keys.
    #    Prose contains spaces and URLs contain '/' and ':', so neither matches.
    (
        "long opaque literal",
        re.compile(r"""['"]([A-Za-z0-9_\-]{40,})['"]"""),
        1,
    ),
]


def is_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(hint in lowered for hint in PLACEHOLDER_HINTS):
        return True
    # A single repeated character ('0000...', 'xxxx...') is never a real key.
    return len(set(lowered)) <= 2


def scan_file(path: Path) -> list[tuple[int, str, str]]:
    findings: list[tuple[int, str, str]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (UnicodeDecodeError, OSError):
        return findings

    for lineno, line in enumerate(lines, 1):
        if "check-secrets: ignore" in line:
            continue
        for label, pattern, group in RULES:
            match = pattern.search(line)
            if match and not is_placeholder(match.group(group)):
                findings.append((lineno, label, line.strip()))
                break  # One finding per line is enough to fail the build.
    return findings


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    self_path = Path(__file__).resolve()

    all_findings: list[tuple[Path, int, str, str]] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.resolve() == self_path:  # This file holds the patterns themselves.
            continue
        for lineno, label, text in scan_file(path):
            all_findings.append((path.relative_to(root), lineno, label, text))

    if not all_findings:
        print("No hardcoded secrets detected.")
        return 0

    print("Possible hardcoded secrets detected:\n")
    for rel, lineno, label, text in all_findings:
        print(f"  {rel}:{lineno}  [{label}]")
        print(f"    {text}\n")
    print("Use os.environ.get('NAME', 'your_api_key_here') and document the key")
    print("in .env.example. See economics/001_fred_data.py for the pattern.")
    print("If a match is a false positive, append:  # check-secrets: ignore")
    return 1


if __name__ == "__main__":
    sys.exit(main())
