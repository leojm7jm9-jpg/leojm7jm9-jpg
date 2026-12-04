#!/usr/bin/env python3
"""Helper script to update and audit Leo's public AI-context files."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_FILES = ("README.md", "llms.txt", "NOW.md", "context.json")

# Patterns designed to catch accidental leaks of secrets, PII, or local environment details.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b")),
    ("OpenAI/API sk- token", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Hex private key (64 chars)", re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b")),
    ("EVM wallet address", re.compile(r"\b0x[0-9a-fA-F]{40}\b")),
    (
        "Env secret assignment",
        re.compile(
            r"(?im)^[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*\S+"
        ),
    ),
    (
        "Private email address",
        re.compile(r"\b[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "Private / Tailscale / loopback IP",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
            r"|127\.0\.0\.1)\b"
        ),
    ),
    (
        "Absolute local file path",
        re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\\\Users\\\\)"),
    ),
]


def scan_files(repo_root: Path = REPO_ROOT) -> list[str]:
    """Scan public context files for secrets, PII, private IPs, or local paths."""
    findings: list[str] = []
    for rel_path in TARGET_FILES:
        file_path = repo_root / rel_path
        if not file_path.exists():
            continue
        lines = file_path.read_text(encoding="utf-8").splitlines()
        for line_no, line in enumerate(lines, start=1):
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(f"{rel_path}:{line_no}: matched [{label}]")
    return findings


def update_dates(today_iso: str, repo_root: Path = REPO_ROOT) -> None:
    """Update date stamps in context.json, NOW.md, and llms.txt."""
    context_path = repo_root / "context.json"
    data = json.loads(context_path.read_text(encoding="utf-8"))
    data["last_updated"] = today_iso
    context_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    now_path = repo_root / "NOW.md"
    now_text = now_path.read_text(encoding="utf-8")
    now_text = re.sub(
        r"^\*\*Last Updated:\*\*\s*\d{4}-\d{2}-\d{2}",
        f"**Last Updated:** {today_iso}",
        now_text,
        count=1,
        flags=re.MULTILINE,
    )
    now_path.write_text(now_text, encoding="utf-8")

    llms_path = repo_root / "llms.txt"
    llms_text = llms_path.read_text(encoding="utf-8")
    llms_text = re.sub(
        r"^last_updated:\s*\d{4}-\d{2}-\d{2}",
        f"last_updated: {today_iso}",
        llms_text,
        count=1,
        flags=re.MULTILINE,
    )
    llms_path.write_text(llms_text, encoding="utf-8")


def append_now_note(note: str, today_iso: str, repo_root: Path = REPO_ROOT) -> None:
    """Append a dated note under the Updates section in NOW.md."""
    now_path = repo_root / "NOW.md"
    text = now_path.read_text(encoding="utf-8").rstrip() + f"\n- `{today_iso}`: {note.strip()}\n"
    now_path.write_text(text, encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Update and audit public AI context files.")
    parser.add_argument("--check", action="store_true", help="Run secret/PII scan only.")
    parser.add_argument("--update-date", action="store_true", help="Refresh last_updated timestamps.")
    parser.add_argument("--add-note", type=str, default="", help="Append a dated update note to NOW.md.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    today_iso = dt.date.today().isoformat()

    if args.add_note:
        append_now_note(args.add_note, today_iso)
        update_dates(today_iso)
    elif args.update_date:
        update_dates(today_iso)

    findings = scan_files()
    if findings:
        print("Security/PII check FAILED:")
        for item in findings:
            print(f"  - {item}")
        return 1

    print("Security/PII check PASSED (0 issues found).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
