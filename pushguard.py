#!/usr/bin/env python3
"""pushguard: catch leaked API keys and passwords before you push them.

Zero dependencies. Works on a folder, on single files, or as a Git
pre-commit hook that checks exactly what is about to be committed.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator

__version__ = "0.1.0"

IGNORE_FILE = ".pushguardignore"
INLINE_IGNORE = "pushguard:ignore"
HOOK_MARKER = "# installed by pushguard"
MAX_BYTES = 2 * 1024 * 1024

# --- What to look for -------------------------------------------------------

# Method 1: known shapes. Many services give their keys a fixed signature.
KNOWN_KEYS = [
    (name, re.compile(pattern))
    for name, pattern in [
        ("Anthropic API key", r"\bsk-ant-[\w-]{20,}"),
        ("OpenAI API key", r"\bsk-(?:proj|svcacct|admin)-[\w-]{20,}|\bsk-[A-Za-z0-9]{40,}"),
        ("AWS access key ID", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_\w{50,}"),
        ("GitLab token", r"\bglpat-[\w-]{20,}"),
        ("Google API key", r"\bAIza[\w-]{35}"),
        ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        ("Slack webhook", r"https://hooks\.slack\.com/services/[\w/]{20,}"),
        ("Discord bot token", r"\b[MNO][\w-]{23,25}\.[\w-]{6}\.[\w-]{27,38}"),
        ("Discord webhook", r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}"),
        ("Telegram bot token", r"\b\d{8,10}:AA[\w-]{33}"),
        ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{16,}"),
        ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}"),
        ("SendGrid API key", r"\bSG\.[\w-]{22}\.[\w-]{43}"),
        ("Private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----(?![\"'])"),
    ]
]

# A login baked into a connection address, like postgres://user:pass@host
URL_LOGIN = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|https?|ftp)"
    r"(?:\+\w+)?://[^\s:/@\"']{0,100}:([^\s@/\"']{3,200})@"
)
# Stock logins used in documentation and local test setups.
STOCK_PASSWORDS = {"pass", "password", "passwd", "pwd", "postgres", "root", "guest", "secret"}

# Method 2: suspicious names. password = "...", api_key: "...", and so on.
SECRET_NAME = (
    r"(?i:(password|passwd|pwd)|secret(?:[_-]?key)?|token|"
    r"(?:api|access|private|auth|encryption)[_-]?key)"
)
QUOTED_VALUE = re.compile(
    SECRET_NAME + r"[\"']?\]?\s*(?::\s*\w+\s*=|:=|=>|=|:)\s*[\"']([^\"'\s]{8,500})[\"']"
)
BARE_VALUE = re.compile(SECRET_NAME + r"\s*[=:]\s*([^\s\"'#]{8,500})")
# Only config-style files hold secrets without quotes around them.
BARE_VALUE_FILES = (
    ".env", ".env.*", "*.env", "*.ini", "*.cfg", "*.conf", "*.properties",
    "*.yml", "*.yaml", "*.sh",
)

# Method 3: randomness. Real keys look like gibberish; normal text does not.
LONG_STRING = re.compile(r"[\"']([A-Za-z0-9+/=_-]{28,200})[\"']")
MIN_ENTROPY = 4.3

PLACEHOLDER = re.compile(
    r"example|your|change[_-]?me|placeholder|dummy|redacted|xxxx|\*\*\*|\.\.\."
    r"|^[$<{%]|\$\{|\{\{|process\.env|os\.environ|getenv|secrets\.",
    re.IGNORECASE,
)

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    ".tox", ".mypy_cache", ".pytest_cache", "vendor", "site-packages",
}
SKIP_FILES = (
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "composer.lock", "uv.lock", "go.sum", "*.min.js", "*.map",
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    preview: str  # masked, never the full secret


class PushguardError(Exception):
    """A problem worth telling the user about in one clean line."""


# --- Detection --------------------------------------------------------------

def entropy(text: str) -> float:
    """Shannon entropy in bits per character. Higher means more random."""
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def mask(secret: str) -> str:
    """Show just enough to recognise a secret without leaking it again."""
    if len(secret) < 16:
        return "*" * 8
    return f"{secret[:4]}{'*' * 8}{secret[-2:]}"


def looks_real(value: str, is_password: bool) -> bool:
    """Decide whether the value beside a suspicious name is a real secret."""
    if PLACEHOLDER.search(value):
        return False
    has_digit = any(c.isdigit() for c in value)
    if is_password:
        return has_digit or bool(re.search(r"[!@#$%^&*?~+]", value))
    return has_digit and entropy(value) >= 3.0


def looks_random(value: str) -> bool:
    mixed = (
        re.search(r"[a-z]", value)
        and re.search(r"[A-Z]", value)
        and len(re.findall(r"\d", value)) >= 3
    )
    if not mixed or PLACEHOLDER.search(value):
        return False
    if "abcdef" in value.lower():
        return False  # an alphabet, not a key
    if value.startswith(("sha256-", "sha384-", "sha512-")):
        return False  # integrity checksums are public
    return entropy(value) >= MIN_ENTROPY


def scan_line(line: str, bare_values: bool = False) -> Iterator[tuple[str, str]]:
    """Yield (kind, secret) pairs. The most specific explanation wins."""
    if INLINE_IGNORE in line:
        return
    seen: list[str] = []

    def is_new(secret: str) -> bool:
        if any(secret in old or old in secret for old in seen):
            return False
        seen.append(secret)
        return True

    for kind, pattern in KNOWN_KEYS:
        for match in pattern.finditer(line):
            if "EXAMPLE" not in match[0] and is_new(match[0]):
                yield kind, match[0]
    for match in URL_LOGIN.finditer(line):
        if match[1].lower() in STOCK_PASSWORDS or PLACEHOLDER.search(match[1]):
            continue
        if is_new(match[1]):
            yield "Password in URL", match[1]
    for pattern in (QUOTED_VALUE, BARE_VALUE) if bare_values else (QUOTED_VALUE,):
        for match in pattern.finditer(line):
            is_password = bool(match[1])
            if looks_real(match[2], is_password) and is_new(match[2]):
                yield ("Password" if is_password else "Secret value"), match[2]
    for match in LONG_STRING.finditer(line):
        if looks_random(match[1]) and is_new(match[1]):
            yield "Random-looking string", match[1]


def scan_text(text: str, path: str) -> list[Finding]:
    name = os.path.basename(path)
    bare = any(fnmatch.fnmatch(name, p) for p in BARE_VALUE_FILES)
    return [
        Finding(path, number, kind, mask(secret))
        for number, line in enumerate(text.splitlines(), 1)
        for kind, secret in scan_line(line, bare)
    ]


def decode(data: bytes) -> str | None:
    """Turn file bytes into text, or None for binary files."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # PowerShell likes UTF-16
        return data.decode("utf-16", errors="replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


# --- Choosing files ---------------------------------------------------------

def load_ignores(root: Path) -> list[str]:
    try:
        lines = (root / IGNORE_FILE).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    return [s.strip() for s in lines if s.strip() and not s.strip().startswith("#")]


def is_skipped(path: str, ignores: Iterable[str]) -> bool:
    parts = path.split("/")
    if SKIP_DIRS.intersection(parts[:-1]):
        return True
    if any(fnmatch.fnmatch(parts[-1], p) for p in SKIP_FILES):
        return True
    for pattern in ignores:
        if pattern.endswith("/"):
            if path.startswith(pattern):
                return True
        elif fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(parts[-1], pattern):
            return True
    return False


def git(*args: str, cwd: Path) -> bytes:
    try:
        result = subprocess.run(["git", *args], cwd=cwd, capture_output=True)
    except FileNotFoundError:
        raise PushguardError("Git is not installed or not on your PATH") from None
    if result.returncode:
        raise PushguardError(result.stderr.decode(errors="replace").strip())
    return result.stdout


def split_z(output: bytes) -> list[str]:
    return [os.fsdecode(p) for p in output.split(b"\0") if p]


def folder_files(root: Path, include_ignored: bool) -> Iterator[str]:
    """List files under root. In a Git repo, leave out what .gitignore covers."""
    if not include_ignored:
        try:
            listed = git("ls-files", "-coz", "--exclude-standard", cwd=root)
            yield from sorted(set(split_z(listed)))
            return
        except PushguardError:
            pass  # not a Git repo, so walk the folder instead
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            yield (Path(folder) / name).relative_to(root).as_posix()


@dataclass
class Report:
    findings: list[Finding]
    scanned: int = 0
    too_big: list[str] | None = None

    def add(self, data: bytes, path: str) -> None:
        text = decode(data)
        if text is not None:
            self.scanned += 1
            self.findings += scan_text(text, path)

    def skip_big(self, data: bytes, path: str) -> None:
        if decode(data[:8192]) is None:
            return  # binary files are never checked, so no need to mention it
        self.too_big = (self.too_big or []) + [path]


def scan_path(target: Path, include_ignored: bool = False) -> Report:
    report = Report([])
    if target.is_file():
        report.add(target.read_bytes(), target.as_posix())
        return report
    if not target.is_dir():
        raise PushguardError(f"No such file or folder: {target}")
    ignores = load_ignores(target)
    for rel in folder_files(target, include_ignored):
        full = target / rel
        if is_skipped(rel, ignores) or full.is_symlink() or not full.is_file():
            continue
        try:
            if full.stat().st_size > MAX_BYTES:
                with full.open("rb") as file:
                    report.skip_big(file.read(8192), rel)
            else:
                report.add(full.read_bytes(), rel)
        except OSError as err:
            print(f"pushguard: could not read {rel}: {err.strerror}", file=sys.stderr)
    return report


def scan_staged(start: Path) -> Report:
    """Scan the staged version of each file, not the copy on disk."""
    root = Path(os.fsdecode(git("rev-parse", "--show-toplevel", cwd=start)).strip())
    ignores = load_ignores(root)
    report = Report([])
    changed = git("diff", "--cached", "--name-only", "--diff-filter=ACMRT",
                  "--ignore-submodules=all", "-z", cwd=root)
    for path in split_z(changed):
        if is_skipped(path, ignores):
            continue
        data = git("show", f":{path}", cwd=root)
        if len(data) > MAX_BYTES:
            report.skip_big(data, path)
        else:
            report.add(data, path)
    return report


# --- Git hook ---------------------------------------------------------------

def hook_path(start: Path) -> Path:
    raw = os.fsdecode(git("rev-parse", "--git-path", "hooks", cwd=start)).strip()
    return (start / raw).resolve() / "pre-commit"


def install_hook(start: Path) -> str:
    path = hook_path(start)
    if path.exists() and HOOK_MARKER not in path.read_text(errors="replace"):
        raise PushguardError(
            f"{path} already exists. Add this line to it yourself: pushguard --staged"
        )
    python = shlex.quote(Path(sys.executable).as_posix())
    script = shlex.quote(Path(__file__).resolve().as_posix())
    path.parent.mkdir(parents=True, exist_ok=True)
    # Bytes, so Windows does not turn the line endings into CRLF.
    path.write_bytes(
        f"#!/bin/sh\n{HOOK_MARKER}\nexec {python} {script} --staged\n".encode()
    )
    path.chmod(0o755)
    return f"Hook installed. Every commit in this repo is now checked.\n{path}"


def uninstall_hook(start: Path) -> str:
    path = hook_path(start)
    if not path.exists():
        return "No pre-commit hook here."
    if HOOK_MARKER not in path.read_text(errors="replace"):
        raise PushguardError(f"{path} was not installed by pushguard, leaving it alone")
    path.unlink()
    return "Hook removed."


# --- Command line -----------------------------------------------------------

def print_report(report: Report, staged: bool) -> None:
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    red, dim, off = ("\033[31m", "\033[2m", "\033[0m") if color else ("", "", "")
    for f in report.findings:
        print(f"{f.path}:{f.line}  {red}{f.kind}{off}  {dim}{f.preview}{off}")
    for path in report.too_big or []:
        print(f"Not checked, over 2 MB: {path}")
    files = f"{report.scanned} file{'' if report.scanned == 1 else 's'} checked"
    if not report.findings:
        print(f"No secrets found. {files}.")
        return
    count = len(report.findings)
    print(f"\n{count} possible secret{'' if count == 1 else 's'} found. {files}.")
    if staged:
        print("Commit blocked. Move the secret out of the file, then stage it again.")
    print(f"False alarm? Add a '{INLINE_IGNORE}' comment to that line, "
          f"or list the file in {IGNORE_FILE}.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pushguard",
        description="Catch leaked API keys and passwords before you push them.",
    )
    parser.add_argument("path", nargs="?", default=".", type=Path,
                        help="file or folder to scan (default: this folder)")
    parser.add_argument("--staged", action="store_true",
                        help="scan only what is staged for the next commit")
    parser.add_argument("--all", action="store_true",
                        help="also scan files that .gitignore covers")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument("--install-hook", action="store_true",
                        help="check every commit in this repo automatically")
    parser.add_argument("--uninstall-hook", action="store_true",
                        help="remove the hook")
    parser.add_argument("--version", action="version", version=f"pushguard {__version__}")
    args = parser.parse_args(argv)
    try:
        if args.install_hook:
            print(install_hook(args.path))
            return 0
        if args.uninstall_hook:
            print(uninstall_hook(args.path))
            return 0
        report = scan_staged(args.path) if args.staged else scan_path(args.path, args.all)
    except (PushguardError, OSError) as err:
        print(f"pushguard: {err}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({
            "findings": [asdict(f) for f in report.findings],
            "files_checked": report.scanned,
            "too_big": report.too_big or [],
        }, indent=2))
    else:
        print_report(report, args.staged)
    return 1 if report.findings else 0


if __name__ == "__main__":
    sys.exit(main())
