"""Fake keys are glued together at run time so no scanner flags this file."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

import pushguard as pg

RAND = "aB3dE6gH9jK2mN5pQ8sT1vW4xY7zC0fG3hJ6kL9n"  # pushguard:ignore
FAKES = {
    "Anthropic API key": "sk-" + "ant-api03-" + RAND,
    "OpenAI API key": "sk-" + "proj-" + RAND,
    "AWS access key ID": "AKIA" + "Q3EGRIT7XZ5LMN2P",
    "GitHub token": "ghp" + "_" + RAND[:36],
    "GitLab token": "glpat" + "-" + RAND[:20],
    "Google API key": "AIza" + RAND[:35],
    "Slack token": "xoxb" + "-1234567890-" + RAND[:20],
    "Slack webhook": "https://hooks.slack.com" + "/services/T0AB/B0CD/" + RAND[:24],
    "Discord bot token": "M" + RAND[:23] + "." + RAND[:6] + "." + RAND[:27],
    "Discord webhook": "https://discord.com" + "/api/webhooks/123456/" + RAND,
    "Telegram bot token": "123456" "789:AA" + RAND[:33],
    "Stripe live key": "sk" + "_live_" + RAND[:24],
    "Hugging Face token": "hf" + "_" + RAND[:34],
    "npm token": "npm" + "_" + RAND[:36],
    "SendGrid API key": "SG." + RAND[:22] + "." + (RAND + RAND)[:43],
    "Private key": "-----BEGIN RSA " + "PRIVATE KEY-----\\n",
}


def kinds(line, bare=False):
    return [kind for kind, _ in pg.scan_line(line, bare)]


def test_every_known_key_has_a_fake():
    assert set(FAKES) == {name for name, _ in pg.KNOWN_KEYS}


@pytest.mark.parametrize("kind", FAKES)
def test_known_keys_reported_once(kind):
    assert kinds(f'api_key = "{FAKES[kind]}"') == [kind]


@pytest.mark.parametrize("line, kind", [
    ('password = "hunter' + '2hunter2"', "Password"),
    ('{"db_password": "Tr0ub4' + 'dor&3"}', "Password"),
    ('API_KEY: str = "k9f2' + 'm4x7q1z8"', "Secret value"),
    ('cfg["token"] = "k9f2' + 'm4x7q1z8"', "Secret value"),
    ("postgres://admin:s3cr" + "3tpw@db.host/app", "Password in URL"),
    (f'blob = "{RAND}"', "Random-looking string"),
])
def test_other_secrets(line, kind):
    assert kinds(line) == [kind]


@pytest.mark.parametrize("line", [
    'api_key = os.environ["API_KEY"]',
    'api_key = "your-api-key-1234"',
    'password = "${DB_PASSWORD_1}"',
    'aws = "AKIA' + 'IOSFODNN7EXAMPLE"',
    'password_label = "Password"',
    'commit = "da39a3ee5e6b4b0d3255bfef95601890afd80709"',
    'id = "550e8400-e29b-41d4-a716-446655440000"',
    'url = "https://example.com/a/long/path/to/some/page"',
    'db = "postgres://postgres:postgres@localhost/test"',
    'LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"',
    'START = "-----BEGIN PRIVATE KEY-----"',
    'x = "' + RAND + '"  # pushguard:ignore',
])
def test_harmless_lines(line):
    assert kinds(line) == []


def test_unquoted_values_only_in_config_files():
    line = "API_TOKEN=" + "k9f2m4x7q1z8"
    assert len(pg.scan_text(line, ".env")) == 1
    assert pg.scan_text(line, "main.py") == []


def test_output_never_contains_the_secret(tmp_path, capsys):
    secret = FAKES["GitHub token"]
    (tmp_path / "a.py").write_text(f't = "{secret}"')
    for extra in ([], ["--json"]):
        assert pg.main([str(tmp_path), *extra]) == 1
        assert secret not in capsys.readouterr().out


def test_folder_scan_skips_junk_binary_and_ignored(tmp_path):
    line = f't = "{RAND}"\n'
    for name in ("node_modules/x.js", "fixtures/f.py", "notes.txt", "real.py"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(line)
    (tmp_path / "pic.png").write_bytes(b"\0" + line.encode())
    (tmp_path / "win.txt").write_bytes(line.encode("utf-16"))
    (tmp_path / pg.IGNORE_FILE).write_text("# comment\nfixtures/\nnotes.*\n")
    found = [f.path for f in pg.scan_path(tmp_path).findings]
    assert found == ["real.py", "win.txt"]


def test_big_files_are_reported_not_hidden(tmp_path):
    (tmp_path / "big.txt").write_bytes(b"a" * (pg.MAX_BYTES + 1))
    (tmp_path / "big.bin").write_bytes(bytes(pg.MAX_BYTES + 1))
    assert pg.scan_path(tmp_path).too_big == ["big.txt"]


def test_missing_path_exits_2(tmp_path):
    assert pg.main([str(tmp_path / "nope")]) == 2


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        return subprocess.run(["git", *args], cwd=tmp_path, capture_output=True, text=True)
    git("init")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    git("config", "commit.gpgsign", "false")
    git("config", "core.hooksPath", ".git/hooks")
    return tmp_path, git


def test_gitignored_files_are_left_out_unless_all(repo):
    root, _ = repo
    (root / ".gitignore").write_text(".env\n")
    (root / ".env").write_text("TOKEN=" + "k9f2m4x7q1z8")
    assert pg.scan_path(root).findings == []
    assert len(pg.scan_path(root, include_ignored=True).findings) == 1


def test_hook_blocks_leaks_and_allows_clean_commits(repo):
    root, git = repo
    assert pg.main([str(root), "--install-hook"]) == 0
    bad = root / "my config.py"
    bad.write_text(f't = "{FAKES["GitHub token"]}"')
    git("add", ".")
    bad.write_text("cleaned on disk, but the staged copy still leaks")
    blocked = git("commit", "-m", "leak")
    assert blocked.returncode != 0 and "Commit blocked" in blocked.stdout + blocked.stderr
    git("add", ".")
    assert git("commit", "-m", "clean").returncode == 0
    assert pg.main([str(root), "--uninstall-hook"]) == 0


def test_existing_hook_is_never_overwritten(repo):
    root, _ = repo
    hook = root / ".git/hooks/pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    assert pg.main([str(root), "--install-hook"]) == 2
    assert pg.main([str(root), "--uninstall-hook"]) == 2
    assert "echo mine" in hook.read_text()


def test_own_source_is_clean():
    root = Path(pg.__file__).parent
    out = subprocess.run([sys.executable, pg.__file__, str(root), "--json"],
                         capture_output=True, text=True)
    assert json.loads(out.stdout)["findings"] == []
