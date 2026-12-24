# pushguard

Catch leaked API keys and passwords before you push them.

One Python file, no dependencies, nothing sent anywhere.

```
$ pushguard
bot/config.py:12  OpenAI API key  sk-p********9n
.env.production:3  Password  ********

2 possible secrets found. 41 files checked.
```

## Install

Needs Python 3.9 or newer. From this folder:

```
pip install .
```

Or skip installing and run `python pushguard.py`.

## Use

```
pushguard                  scan this folder
pushguard path/to/project  scan somewhere else
pushguard --staged         scan only what you are about to commit
pushguard --install-hook   check every commit in this repo automatically
pushguard --uninstall-hook remove the hook
pushguard --all            include files that .gitignore covers
pushguard --json           output for other tools
```

It exits with 0 when clean, 1 when it finds something and 2 on an error, so it
works in CI too.

## How it finds secrets

1. **Known shapes.** Keys from OpenAI, Anthropic, AWS, GitHub, GitLab, Google,
   Slack, Discord, Telegram, Stripe, Hugging Face, npm and SendGrid, plus
   private key files and logins inside URLs.
2. **Suspicious names.** Real-looking values next to words like `password`,
   `token` or `api_key`. Placeholders such as `your-api-key` are left alone.
3. **Randomness.** Long quoted strings that look too random to be normal text.

Reports show a masked preview, never the whole secret.

## False alarms

Add a comment to the line:

```python
SAMPLE = "..."  # pushguard:ignore
```

Or list files in `.pushguardignore`, one pattern per line:

```
tests/fixtures/
*.snap
```

## Limits

- It checks files as they are now, not old commits.
- Pattern matching can miss secrets. A clean result is not a guarantee.
- Text files over 2 MB are listed but not checked. Binary files are skipped.

**Already pushed a key?** Revoke it at the provider first. Deleting it from the
code is not enough, because it stays in your Git history.

## Development

```
pip install -e ".[dev]"
pytest
```

## License

MIT
