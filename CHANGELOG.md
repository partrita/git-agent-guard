# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-29

### Added

- `git-agent-guard check` with three modes — `--staged` (default, `git diff --cached`), `--diff REF` (any ref or range, e.g. `origin/main...HEAD`) and `--paths PATH...` (files on disk, no git needed) — and exit codes `0` (clean), `1` (blocked) and `2` (git/usage error).
- 10 rules: `GAG101` sensitive-file (`.env`, `*.pem`, `id_rsa`, `credentials.json`… with `.env.example` / `*.pub` allowlist), `GAG102` credential-pattern (OpenAI, Anthropic, GitHub, AWS, Google, Slack, Stripe, SendGrid, Hugging Face, JWT, private-key block, generic `api_key = "…"` / `password: '…'`), `GAG201` large-binary, `GAG202` large-text, `GAG203` large-deletion (absolute or ratio against the real old blob size), `GAG204` bulk-deletion-total, `GAG301` todo-stub, `GAG302` not-implemented-stub, `GAG303` debug-leftover, `GAG304` agent-footprint.
- Masked secret reporting: findings only ever contain `first4…last4` (or `****`), evidence lines have the secret span redacted, and sensitive files are blocked by name without their contents ever being scanned or echoed.
- Added-line-only scanning via a `-U0` unified diff parser: pre-existing markers, secrets and debug calls in touched files are not re-reported; pure renames are not re-flagged.
- `git-agent-guard install-hook` prints the POSIX sh pre-commit hook (stdout) plus install guidance (stderr); `--install` writes `.git/hooks/pre-commit` (chmod 755) and **never overwrites** an existing hook — an identical hook is reported as up to date, a different one makes it exit 1 and leaves the file untouched.
- Report formats: terminal text (ANSI only on a TTY, honors `NO_COLOR`), GitHub Step Summary-ready Markdown and JSON; `--output FILE`, `--quiet`, `--no-color`, `--ignore-rule RULE_ID`, `--fail-on high|medium|low` (default `medium`) and threshold flags for sizes and deletions.
- `rules` and `version` subcommands.
- Demo scenario: `examples/run_demo.sh` builds a throwaway git repo from `examples/scenario/` (clean baseline + staged “agent commit”), stages a clean follow-up and writes the committed outputs `report.txt`, `report.md`, `report.json`, `pass_report.txt` and `pre-commit.sample` (23 findings: 11 high, 8 medium, 4 low).
- 220 pytest tests covering masking, every detection pattern and rule, diff parsing, all three modes against real temporary git repositories, hook installation and CLI exit codes.
- CI workflow template in `ci/ci.yml` (Python 3.10–3.13, ruff, pytest, build, demo dogfood).

[0.1.0]: https://github.com/partrita/git-agent-guard/releases/tag/v0.1.0
