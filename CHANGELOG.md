# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-30

### Changed

- **Rewritten in pure Rust** — the CLI is now a single statically linked binary (x86_64 Linux musl,
  2,080,920 B / 2.08 MB, stripped, static-pie) with only one pure-Rust dependency (`regex =1.13.2`,
  no C compiler, no Python runtime, no libc needed). The v0.1.0 Python implementation (zero dependencies)
  remains in git history at tag `v0.1.0`.
- CLI parity preserved 1:1: `check` (`--staged` / `--diff REF` / `--paths PATH ...`, `--format text|json|markdown`,
  `--fail-on`, `--output`, `--quiet`, `--no-color`, `--ignore-rule`, all threshold flags), `install-hook`,
  `rules`, `version`, `--version`, `--help`, help/usage/error messages, exit codes (`0`/`1`/`2`), all 10 rules
  (`GAG101`–`GAG304`), masking, `git diff -U0` / `--name-status -z` parsing and CPython `splitlines`/`strip`/
  `OSError` wording — verified by a 258-case Python-vs-Rust parity harness (258/258 byte-identical stdout,
  stderr, exit codes and generated files, including symlinked and broken-symlink paths, CRLF, Unicode names
  and files, clean/diff/three-dot modes and hook install conflicts). Deliberate difference: long options must
  be spelled out in full (argparse's unambiguous prefix abbreviation is not supported).
- Obsolete Python packaging (`pyproject.toml`, `src/git_agent_guard/`, pytest suite, wheel/sdist) removed;
  crate layout is `Cargo.toml`, `src/lib.rs` + `src/main.rs`, `tests/cli.rs`, `tests/examples.rs`.
- `examples/run_demo.sh` runs the Rust binary (`GIT_AGENT_GUARD` env or
  `target/x86_64-unknown-linux-musl/release/git-agent-guard`); all committed `examples/` outputs were
  regenerated for `0.2.0` (only the embedded version string changed).
- `ci/ci.yml` rewritten for Rust CI: `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  `cargo test --locked`, release build, CLI exit-code smoke tests, demo dogfood diff, and a static
  `x86_64-unknown-linux-musl` build job that uploads the binary as an artifact.

### Added

- **Benchmarks (Python v0.1.0 → Rust v0.2.0, warm median of 3 runs, byte-identical output; version string
  normalised):** synthetic source tree of 240 files / 202,493 lines (6.84 MB) exercising every rule family,
  plus a 300-file git repository with a staged change (200 modified, 30 new, 10 renamed, 2 deleted files,
  a 600 KiB binary and an `.env`).
  - `check --paths bench_tree --format text` (200k lines, 2.3 MB out): **1.616 s → 0.395 s (4.10×)**
  - `check --paths bench_tree --format json` (3.5 MB out): **1.651 s → 0.404 s (4.08×)**
  - `check --paths bench_tree --format markdown`: **1.585 s → 0.381 s (4.16×)**
  - `check --paths bench_tree --fail-on high --ignore-rule GAG303 --format json`: **1.608 s → 0.386 s (4.17×)**
  - `check --paths bench_tree --format json --output out.json`: **1.593 s → 0.386 s (4.12×)**
  - `check --paths bench_tree/sub00 --format json`: **0.105 s → 0.024 s (4.31×)**
  - `check --staged --format text|json|markdown` (in repo, 16k+ added lines): **0.41–0.42 s → 0.26–0.27 s (1.5–1.6×)** (bounded by git subprocesses)
  - `check --diff HEAD~1 --format text|json|markdown`: **0.217–0.222 s → 0.075–0.077 s (2.8–2.9×)**
  - `rules --format json`: **0.0367 s → 0.0005 s (69.6×)**; `version` (process startup): **0.0376 s → 0.0004 s (103.7×)**
- 151 Rust tests (102 unit: rules catalog, all detection patterns, masking, scanning/report logic,
  renderers, JSON writer, `git diff` parsers; 47 CLI end-to-end ported from the pytest suite; 2 bundled
  `examples/` tests incl. demo regeneration) replacing the v0.1.0 pytest suite (220 tests).
- Prebuilt static binary asset attached to the GitHub Release:
  `git-agent-guard-x86_64-unknown-linux-musl`.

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
