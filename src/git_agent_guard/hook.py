"""The pre-commit hook script and a never-overwrite installer."""

from __future__ import annotations

from pathlib import Path

from . import __version__

HOOK_FILENAME = "pre-commit"

GUIDANCE = """git-agent-guard install-hook — pre-commit hook script (written to stdout)

Install it with one of:
  git-agent-guard install-hook --install
  git-agent-guard install-hook > "$(git rev-parse --git-path hooks)/pre-commit" && chmod +x "$(git rev-parse --git-path hooks)/pre-commit"

`--install` never overwrites an existing hook file: when pre-commit already exists and
differs, it stops with exit 1 and leaves the file untouched.
"""


def hook_script(version: str = __version__) -> str:
    """Return the POSIX sh pre-commit hook."""

    return f"""#!/usr/bin/env sh
# git-agent-guard pre-commit hook (v{version})
# Blocks AI-agent leftovers (TODO stubs, plaintext keys, giant binaries, mass deletions,
# sensitive files) before they reach git history. Delete this file to disable the hook.
# Tool: https://github.com/partrita/git-agent-guard
set -eu

if command -v git-agent-guard >/dev/null 2>&1; then
  exec git-agent-guard check --staged "$@"
fi

if command -v uvx >/dev/null 2>&1; then
  exec uvx --from git+https://github.com/partrita/git-agent-guard git-agent-guard check --staged "$@"
fi

if python3 -m git_agent_guard version >/dev/null 2>&1; then
  exec python3 -m git_agent_guard check --staged "$@"
fi

echo "git-agent-guard: not installed — pip install git+https://github.com/partrita/git-agent-guard (or delete .git/hooks/pre-commit)" >&2
exit 1
"""


def install_hook(hooks_dir: str, *, version: str = __version__) -> tuple[int, str]:
    """Write ``pre-commit`` into ``hooks_dir`` without ever overwriting an existing file.

    Returns ``(exit_code, message)``: 0 when installed or already up to date,
    1 when an existing hook differs (left untouched).
    """

    directory = Path(hooks_dir)
    target = directory / HOOK_FILENAME
    script = hook_script(version)

    if target.exists() or target.is_symlink():
        try:
            existing = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return 1, f"cannot read existing hook {target}: {exc}"
        if existing == script:
            return 0, f"pre-commit hook already installed at {target} (up to date)"
        return 1, (
            f"refusing to overwrite existing hook {target}: git-agent-guard never force-overwrites hooks. "
            "Review or back up the file, remove it yourself, then re-run `git-agent-guard install-hook --install`."
        )

    try:
        directory.mkdir(parents=True, exist_ok=True)
        target.write_text(script, encoding="utf-8")
        target.chmod(0o755)
    except OSError as exc:
        return 1, f"cannot write hook {target}: {exc}"
    return 0, f"installed pre-commit hook at {target}"
