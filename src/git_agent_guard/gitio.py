"""Git plumbing: collect the changes to inspect from the index, a diff range or disk."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")


class GuardError(Exception):
    """Git or input error. The CLI maps this to exit code 2."""


@dataclass
class HunkData:
    added: list[tuple[int, str]] = field(default_factory=list)
    deleted: int = 0
    old_sha: str | None = None
    new_sha: str | None = None


@dataclass
class Change:
    """One file touched by the change set."""

    path: str
    status: str  # A, M, D, R, C, T (paths mode uses "A" for "all lines treated as added")
    old_path: str | None = None
    added_lines: list[tuple[int, str]] = field(default_factory=list)
    deleted_lines: int = 0
    size: int = 0
    is_binary: bool = False
    old_sha: str | None = None


# --------------------------------------------------------------------------- git runner


def _git(args: list[str], *, text: bool = True, check: bool = True) -> subprocess.CompletedProcess:
    cmd = ["git", "-c", "core.quotepath=false", *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=text)
    except FileNotFoundError as exc:  # pragma: no cover - git missing from PATH
        raise GuardError("git executable not found on PATH") from exc
    if check and proc.returncode != 0:
        stderr = proc.stderr if text else proc.stderr.decode("utf-8", "replace")
        detail = stderr.strip() or f"exit code {proc.returncode}"
        raise GuardError(detail)
    return proc


def is_git_repo() -> bool:
    proc = _git(["rev-parse", "--is-inside-work-tree"], check=False)
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def require_git_repo() -> None:
    if not is_git_repo():
        raise GuardError("not inside a git working tree — run this from a repository or use `--paths PATH`")


def git_path(name: str) -> str:
    """Absolute path of a path inside the git dir, e.g. ``hooks`` -> ``/repo/.git/hooks``."""

    proc = _git(["rev-parse", "--git-path", name])
    raw = proc.stdout.strip()
    path = Path(raw)
    if not path.is_absolute():
        path = Path.cwd() / path
    return str(path.resolve())


# --------------------------------------------------------------------------- parsers


def parse_name_status(text: str) -> list[tuple[str, str | None, str]]:
    """Parse ``git diff --name-status -z`` output into ``[(status, old_path, path)]``."""

    parts = text.split("\0")
    entries: list[tuple[str, str | None, str]] = []
    index = 0
    while index < len(parts):
        token = parts[index]
        if not token:
            index += 1
            continue
        code = token[0]
        if code in ("R", "C"):
            if index + 2 >= len(parts):
                break
            entries.append((code, parts[index + 1], parts[index + 2]))
            index += 3
        else:
            if index + 1 >= len(parts):
                break
            entries.append((code, None, parts[index + 1]))
            index += 2
    return entries


def _strip_prefix(value: str) -> str | None:
    if value == "/dev/null":
        return None
    if value.startswith(("a/", "b/")):
        return value[2:]
    return value


def parse_patch(text: str) -> dict[str, HunkData]:
    """Parse ``git diff -U0`` output into per-path added lines, deleted counts and blob SHAs.

    Deleted files are keyed by their (old) path; renamed/modified files by their new path.
    Binary files produce no hunks, so they simply have no entry here.
    """

    hunks: dict[str, HunkData] = {}
    current: HunkData | None = None
    old_path: str | None = None
    in_hunk = False
    new_line = 0
    pending_old_sha: str | None = None
    pending_new_sha: str | None = None

    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            current = None
            old_path = None
            in_hunk = False
            pending_old_sha = None
            pending_new_sha = None
            continue
        if not in_hunk:
            if raw.startswith("index "):
                fields = raw.split()
                if len(fields) >= 2 and ".." in fields[1]:
                    old_sha, new_sha = fields[1].split("..", 1)
                    pending_old_sha = old_sha or None
                    pending_new_sha = new_sha or None
                continue
            if raw.startswith("--- "):
                old_path = _strip_prefix(raw[4:].strip())
                continue
            if raw.startswith("+++ "):
                new_path = _strip_prefix(raw[4:].strip())
                key = new_path or old_path
                if key is None:
                    continue
                current = hunks.setdefault(key, HunkData())
                if pending_old_sha and not current.old_sha:
                    current.old_sha = pending_old_sha
                if pending_new_sha and not current.new_sha:
                    current.new_sha = pending_new_sha
                continue
            if raw.startswith("@@"):
                match = HUNK_RE.match(raw)
                if match and current is not None:
                    in_hunk = True
                    new_line = int(match.group("start"))
                continue
            continue
        # inside a hunk body every line is content: "+", "-", " ", "\" or another "@@" header
        if raw.startswith("@@"):
            match = HUNK_RE.match(raw)
            if match:
                new_line = int(match.group("start"))
            continue
        if current is None:
            continue
        if raw.startswith("+"):
            current.added.append((new_line, raw[1:]))
            new_line += 1
        elif raw.startswith("-"):
            current.deleted += 1
        elif raw.startswith(" "):
            new_line += 1
        # "\ No newline at end of file" carries no new line
    return hunks


def _count_lines(data: bytes) -> int:
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


# --------------------------------------------------------------------------- collection


def _read_index_blob(path: str) -> bytes:
    proc = _git(["show", f":{path}"], text=False, check=False)
    return proc.stdout if proc.returncode == 0 else b""


def _read_worktree(path: str) -> bytes:
    file_path = Path(path)
    if file_path.is_file():
        try:
            return file_path.read_bytes()
        except OSError:
            pass
    proc = _git(["show", f"HEAD:{path}"], text=False, check=False)
    return proc.stdout if proc.returncode == 0 else b""


def _diff_changes(diff_args: list[str], *, source: str) -> list[Change]:
    common = ["diff", "--no-color", "--no-ext-diff", "-M", "--diff-filter=ACDMRT"]
    name_status = _git([*common, "--name-status", "-z", *diff_args]).stdout
    patch = _git([*common, "-U0", "--src-prefix=a/", "--dst-prefix=b/", *diff_args]).stdout
    entries = parse_name_status(name_status)
    hunks = parse_patch(patch)

    changes: list[Change] = []
    for status, old_path, path in entries:
        hunk = hunks.get(path) or HunkData()
        change = Change(
            path=path,
            status=status,
            old_path=old_path,
            added_lines=hunk.added,
            deleted_lines=hunk.deleted,
            old_sha=hunk.old_sha,
        )
        if status != "D":
            content = _read_index_blob(path) if source == "staged" else _read_worktree(path)
            change.size = len(content)
            change.is_binary = b"\x00" in content[:8192]
        changes.append(change)
    return changes


def collect_staged() -> list[Change]:
    """Files staged in the index (``git diff --cached``)."""

    require_git_repo()
    return _diff_changes(["--cached"], source="staged")


def collect_diff(ref: str) -> list[Change]:
    """Changes from ``ref`` to the working tree (``git diff REF``)."""

    require_git_repo()
    if not ref.strip():
        raise GuardError("--diff needs a ref or range such as HEAD~1 or origin/main...HEAD")
    if ref.startswith("-"):
        raise GuardError(f"--diff expects a git ref, not an option: {ref!r}")
    return _diff_changes([ref], source="diff")


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def collect_paths(paths: list[str]) -> list[Change]:
    """Files or directories read straight from disk; every line counts as added."""

    if not paths:
        raise GuardError("--paths needs at least one file or directory")
    files: list[Path] = []
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise GuardError(f"path not found: {raw}")
        if target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target):
                dirnames[:] = sorted(name for name in dirnames if name != ".git")
                for name in sorted(filenames):
                    files.append(Path(dirpath) / name)
        elif target.is_file():
            files.append(target)

    changes: list[Change] = []
    seen: set[str] = set()
    for file_path in files:
        display = _display_path(file_path)
        if display in seen:
            continue
        seen.add(display)
        try:
            content = file_path.read_bytes()
        except OSError as exc:
            raise GuardError(f"cannot read {display}: {exc}") from exc
        change = Change(path=display, status="A", size=len(content), is_binary=b"\x00" in content[:8192])
        if not change.is_binary:
            text = content.decode("utf-8", errors="replace")
            change.added_lines = list(enumerate(text.splitlines(), start=1))
        changes.append(change)
    return changes


def old_line_count(change: Change) -> int | None:
    """Line count of the pre-image blob (from the diff ``index`` header), or ``None``."""

    sha = change.old_sha
    if not sha or set(sha) == {"0"}:
        return None
    proc = _git(["cat-file", "-p", sha], text=False, check=False)
    if proc.returncode != 0:
        return None
    return _count_lines(proc.stdout)
