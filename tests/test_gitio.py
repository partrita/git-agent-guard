from __future__ import annotations

from pathlib import Path

import pytest
from conftest import write_files

from git_agent_guard.gitio import (
    Change,
    GuardError,
    collect_diff,
    collect_paths,
    collect_staged,
    git_path,
    is_git_repo,
    parse_name_status,
    parse_patch,
)

SAMPLE_PATCH = """diff --git a/src/new.py b/src/new.py
new file mode 100644
index 0000000..1111111
--- /dev/null
+++ b/src/new.py
@@ -0,0 +1,3 @@
+first line
+++ not a header
+third line
diff --git a/src/mod.py b/src/mod.py
index aaaaaaa..bbbbbbb 100644
--- a/src/mod.py
+++ b/src/mod.py
@@ -3,0 +4,2 @@ def f():
+added one
+added two
@@ -10,2 +12,0 @@
--- not a header
-old two
diff --git a/src/gone.py b/src/gone.py
deleted file mode 100644
index ccccccc..0000000
--- a/src/gone.py
+++ /dev/null
@@ -1,2 +0,0 @@
-line one
-line two
diff --git a/src/old_name.py b/src/new_name.py
similarity index 90%
rename from src/old_name.py
rename to src/new_name.py
index ddddddd..eeeeeee 100644
--- a/src/old_name.py
+++ b/src/new_name.py
@@ -5,0 +6 @@
+inserted after rename
diff --git a/assets/logo.png b/assets/logo.png
new file mode 100644
index 0000000..fffffff
Binary files /dev/null and b/assets/logo.png differ
"""


def test_parse_name_status_handles_every_status():
    text = "A\0src/new.py\0M\0src/mod.py\0D\0src/gone.py\0R090\0src/old.py\0src/renamed.py\0C100\0src/a.py\0src/b.py\0"
    assert parse_name_status(text) == [
        ("A", None, "src/new.py"),
        ("M", None, "src/mod.py"),
        ("D", None, "src/gone.py"),
        ("R", "src/old.py", "src/renamed.py"),
        ("C", "src/a.py", "src/b.py"),
    ]


def test_parse_name_status_ignores_empty_tokens():
    assert parse_name_status("") == []
    assert parse_name_status("A\0one.py\0") == [("A", None, "one.py")]


def test_parse_patch_new_file_with_tricky_content():
    hunks = parse_patch(SAMPLE_PATCH)
    added = hunks["src/new.py"].added
    assert [line_no for line_no, _ in added] == [1, 2, 3]
    assert [text for _, text in added] == ["first line", "++ not a header", "third line"]
    assert hunks["src/new.py"].deleted == 0
    assert hunks["src/new.py"].old_sha == "0000000"
    assert hunks["src/new.py"].new_sha == "1111111"


def test_parse_patch_multiple_hunks_and_line_numbers():
    hunks = parse_patch(SAMPLE_PATCH)
    mod = hunks["src/mod.py"]
    assert [line_no for line_no, _ in mod.added] == [4, 5]
    assert [text for _, text in mod.added] == ["added one", "added two"]
    assert mod.deleted == 2  # includes the removed line whose content starts with "-- "
    assert mod.old_sha == "aaaaaaa"


def test_parse_patch_deleted_file_is_keyed_by_old_path():
    hunks = parse_patch(SAMPLE_PATCH)
    gone = hunks["src/gone.py"]
    assert gone.added == []
    assert gone.deleted == 2
    assert gone.old_sha == "ccccccc"


def test_parse_patch_rename_uses_new_path():
    hunks = parse_patch(SAMPLE_PATCH)
    assert "src/old_name.py" not in hunks
    renamed = hunks["src/new_name.py"]
    assert [text for _, text in renamed.added] == ["inserted after rename"]
    assert renamed.old_sha == "ddddddd"
    assert renamed.new_sha == "eeeeeee"


def test_parse_patch_binary_files_have_no_hunks():
    hunks = parse_patch(SAMPLE_PATCH)
    assert "assets/logo.png" not in hunks


def test_parse_patch_single_line_hunk_header():
    patch = """diff --git a/a.txt b/a.txt
index 1111111..2222222 100644
--- a/a.txt
+++ b/a.txt
@@ -2,0 +3 @@
+only one line
"""
    hunks = parse_patch(patch)
    assert hunks["a.txt"].added == [(3, "only one line")]


def test_parse_patch_ignores_no_newline_marker():
    patch = """diff --git a/a.txt b/a.txt
index 1111111..2222222 100644
--- a/a.txt
+++ b/a.txt
@@ -1 +1 @@
-old
\\ No newline at end of file
+new
\\ No newline at end of file
"""
    hunks = parse_patch(patch)
    assert hunks["a.txt"].added == [(1, "new")]
    assert hunks["a.txt"].deleted == 1


# --------------------------------------------------------------------------- collect_paths


def test_collect_paths_reads_files_and_counts_lines(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write_files(tmp_path, {"src/a.py": "line one\nline two\n", "src/b.bin": b"\x00\x01\x02"})
    changes = collect_paths(["src"])
    by_path = {c.path: c for c in changes}
    assert set(by_path) == {"src/a.py", "src/b.bin"}
    assert by_path["src/a.py"].added_lines == [(1, "line one"), (2, "line two")]
    assert by_path["src/a.py"].is_binary is False
    assert by_path["src/a.py"].status == "A"
    assert by_path["src/b.bin"].is_binary is True
    assert by_path["src/b.bin"].added_lines == []


def test_collect_paths_single_file(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write_files(tmp_path, {"note.txt": "hello\n"})
    changes = collect_paths(["note.txt"])
    assert len(changes) == 1
    assert changes[0].path == "note.txt"
    assert changes[0].size == 6


def test_collect_paths_missing_path_raises(tmp_path: Path):
    with pytest.raises(GuardError, match="path not found"):
        collect_paths([str(tmp_path / "nope.txt")])


def test_collect_paths_empty_list_raises():
    with pytest.raises(GuardError, match="at least one file"):
        collect_paths([])


def test_collect_paths_skips_git_directory(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write_files(tmp_path, {"proj/.git/config": "x", "proj/a.py": "print('hi')\n"})
    changes = collect_paths(["proj"])
    assert [c.path for c in changes] == ["proj/a.py"]


# --------------------------------------------------------------------------- staged / diff collection


def test_collect_staged_reads_index_content(make_repo, monkeypatch):
    repo = make_repo({"src/a.py": "baseline line\n"})
    write_files(repo, {"src/a.py": "baseline line\nadded line\n", "src/new.py": "brand new\n"})
    from conftest import git

    git(repo, "add", "-A")
    monkeypatch.chdir(repo)
    changes = {c.path: c for c in collect_staged()}
    assert set(changes) == {"src/a.py", "src/new.py"}
    assert changes["src/a.py"].added_lines == [(2, "added line")]
    assert changes["src/new.py"].added_lines == [(1, "brand new")]
    assert changes["src/new.py"].status == "A"
    assert changes["src/new.py"].size == len("brand new\n")


def test_collect_staged_detects_deletions(make_repo, monkeypatch):
    repo = make_repo({"data.txt": "".join(f"row {i}\n" for i in range(100))})
    (repo / "data.txt").unlink()
    from conftest import git

    git(repo, "add", "-A")
    monkeypatch.chdir(repo)
    changes = collect_staged()
    assert len(changes) == 1
    assert changes[0].status == "D"
    assert changes[0].deleted_lines == 100
    assert changes[0].old_sha is not None and set(changes[0].old_sha) != {"0"}


def test_collect_staged_rename_is_reported_as_rename(make_repo, monkeypatch):
    repo = make_repo({"src/old.py": "def a():\n    return 1\n" * 10})
    from conftest import git

    git(repo, "mv", "src/old.py", "src/new.py")
    monkeypatch.chdir(repo)
    changes = collect_staged()
    assert len(changes) == 1
    assert changes[0].status == "R"
    assert changes[0].path == "src/new.py"
    assert changes[0].old_path == "src/old.py"
    assert changes[0].added_lines == []


def test_collect_staged_binary_file(make_repo, monkeypatch):
    repo = make_repo({"src/a.py": "x = 1\n"})
    (repo / "blob.bin").write_bytes(b"\x00\x01\x02" * 10)
    from conftest import git

    git(repo, "add", "-A")
    monkeypatch.chdir(repo)
    changes = {c.path: c for c in collect_staged()}
    assert changes["blob.bin"].is_binary is True
    assert changes["blob.bin"].size == 30


def test_collect_diff_sees_committed_changes(make_repo, monkeypatch):
    repo = make_repo({"src/a.py": "one\n"})
    write_files(repo, {"src/a.py": "one\ntwo\n"})
    from conftest import git

    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "second")
    monkeypatch.chdir(repo)
    changes = collect_diff("HEAD~1")
    a = next(c for c in changes if c.path == "src/a.py")
    assert a.added_lines == [(2, "two")]


def test_collect_diff_accepts_range(make_repo, monkeypatch):
    repo = make_repo({"src/a.py": "one\n"})
    write_files(repo, {"src/b.py": "new file\n"})
    from conftest import git

    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "second")
    monkeypatch.chdir(repo)
    changes = collect_diff("HEAD~1..HEAD")
    assert [c.path for c in changes] == ["src/b.py"]


def test_collect_diff_bad_ref_raises(make_repo, monkeypatch):
    repo = make_repo({"src/a.py": "one\n"})
    monkeypatch.chdir(repo)
    with pytest.raises(GuardError):
        collect_diff("no-such-ref")


def test_collect_diff_rejects_option_like_ref(make_repo, monkeypatch):
    repo = make_repo({"src/a.py": "one\n"})
    monkeypatch.chdir(repo)
    with pytest.raises(GuardError, match="expects a git ref"):
        collect_diff("--stat")


def test_git_helpers_outside_repository(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert is_git_repo() is False
    with pytest.raises(GuardError, match="not inside a git working tree"):
        collect_staged()
    with pytest.raises(GuardError, match="not inside a git working tree"):
        collect_diff("HEAD")


def test_git_path_points_into_git_dir(make_repo, monkeypatch):
    repo = make_repo()
    monkeypatch.chdir(repo)
    hooks = Path(git_path("hooks"))
    assert hooks.is_absolute()
    assert hooks.name == "hooks"
    assert ".git" in hooks.parts


def test_change_dataclass_defaults():
    change = Change(path="a.py", status="A")
    assert change.added_lines == []
    assert change.deleted_lines == 0
    assert change.old_path is None
