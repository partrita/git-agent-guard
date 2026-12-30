//! Git plumbing: collect the changes to inspect from the index, a diff range or disk.

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use regex::Regex;

use crate::pytext::{normalize_path_str, os_error_str, py_repr_str, py_strip, splitlines};

static HUNK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")
        .expect("valid hunk regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardError(pub String);

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GuardError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HunkData {
    pub added: Vec<(usize, String)>,
    pub deleted: usize,
    pub old_sha: Option<String>,
    pub new_sha: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    /// A, M, D, R, C, T (paths mode uses "A" for "all lines treated as added")
    pub status: String,
    pub old_path: Option<String>,
    pub added_lines: Vec<(usize, String)>,
    pub deleted_lines: usize,
    pub size: usize,
    pub is_binary: bool,
    pub old_sha: Option<String>,
}

// --------------------------------------------------------------------------- git runner

pub struct GitOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl GitOutput {
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn run_git(cwd: &Path, args: &[&str], check: bool) -> Result<GitOutput, GuardError> {
    let mut cmd = Command::new("git");
    cmd.arg("-c").arg("core.quotepath=false");
    cmd.args(args);
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = match cmd.output() {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(GuardError("git executable not found on PATH".to_string()));
        }
        Err(err) => return Err(GuardError(err.to_string())),
    };
    let code = output.status.code().unwrap_or(-1);
    if check && code != 0 {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let detail = py_strip(&stderr);
        let message = if detail.is_empty() {
            format!("exit code {}", code)
        } else {
            detail.to_string()
        };
        return Err(GuardError(message));
    }
    Ok(GitOutput {
        code,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

pub fn is_git_repo(cwd: &Path) -> Result<bool, GuardError> {
    let out = run_git(cwd, &["rev-parse", "--is-inside-work-tree"], false)?;
    Ok(out.code == 0 && out.stdout_str().trim() == "true")
}

pub fn require_git_repo(cwd: &Path) -> Result<(), GuardError> {
    if !is_git_repo(cwd)? {
        return Err(GuardError(
            "not inside a git working tree — run this from a repository or use `--paths PATH`"
                .to_string(),
        ));
    }
    Ok(())
}

/// Absolute path of a path inside the git dir, e.g. `hooks` -> `/repo/.git/hooks`.
pub fn git_path(cwd: &Path, name: &str) -> Result<String, GuardError> {
    let out = run_git(cwd, &["rev-parse", "--git-path", name], true)?;
    let raw = out.stdout_str().trim().to_string();
    let mut path = PathBuf::from(&raw);
    if !path.is_absolute() {
        path = cwd.join(path);
    }
    let resolved = fs::canonicalize(&path).unwrap_or_else(|_| lexical_normalize(&path));
    Ok(resolved.to_string_lossy().into_owned())
}

// --------------------------------------------------------------------------- parsers

/// Parse `git diff --name-status -z` output into `[(status, old_path, path)]`.
pub fn parse_name_status(text: &str) -> Vec<(String, Option<String>, String)> {
    let parts: Vec<&str> = text.split('\0').collect();
    let mut entries: Vec<(String, Option<String>, String)> = Vec::new();
    let mut index = 0usize;
    while index < parts.len() {
        let token = parts[index];
        if token.is_empty() {
            index += 1;
            continue;
        }
        let code = token.chars().next().unwrap().to_string();
        if code == "R" || code == "C" {
            if index + 2 >= parts.len() {
                break;
            }
            entries.push((
                code,
                Some(parts[index + 1].to_string()),
                parts[index + 2].to_string(),
            ));
            index += 3;
        } else {
            if index + 1 >= parts.len() {
                break;
            }
            entries.push((code, None, parts[index + 1].to_string()));
            index += 2;
        }
    }
    entries
}

fn strip_prefix(value: &str) -> Option<String> {
    if value == "/dev/null" {
        return None;
    }
    if let Some(rest) = value.strip_prefix("a/") {
        return Some(rest.to_string());
    }
    if let Some(rest) = value.strip_prefix("b/") {
        return Some(rest.to_string());
    }
    Some(value.to_string())
}

/// Parse `git diff -U0` output into per-path added lines, deleted counts and blob SHAs.
///
/// Deleted files are keyed by their (old) path; renamed/modified files by their new path.
/// Binary files produce no hunks, so they simply have no entry here.
pub fn parse_patch(text: &str) -> HashMap<String, HunkData> {
    let mut hunks: HashMap<String, HunkData> = HashMap::new();
    let mut current_key: Option<String> = None;
    let mut old_path: Option<String> = None;
    let mut in_hunk = false;
    let mut new_line: usize = 0;
    let mut pending_old_sha: Option<String> = None;
    let mut pending_new_sha: Option<String> = None;

    for raw in splitlines(text) {
        if raw.starts_with("diff --git ") {
            current_key = None;
            old_path = None;
            in_hunk = false;
            pending_old_sha = None;
            pending_new_sha = None;
            continue;
        }
        if !in_hunk {
            if raw.starts_with("index ") {
                let fields: Vec<&str> = raw.split_whitespace().collect();
                if fields.len() >= 2 && fields[1].contains("..") {
                    let mut split = fields[1].splitn(2, "..");
                    let old_sha = split.next().unwrap_or("");
                    let new_sha = split.next().unwrap_or("");
                    pending_old_sha = if old_sha.is_empty() {
                        None
                    } else {
                        Some(old_sha.to_string())
                    };
                    pending_new_sha = if new_sha.is_empty() {
                        None
                    } else {
                        Some(new_sha.to_string())
                    };
                }
                continue;
            }
            if let Some(rest) = raw.strip_prefix("--- ") {
                old_path = strip_prefix(py_strip(rest));
                continue;
            }
            if let Some(rest) = raw.strip_prefix("+++ ") {
                let new_path = strip_prefix(py_strip(rest));
                let key = match (new_path, old_path.clone()) {
                    (Some(path), _) => Some(path),
                    (None, old) => old,
                };
                let Some(key) = key else {
                    continue;
                };
                let entry = hunks.entry(key.clone()).or_default();
                if let Some(sha) = &pending_old_sha {
                    if entry.old_sha.is_none() {
                        entry.old_sha = Some(sha.clone());
                    }
                }
                if let Some(sha) = &pending_new_sha {
                    if entry.new_sha.is_none() {
                        entry.new_sha = Some(sha.clone());
                    }
                }
                current_key = Some(key);
                continue;
            }
            if raw.starts_with("@@") {
                if let Some(caps) = HUNK_RE.captures(raw) {
                    if current_key.is_some() {
                        in_hunk = true;
                        new_line = caps["start"].parse().unwrap_or(0);
                    }
                }
                continue;
            }
            continue;
        }
        // inside a hunk body every line is content: "+", "-", " ", "\" or another "@@" header
        if raw.starts_with("@@") {
            if let Some(caps) = HUNK_RE.captures(raw) {
                new_line = caps["start"].parse().unwrap_or(0);
            }
            continue;
        }
        let Some(key) = current_key.as_ref() else {
            continue;
        };
        let Some(entry) = hunks.get_mut(key) else {
            continue;
        };
        if let Some(content) = raw.strip_prefix('+') {
            entry.added.push((new_line, content.to_string()));
            new_line += 1;
        } else if raw.starts_with('-') {
            entry.deleted += 1;
        } else if raw.starts_with(' ') {
            new_line += 1;
        }
        // "\ No newline at end of file" carries no new line
    }
    hunks
}

pub fn count_lines(data: &[u8]) -> usize {
    if data.is_empty() {
        return 0;
    }
    let newlines = data.iter().filter(|&&b| b == b'\n').count();
    newlines + usize::from(!data.ends_with(b"\n"))
}

// --------------------------------------------------------------------------- collection

fn read_index_blob(cwd: &Path, path: &str) -> Vec<u8> {
    let spec = format!(":{}", path);
    match run_git(cwd, &["show", &spec], false) {
        Ok(out) if out.code == 0 => out.stdout,
        _ => Vec::new(),
    }
}

fn read_worktree(cwd: &Path, path: &str) -> Vec<u8> {
    let file_path = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        cwd.join(path)
    };
    if file_path.is_file() {
        if let Ok(bytes) = fs::read(&file_path) {
            return bytes;
        }
    }
    let spec = format!("HEAD:{}", path);
    match run_git(cwd, &["show", &spec], false) {
        Ok(out) if out.code == 0 => out.stdout,
        _ => Vec::new(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Staged,
    Diff,
}

fn diff_changes(cwd: &Path, diff_args: &[&str], source: Source) -> Result<Vec<Change>, GuardError> {
    let common = [
        "diff",
        "--no-color",
        "--no-ext-diff",
        "-M",
        "--diff-filter=ACDMRT",
    ];
    let mut ns_args: Vec<&str> = common.to_vec();
    ns_args.push("--name-status");
    ns_args.push("-z");
    ns_args.extend_from_slice(diff_args);
    let name_status = run_git(cwd, &ns_args, true)?.stdout_str();

    let mut patch_args: Vec<&str> = common.to_vec();
    patch_args.extend(["-U0", "--src-prefix=a/", "--dst-prefix=b/"]);
    patch_args.extend_from_slice(diff_args);
    let patch = run_git(cwd, &patch_args, true)?.stdout_str();

    let entries = parse_name_status(&name_status);
    let hunks = parse_patch(&patch);

    let mut changes: Vec<Change> = Vec::new();
    for (status, old_path, path) in entries {
        let hunk = hunks.get(&path).cloned().unwrap_or_default();
        let mut change = Change {
            path: path.clone(),
            status,
            old_path,
            added_lines: hunk.added,
            deleted_lines: hunk.deleted,
            old_sha: hunk.old_sha,
            ..Default::default()
        };
        if change.status != "D" {
            let content = match source {
                Source::Staged => read_index_blob(cwd, &path),
                Source::Diff => read_worktree(cwd, &path),
            };
            change.size = content.len();
            change.is_binary = content.iter().take(8192).any(|&b| b == 0);
        }
        changes.push(change);
    }
    Ok(changes)
}

/// Files staged in the index (`git diff --cached`).
pub fn collect_staged(cwd: &Path) -> Result<Vec<Change>, GuardError> {
    require_git_repo(cwd)?;
    diff_changes(cwd, &["--cached"], Source::Staged)
}

/// Changes from `ref` to the working tree (`git diff REF`).
pub fn collect_diff(cwd: &Path, ref_: &str) -> Result<Vec<Change>, GuardError> {
    require_git_repo(cwd)?;
    if py_strip(ref_).is_empty() {
        return Err(GuardError(
            "--diff needs a ref or range such as HEAD~1 or origin/main...HEAD".to_string(),
        ));
    }
    if ref_.starts_with('-') {
        return Err(GuardError(format!(
            "--diff expects a git ref, not an option: {}",
            py_repr_str(ref_)
        )));
    }
    diff_changes(cwd, &[ref_], Source::Diff)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Python `Path.resolve()` (strict=False): follows symlinks even when the final
/// target does not exist, collapsing `.`/`..` and redundant separators.
fn resolve_py(path: &Path) -> PathBuf {
    use std::collections::VecDeque;
    use std::ffi::OsString;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut current = PathBuf::from("/");
    let mut queue: VecDeque<OsString> = VecDeque::new();
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => queue.push_back(OsString::from("..")),
            Component::Normal(name) => queue.push_back(name.to_os_string()),
        }
    }
    let mut followed = 0usize;
    while let Some(name) = queue.pop_front() {
        if name == ".." {
            current.pop();
            continue;
        }
        current.push(&name);
        let is_link = match fs::symlink_metadata(&current) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(_) => false,
        };
        if is_link && followed < 40 {
            if let Ok(link) = fs::read_link(&current) {
                followed += 1;
                current.pop();
                if link.is_absolute() {
                    current = PathBuf::from("/");
                }
                let mut link_parts: Vec<OsString> = Vec::new();
                for component in link.components() {
                    match component {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                        Component::ParentDir => link_parts.push(OsString::from("..")),
                        Component::Normal(part) => link_parts.push(part.to_os_string()),
                    }
                }
                for part in link_parts.into_iter().rev() {
                    queue.push_front(part);
                }
            }
        }
    }
    fs::canonicalize(&current).unwrap_or(current)
}

fn display_path(cwd: &Path, fs_path: &Path, fallback: &str) -> String {
    let resolved = resolve_py(fs_path);
    let cwd_resolved = resolve_py(cwd);
    match resolved.strip_prefix(&cwd_resolved) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
        Err(_) => fallback.to_string(),
    }
}

fn join_display(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir == "." {
        name.to_string()
    } else if dir.ends_with('/') {
        format!("{}{}", dir, name)
    } else {
        format!("{}/{}", dir, name)
    }
}

struct FileEntry {
    fs_path: PathBuf,
    fallback: String,
}

fn walk_dir(fs_dir: &Path, display_dir: &str, files: &mut Vec<FileEntry>) {
    let Ok(read_dir) = fs::read_dir(fs_dir) else {
        return;
    };
    let mut dirs: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let is_dir = match fs::metadata(&path) {
            Ok(meta) => meta.is_dir(),
            Err(_) => false,
        };
        if is_dir {
            if name != ".git" {
                dirs.push(name);
            }
        } else {
            names.push(name);
        }
    }
    dirs.sort();
    names.sort();
    for name in names {
        files.push(FileEntry {
            fs_path: fs_dir.join(&name),
            fallback: join_display(display_dir, &name),
        });
    }
    for name in dirs {
        walk_dir(
            &fs_dir.join(&name),
            &join_display(display_dir, &name),
            files,
        );
    }
}

/// Files or directories read straight from disk; every line counts as added.
pub fn collect_paths(cwd: &Path, paths: &[String]) -> Result<Vec<Change>, GuardError> {
    if paths.is_empty() {
        return Err(GuardError(
            "--paths needs at least one file or directory".to_string(),
        ));
    }
    let mut files: Vec<FileEntry> = Vec::new();
    for raw in paths {
        let norm = normalize_path_str(raw);
        let fs_path = if Path::new(&norm).is_absolute() {
            PathBuf::from(&norm)
        } else {
            cwd.join(&norm)
        };
        let meta = match fs::metadata(&fs_path) {
            Ok(meta) => meta,
            Err(_) => return Err(GuardError(format!("path not found: {}", raw))),
        };
        if meta.is_dir() {
            walk_dir(&fs_path, &norm, &mut files);
        } else if meta.is_file() {
            files.push(FileEntry {
                fs_path,
                fallback: norm,
            });
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for file_entry in files {
        let display = display_path(cwd, &file_entry.fs_path, &file_entry.fallback);
        if !seen.insert(display.clone()) {
            continue;
        }
        let content = fs::read(&file_entry.fs_path).map_err(|err| {
            GuardError(format!(
                "cannot read {}: {}",
                display,
                os_error_str(&err, Some(&file_entry.fallback))
            ))
        })?;
        let is_binary = content.iter().take(8192).any(|&b| b == 0);
        let mut change = Change {
            path: display,
            status: "A".to_string(),
            size: content.len(),
            is_binary,
            ..Default::default()
        };
        if !change.is_binary {
            let text = String::from_utf8_lossy(&content).into_owned();
            change.added_lines = splitlines(&text)
                .into_iter()
                .enumerate()
                .map(|(i, line)| (i + 1, line.to_string()))
                .collect();
        }
        changes.push(change);
    }
    Ok(changes)
}

/// Line count of the pre-image blob (from the diff `index` header), or `None`.
pub fn old_line_count(cwd: &Path, change: &Change) -> Option<usize> {
    let sha = change.old_sha.as_ref()?;
    if sha.is_empty() || sha.chars().all(|c| c == '0') {
        return None;
    }
    let out = run_git(cwd, &["cat-file", "-p", sha], false).ok()?;
    if out.code != 0 {
        return None;
    }
    Some(count_lines(&out.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PATCH: &str = "diff --git a/src/new.py b/src/new.py\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/src/new.py\n@@ -0,0 +1,3 @@\n+first line\n+++ not a header\n+third line\ndiff --git a/src/mod.py b/src/mod.py\nindex aaaaaaa..bbbbbbb 100644\n--- a/src/mod.py\n+++ b/src/mod.py\n@@ -3,0 +4,2 @@ def f():\n+added one\n+added two\n@@ -10,2 +12,0 @@\n--- not a header\n-old two\ndiff --git a/src/gone.py b/src/gone.py\ndeleted file mode 100644\nindex ccccccc..0000000\n--- a/src/gone.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-line one\n-line two\ndiff --git a/src/old_name.py b/src/new_name.py\nsimilarity index 90%\nrename from src/old_name.py\nrename to src/new_name.py\nindex ddddddd..eeeeeee 100644\n--- a/src/old_name.py\n+++ b/src/new_name.py\n@@ -5,0 +6 @@\n+inserted after rename\ndiff --git a/assets/logo.png b/assets/logo.png\nnew file mode 100644\nindex 0000000..fffffff\nBinary files /dev/null and b/assets/logo.png differ\n";

    #[test]
    fn parse_name_status_handles_every_status() {
        let text = "A\0src/new.py\0M\0src/mod.py\0D\0src/gone.py\0R090\0src/old.py\0src/renamed.py\0C100\0src/a.py\0src/b.py\0";
        assert_eq!(
            parse_name_status(text),
            vec![
                ("A".to_string(), None, "src/new.py".to_string()),
                ("M".to_string(), None, "src/mod.py".to_string()),
                ("D".to_string(), None, "src/gone.py".to_string()),
                (
                    "R".to_string(),
                    Some("src/old.py".to_string()),
                    "src/renamed.py".to_string()
                ),
                (
                    "C".to_string(),
                    Some("src/a.py".to_string()),
                    "src/b.py".to_string()
                ),
            ]
        );
    }

    #[test]
    fn parse_name_status_ignores_empty_tokens() {
        assert!(parse_name_status("").is_empty());
        assert_eq!(
            parse_name_status("A\0one.py\0"),
            vec![("A".to_string(), None, "one.py".to_string())]
        );
    }

    #[test]
    fn parse_patch_new_file_with_tricky_content() {
        let hunks = parse_patch(SAMPLE_PATCH);
        let entry = &hunks["src/new.py"];
        assert_eq!(
            entry.added.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(
            entry
                .added
                .iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>(),
            vec!["first line", "++ not a header", "third line"]
        );
        assert_eq!(entry.deleted, 0);
        assert_eq!(entry.old_sha.as_deref(), Some("0000000"));
        assert_eq!(entry.new_sha.as_deref(), Some("1111111"));
    }

    #[test]
    fn parse_patch_multiple_hunks_and_line_numbers() {
        let hunks = parse_patch(SAMPLE_PATCH);
        let entry = &hunks["src/mod.py"];
        assert_eq!(
            entry.added.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            vec![4, 5]
        );
        assert_eq!(
            entry
                .added
                .iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>(),
            vec!["added one", "added two"]
        );
        assert_eq!(entry.deleted, 2);
        assert_eq!(entry.old_sha.as_deref(), Some("aaaaaaa"));
    }

    #[test]
    fn parse_patch_deleted_file_is_keyed_by_old_path() {
        let hunks = parse_patch(SAMPLE_PATCH);
        let entry = &hunks["src/gone.py"];
        assert!(entry.added.is_empty());
        assert_eq!(entry.deleted, 2);
        assert_eq!(entry.old_sha.as_deref(), Some("ccccccc"));
    }

    #[test]
    fn parse_patch_rename_uses_new_path() {
        let hunks = parse_patch(SAMPLE_PATCH);
        assert!(!hunks.contains_key("src/old_name.py"));
        let entry = &hunks["src/new_name.py"];
        assert_eq!(
            entry
                .added
                .iter()
                .map(|(_, t)| t.as_str())
                .collect::<Vec<_>>(),
            vec!["inserted after rename"]
        );
        assert_eq!(entry.old_sha.as_deref(), Some("ddddddd"));
        assert_eq!(entry.new_sha.as_deref(), Some("eeeeeee"));
    }

    #[test]
    fn parse_patch_binary_files_have_no_hunks() {
        let hunks = parse_patch(SAMPLE_PATCH);
        assert!(!hunks.contains_key("assets/logo.png"));
    }

    #[test]
    fn parse_patch_single_line_hunk_header() {
        let patch = "diff --git a/a.txt b/a.txt\nindex 1111111..2222222 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -2,0 +3 @@\n+only one line\n";
        let hunks = parse_patch(patch);
        assert_eq!(hunks["a.txt"].added, vec![(3, "only one line".to_string())]);
    }

    #[test]
    fn parse_patch_ignores_no_newline_marker() {
        let patch = "diff --git a/a.txt b/a.txt\nindex 1111111..2222222 100644\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n";
        let hunks = parse_patch(patch);
        assert_eq!(hunks["a.txt"].added, vec![(1, "new".to_string())]);
        assert_eq!(hunks["a.txt"].deleted, 1);
    }

    #[test]
    fn count_lines_matches_python() {
        assert_eq!(count_lines(b""), 0);
        assert_eq!(count_lines(b"a\n"), 1);
        assert_eq!(count_lines(b"a\nb"), 2);
        assert_eq!(count_lines(b"a\nb\n"), 2);
    }

    #[test]
    fn change_defaults() {
        let change = Change {
            path: "a.py".to_string(),
            status: "A".to_string(),
            ..Default::default()
        };
        assert!(change.added_lines.is_empty());
        assert_eq!(change.deleted_lines, 0);
        assert!(change.old_path.is_none());
    }
}
