//! End-to-end CLI tests ported from the v0.1.0 pytest suite (tests/test_*.py)
//! plus argparse-parity checks.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const FAKE_OPENAI: &str = concat!("sk-example-", "NOT-REAL-0000");

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_git-agent-guard")
}

struct Tmp {
    path: PathBuf,
}

impl Tmp {
    fn new(tag: &str) -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("gag_cli_{}_{}_{}", std::process::id(), tag, n));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Tmp { path }
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_cli_in(args: &[&str], cwd: &Path) -> Output {
    let out = Command::new(bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap();
    Output {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn run_cli(args: &[&str]) -> Output {
    let cwd = std::env::current_dir().unwrap();
    run_cli_in(args, &cwd)
}

fn git(dir: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .args([
            "-C",
            dir.to_str().unwrap(),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    Output {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn write_files(root: &Path, files: &[(&str, &[u8])]) {
    for (rel, content) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }
}

fn make_repo(tmp: &Tmp, files: &[(&str, &str)]) -> PathBuf {
    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let init = git(&repo, &["init", "-q", "-b", "main"]);
    assert_eq!(init.code, 0, "{}", init.stderr);
    if !files.is_empty() {
        let bytes: Vec<(&str, &[u8])> = files.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
        write_files(&repo, &bytes);
        assert_eq!(git(&repo, &["add", "-A"]).code, 0);
        assert_eq!(git(&repo, &["commit", "-q", "-m", "baseline"]).code, 0);
    }
    repo
}

fn commit_all(repo: &Path, message: &str) {
    assert_eq!(git(repo, &["add", "-A"]).code, 0);
    assert_eq!(git(repo, &["commit", "-q", "-m", message]).code, 0);
}

// --------------------------------------------------------------------------- version / usage

#[test]
fn version_command() {
    let out = run_cli(&["version"]);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout.trim(), "git-agent-guard 0.2.0");
    assert!(out.stderr.is_empty());
}

#[test]
fn version_flag() {
    let out = run_cli(&["--version"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("git-agent-guard 0.2.0"));
}

#[test]
fn no_subcommand_is_a_usage_error() {
    let out = run_cli(&[]);
    assert_eq!(out.code, 2);
    assert!(out
        .stderr
        .contains("the following arguments are required: <command>"));
    assert!(out.stdout.is_empty());
}

#[test]
fn unknown_subcommand_is_a_usage_error() {
    let out = run_cli(&["bogus"]);
    assert_eq!(out.code, 2);
    assert!(out
        .stderr
        .contains("argument <command>: invalid choice: 'bogus' (choose from check, install-hook, rules, version)"));
}

#[test]
fn help_screens() {
    for (args, expected) in [
        (
            vec!["--help"],
            "usage: git-agent-guard [-h] [--version] <command> ...",
        ),
        (vec!["check", "--help"], "usage: git-agent-guard check [-h]"),
        (
            vec!["install-hook", "--help"],
            "usage: git-agent-guard install-hook [-h] [--install] [--hooks-dir DIR]",
        ),
        (
            vec!["rules", "--help"],
            "usage: git-agent-guard rules [-h] [--format {text,json,markdown}]",
        ),
        (vec!["version", "-h"], "usage: git-agent-guard version [-h]"),
    ] {
        let out = run_cli(&args);
        assert_eq!(out.code, 0, "{:?}", args);
        assert!(
            out.stdout.starts_with(expected),
            "{:?}: {}",
            args,
            out.stdout
        );
    }
}

#[test]
fn argparse_errors() {
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["check", "--format", "yaml"],
            "argument --format: invalid choice: 'yaml' (choose from text, json, markdown)",
        ),
        (
            vec!["check", "--fail-on", "extreme"],
            "argument --fail-on: invalid choice: 'extreme' (choose from high, medium, low)",
        ),
        (
            vec!["check", "--max-binary-kb", "abc"],
            "argument --max-binary-kb: invalid int value: 'abc'",
        ),
        (
            vec!["check", "--max-deletion-ratio", "abc"],
            "argument --max-deletion-ratio: invalid float value: 'abc'",
        ),
        (
            vec!["check", "--diff"],
            "argument --diff: expected one argument",
        ),
        (vec!["check", "--bogus"], "unrecognized arguments: --bogus"),
        (
            vec!["check", "--staged", "--diff", "HEAD"],
            "argument --diff: not allowed with argument --staged",
        ),
        (
            vec!["check", "--paths", "a", "--staged"],
            "argument --staged: not allowed with argument --paths",
        ),
        (
            vec!["check", "--paths"],
            "argument --paths: expected at least one argument",
        ),
        (
            vec!["rules", "--severity", "bad"],
            "argument --severity: invalid choice: 'bad' (choose from high, medium, low)",
        ),
        (
            vec!["install-hook", "--hooks-dir"],
            "argument --hooks-dir: expected one argument",
        ),
        (vec!["version", "extra"], "unrecognized arguments: extra"),
        (
            vec!["--bogus"],
            "the following arguments are required: <command>",
        ),
    ];
    for (args, needle) in cases {
        let out = run_cli(&args);
        assert_eq!(out.code, 2, "{:?}", args);
        assert!(
            out.stderr.contains(needle),
            "{:?}: stderr={:?}",
            args,
            out.stderr
        );
    }
}

// --------------------------------------------------------------------------- check --paths

#[test]
fn check_paths_todo_exits_1() {
    let tmp = Tmp::new("paths_todo");
    write_files(
        &tmp.path,
        &[("feature.py", b"def work():\n    # TODO: finish me\n")],
    );
    let out = run_cli_in(&["check", "--paths", "feature.py", "--no-color"], &tmp.path);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("GAG301"));
    assert!(out.stdout.contains("Result: BLOCKED"));
}

#[test]
fn check_paths_clean_exits_0() {
    let tmp = Tmp::new("paths_clean");
    write_files(
        &tmp.path,
        &[("clean.py", b"def double(x):\n    return x * 2\n")],
    );
    let out = run_cli_in(&["check", "--paths", "clean.py", "--no-color"], &tmp.path);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("Result: PASS"));
}

#[test]
fn check_paths_directory() {
    let tmp = Tmp::new("paths_dir");
    let key_line = format!("key = \"{}\"\n", FAKE_OPENAI);
    write_files(
        &tmp.path,
        &[("src/a.py", b"x = 1\n"), ("src/b.txt", key_line.as_bytes())],
    );
    let out = run_cli_in(&["check", "--paths", "src", "--quiet"], &tmp.path);
    assert_eq!(out.code, 1);
    assert!(out.stdout.is_empty());
}

#[test]
fn check_paths_missing_path_exits_2() {
    let tmp = Tmp::new("paths_missing");
    write_files(&tmp.path, &[("a.py", b"x = 1\n")]);
    let out = run_cli_in(&["check", "--paths", "nope.py"], &tmp.path);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("path not found"));
    assert!(out.stdout.is_empty());
}

#[test]
fn check_paths_secret_is_masked_in_output() {
    let tmp = Tmp::new("paths_secret");
    let line = format!("OPENAI_API_KEY = \"{}\"\n", FAKE_OPENAI);
    write_files(&tmp.path, &[("config.py", line.as_bytes())]);
    let out = run_cli_in(
        &["check", "--paths", "config.py", "--format", "json"],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    assert!(!out.stdout.contains(FAKE_OPENAI));
    assert!(out.stdout.contains("sk-e…0000"));
    assert!(out.stdout.contains("\"mode\": \"paths\""));
}

#[test]
fn fail_on_thresholds() {
    let tmp = Tmp::new("fail_on");
    write_files(&tmp.path, &[("dbg.py", b"    breakpoint()\n")]);
    assert_eq!(
        run_cli_in(
            &["check", "--paths", "dbg.py", "--fail-on", "low", "--quiet"],
            &tmp.path
        )
        .code,
        1
    );
    assert_eq!(
        run_cli_in(
            &[
                "check",
                "--paths",
                "dbg.py",
                "--fail-on",
                "medium",
                "--quiet"
            ],
            &tmp.path
        )
        .code,
        0
    );
    assert_eq!(
        run_cli_in(
            &["check", "--paths", "dbg.py", "--fail-on", "high", "--quiet"],
            &tmp.path
        )
        .code,
        0
    );
}

#[test]
fn ignore_rule_and_case_insensitivity() {
    let tmp = Tmp::new("ignore");
    write_files(&tmp.path, &[("todo.py", b"# TODO: finish me\n")]);
    assert_eq!(
        run_cli_in(
            &[
                "check",
                "--paths",
                "todo.py",
                "--ignore-rule",
                "GAG301",
                "--quiet"
            ],
            &tmp.path
        )
        .code,
        0
    );
    assert_eq!(
        run_cli_in(
            &[
                "check",
                "--paths",
                "todo.py",
                "--ignore-rule",
                "gag301",
                "--quiet"
            ],
            &tmp.path
        )
        .code,
        0
    );
    assert_eq!(
        run_cli_in(
            &[
                "check",
                "--paths",
                "todo.py",
                "--ignore-rule",
                "GAG301",
                "--ignore-rule",
                "GAG301",
                "--quiet"
            ],
            &tmp.path
        )
        .code,
        0
    );
}

#[test]
fn unknown_ignore_rule_exits_2() {
    let tmp = Tmp::new("ignore_unknown");
    write_files(&tmp.path, &[("a.py", b"x = 1\n")]);
    let out = run_cli_in(
        &[
            "check",
            "--paths",
            "a.py",
            "--ignore-rule",
            "GAG999",
            "--ignore-rule",
            "gag998",
        ],
        &tmp.path,
    );
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains(
        "git-agent-guard: error: unknown rule id(s): GAG999, GAG998 (see `git-agent-guard rules`)"
    ));
}

#[test]
fn format_markdown() {
    let tmp = Tmp::new("markdown");
    write_files(&tmp.path, &[("todo.py", b"# TODO: finish me\n")]);
    let out = run_cli_in(
        &["check", "--paths", "todo.py", "--format", "markdown"],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.starts_with("## git-agent-guard: ⛔ BLOCKED"));
    assert!(out.stdout.contains("### Findings by rule"));
    assert!(out.stdout.contains("| `todo.py` | A |"));
}

#[test]
fn output_file_is_plain_and_matches_stdout() {
    let tmp = Tmp::new("output");
    write_files(&tmp.path, &[("todo.py", b"# TODO: finish me\n")]);
    let out_file = tmp.path.join("report.txt");
    let out = run_cli_in(
        &[
            "check",
            "--paths",
            "todo.py",
            "--output",
            out_file.to_str().unwrap(),
        ],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    let content = fs::read_to_string(&out_file).unwrap();
    assert_eq!(content, out.stdout);
    assert!(!content.contains("\x1b["));
    assert!(content.contains("GAG301"));
    assert!(!out.stderr.contains("wrote"));
}

#[test]
fn output_json_file_matches_stdout() {
    let tmp = Tmp::new("output_json");
    write_files(&tmp.path, &[("todo.py", b"# TODO: finish me\n")]);
    let out_file = tmp.path.join("report.json");
    let out = run_cli_in(
        &[
            "check",
            "--paths",
            "todo.py",
            "--format",
            "json",
            "--output",
            out_file.to_str().unwrap(),
        ],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    let content = fs::read_to_string(&out_file).unwrap();
    assert_eq!(content, out.stdout);
    assert!(content.starts_with("{\n  \"tool\": \"git-agent-guard\""));
    assert!(content.ends_with("\n"));
}

#[test]
fn threshold_flags_pass_through() {
    let tmp = Tmp::new("threshold");
    let blob = vec![0u8; 600 * 1024];
    write_files(&tmp.path, &[("blob.bin", &blob)]);
    assert_eq!(
        run_cli_in(
            &[
                "check",
                "--paths",
                "blob.bin",
                "--fail-on",
                "high",
                "--quiet"
            ],
            &tmp.path
        )
        .code,
        1
    );
    assert_eq!(
        run_cli_in(
            &[
                "check",
                "--paths",
                "blob.bin",
                "--max-binary-kb",
                "1024",
                "--fail-on",
                "high",
                "--quiet"
            ],
            &tmp.path
        )
        .code,
        0
    );
}

#[test]
fn output_to_unwritable_path_exits_2() {
    let tmp = Tmp::new("output_bad");
    write_files(&tmp.path, &[("a.py", b"x = 1\n")]);
    let out_path = tmp.path.join("nope").join("out.txt");
    let out = run_cli_in(
        &[
            "check",
            "--paths",
            "a.py",
            "--output",
            out_path.to_str().unwrap(),
        ],
        &tmp.path,
    );
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("cannot write"));
    assert!(out.stderr.contains("[Errno 2] No such file or directory"));
}

// --------------------------------------------------------------------------- modes (git repos)

#[test]
fn check_staged_outside_repo_exits_2() {
    let tmp = Tmp::new("outside");
    let out = run_cli_in(&["check", "--staged"], &tmp.path);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("not inside a git working tree"));
}

#[test]
fn check_staged_in_repo_flags_added_line() {
    let tmp = Tmp::new("staged_repo");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    write_files(
        &repo,
        &[("src/app.py", b"x = 1\ny = 2\n# FIXME: added stub\n")],
    );
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--format", "json"], &repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"mode\": \"staged\""));
    assert!(out.stdout.contains("\"rule\": \"GAG301\""));
    assert!(out.stdout.contains("\"line\": 3"));
}

#[test]
fn check_default_mode_is_staged() {
    let tmp = Tmp::new("default_staged");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    write_files(&repo, &[("src/new.py", b"# TODO: later\n")]);
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--quiet"], &repo);
    assert_eq!(out.code, 1);
}

#[test]
fn check_staged_clean_repo_exits_0() {
    let tmp = Tmp::new("staged_clean");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    let out = run_cli_in(&["check", "--staged", "--no-color"], &repo);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("No changes to check."));
}

#[test]
fn check_staged_ignores_preexisting_markers_and_secrets() {
    let tmp = Tmp::new("preexisting");
    let baseline = format!(
        "# TODO: legacy note that predates the agent\nOLD_KEY = \"{}\"\n    breakpoint()\nvalue = 1\n",
        FAKE_OPENAI
    );
    let repo = make_repo(&tmp, &[("src/legacy.py", &baseline)]);
    write_files(
        &repo,
        &[(
            "src/legacy.py",
            format!("{}value = 2\n", baseline).as_bytes(),
        )],
    );
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--no-color"], &repo);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("1 line(s) added"));
}

#[test]
fn check_staged_large_deletion_is_flagged() {
    let tmp = Tmp::new("big_deletion");
    let baseline: String = (0..100).map(|i| format!("row_{} = {}\n", i, i)).collect();
    let repo = make_repo(&tmp, &[("data/table.py", &baseline)]);
    write_files(&repo, &[("data/table.py", b"row_0 = 0\nrow_1 = 1\n")]);
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--no-color"], &repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("GAG203"));
    assert!(out.stdout.contains("deletes 98 of 100 lines (98%)"));
}

#[test]
fn check_staged_whole_file_deletion_is_flagged() {
    let tmp = Tmp::new("whole_delete");
    let baseline: String = (0..120).map(|i| format!("line {}\n", i)).collect();
    let repo = make_repo(&tmp, &[("docs/notes.txt", &baseline)]);
    assert_eq!(git(&repo, &["rm", "-q", "docs/notes.txt"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--no-color"], &repo);
    assert_eq!(out.code, 1);
    assert!(out
        .stdout
        .contains("deletes the whole file (120 lines, 100% of it)"));
    assert!(out.stdout.contains("120 line(s) deleted"));
}

#[test]
fn check_staged_small_deletion_is_not_flagged() {
    let tmp = Tmp::new("small_delete");
    let baseline: String = (0..100).map(|i| format!("row_{} = {}\n", i, i)).collect();
    let repo = make_repo(&tmp, &[("data/table.py", &baseline)]);
    let smaller: String = (0..95).map(|i| format!("row_{} = {}\n", i, i)).collect();
    write_files(&repo, &[("data/table.py", smaller.as_bytes())]);
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--no-color"], &repo);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("5 line(s) deleted"));
    assert!(!out.stdout.contains("GAG203"));
}

#[test]
fn check_staged_large_binary_is_flagged() {
    let tmp = Tmp::new("staged_binary");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    let mut blob = vec![0u8; 1 + 600 * 1024];
    for byte in blob.iter_mut().skip(1) {
        *byte = b'x';
    }
    write_files(&repo, &[("models/blob.bin", &blob)]);
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--format", "json"], &repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"rule\": \"GAG201\""));
    assert!(out.stdout.contains("models/blob.bin"));
}

#[test]
fn check_staged_sensitive_and_credential_files() {
    let tmp = Tmp::new("staged_sensitive");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    let env_content = format!("OPENAI_API_KEY={}\n", FAKE_OPENAI);
    let settings = format!("API_TOKEN = \"{}\"\n", FAKE_OPENAI);
    write_files(
        &repo,
        &[
            (".env", env_content.as_bytes()),
            (
                "deploy/server.pem",
                b"-----BEGIN PRIVATE KEY-----\nPLACEHOLDER\n-----END PRIVATE KEY-----\n",
            ),
            (
                "deploy/id_rsa",
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nPLACEHOLDER\n-----END OPENSSH PRIVATE KEY-----\n",
            ),
            ("src/settings.py", settings.as_bytes()),
        ],
    );
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--format", "json"], &repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"path\": \".env\""));
    assert!(out.stdout.contains("deploy/id_rsa"));
    assert!(out.stdout.contains("deploy/server.pem"));
    assert!(out.stdout.contains("src/settings.py"));
    assert!(!out.stdout.contains(FAKE_OPENAI));
    // the sensitive contents are never scanned/echoed: no GAG102 finding for .env
    let json_start = out.stdout.find("\"findings\"").unwrap();
    let findings_text = &out.stdout[json_start..];
    assert!(!findings_text.contains("\"path\": \".env\",\n      \"line\": 1"));
}

#[test]
fn check_staged_pure_rename_does_not_refire() {
    let tmp = Tmp::new("rename");
    let content = "# TODO: legacy marker\n    breakpoint()\nx = 1\n".repeat(5);
    let repo = make_repo(&tmp, &[("src/moved.py", &content)]);
    assert_eq!(
        git(&repo, &["mv", "src/moved.py", "src/renamed.py"]).code,
        0
    );
    let out = run_cli_in(&["check", "--staged", "--no-color"], &repo);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("0 line(s) deleted"));
}

#[test]
fn check_staged_rename_with_edit_flags_only_new_lines() {
    let tmp = Tmp::new("rename_edit");
    let repo = make_repo(&tmp, &[("src/moved.py", "line one\nline two\n")]);
    assert_eq!(
        git(&repo, &["mv", "src/moved.py", "src/renamed.py"]).code,
        0
    );
    write_files(
        &repo,
        &[(
            "src/renamed.py",
            b"line one\nline two\n# TODO: new line after rename\n",
        )],
    );
    assert_eq!(git(&repo, &["add", "-A"]).code, 0);
    let out = run_cli_in(&["check", "--staged", "--format", "json"], &repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"rule\": \"GAG301\""));
    assert!(out.stdout.contains("\"line\": 3"));
}

#[test]
fn check_diff_mode_flags_only_the_new_commit() {
    let tmp = Tmp::new("diff_mode");
    let repo = make_repo(&tmp, &[("src/app.py", "# TODO: baseline note\nx = 1\n")]);
    write_files(
        &repo,
        &[(
            "src/app.py",
            b"# TODO: baseline note\nx = 1\ny = 2\n# TODO: added in second commit\n",
        )],
    );
    commit_all(&repo, "second commit");
    let out = run_cli_in(&["check", "--diff", "HEAD~1", "--format", "json"], &repo);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"mode\": \"diff\""));
    assert!(out.stdout.contains("\"ref\": \"HEAD~1\""));
    assert!(out.stdout.contains("\"line\": 4"));
    assert!(!out.stdout.contains("\"line\": 1"));
}

#[test]
fn check_diff_mode_supports_three_dot_range() {
    let tmp = Tmp::new("diff_range");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    assert_eq!(git(&repo, &["checkout", "-q", "-b", "feature"]).code, 0);
    write_files(&repo, &[("src/app.py", b"x = 1\n# TODO: feature work\n")]);
    commit_all(&repo, "feature");
    let out = run_cli_in(&["check", "--diff", "main...feature", "--quiet"], &repo);
    assert_eq!(out.code, 1);
    let clean = run_cli_in(
        &[
            "check",
            "--diff",
            "main...feature",
            "--fail-on",
            "high",
            "--quiet",
        ],
        &repo,
    );
    assert_eq!(clean.code, 0);
}

#[test]
fn check_diff_bad_ref_and_option_like_ref() {
    let tmp = Tmp::new("diff_bad");
    let repo = make_repo(&tmp, &[("src/app.py", "x = 1\n")]);
    let out = run_cli_in(&["check", "--diff", "no-such-ref"], &repo);
    assert_eq!(out.code, 2);
    assert!(!out.stderr.is_empty());
    // `--diff -5` passes the argparse negative-number check and reaches collect_diff
    let out = run_cli_in(&["check", "--diff", "-5"], &repo);
    assert_eq!(out.code, 2);
    assert!(out
        .stderr
        .contains("--diff expects a git ref, not an option: '-5'"));
}

#[test]
fn paths_mode_scans_every_line_and_skips_deletions() {
    let tmp = Tmp::new("paths_mode");
    let app = format!("# TODO: legacy\nAPI_KEY = \"{}\"\n", FAKE_OPENAI);
    let env_content = format!("OPENAI_API_KEY={}\n", FAKE_OPENAI);
    write_files(
        &tmp.path,
        &[
            ("src/app.py", app.as_bytes()),
            (".env", env_content.as_bytes()),
            ("src/clean.py", b"value = 1\n"),
        ],
    );
    let out = run_cli_in(
        &["check", "--paths", "src", ".env", "--format", "json"],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"mode\": \"paths\""));
    assert!(out.stdout.contains("\"rule\": \"GAG101\""));
    assert!(out.stdout.contains("\"rule\": \"GAG102\""));
    assert!(out.stdout.contains("\"rule\": \"GAG301\""));
    assert!(out.stdout.contains("\"added_lines\": 4"));
}

#[test]
fn paths_mode_detects_large_binary_and_text() {
    let tmp = Tmp::new("paths_large");
    let bin_blob = vec![0u8; 600 * 1024];
    let big_text = vec![b'x'; 1100 * 1024];
    write_files(
        &tmp.path,
        &[("blob.bin", &bin_blob), ("big.txt", &big_text)],
    );
    let out = run_cli_in(&["check", "--paths", ".", "--format", "json"], &tmp.path);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"rule\": \"GAG201\""));
    assert!(out.stdout.contains("\"rule\": \"GAG202\""));
}

#[test]
fn paths_directory_skips_git_directory() {
    let tmp = Tmp::new("paths_git");
    write_files(
        &tmp.path,
        &[("proj/.git/config", b"x"), ("proj/a.py", b"print('hi')\n")],
    );
    let out = run_cli_in(&["check", "--paths", "proj", "--format", "json"], &tmp.path);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("\"path\": \"proj/a.py\""));
    assert!(!out.stdout.contains(".git/config"));
    assert!(out.stdout.contains("\"files\": 1"));
}

#[test]
fn paths_single_file_and_absolute_path() {
    let tmp = Tmp::new("paths_abs");
    write_files(&tmp.path, &[("note.txt", b"hello\n# TODO: fix\n")]);
    let abs = tmp.path.join("note.txt");
    let out = run_cli_in(
        &[
            "check",
            "--paths",
            abs.to_str().unwrap(),
            "--format",
            "json",
        ],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("\"path\": \"note.txt\""));
    // outside cwd: the given absolute path is kept
    let other = Tmp::new("paths_abs_outside");
    let out = run_cli_in(
        &[
            "check",
            "--paths",
            abs.to_str().unwrap(),
            "--format",
            "json",
        ],
        &other.path,
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains(abs.to_str().unwrap()));
}

// --------------------------------------------------------------------------- install-hook CLI

#[test]
fn cli_install_hook_prints_script_and_guidance() {
    let out = run_cli(&["install-hook"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.starts_with("#!/usr/bin/env sh\n"));
    assert!(out.stdout.contains("(v0.2.0)"));
    assert!(out.stdout.ends_with("exit 1\n"));
    assert!(out.stderr.contains("install-hook --install"));
    assert!(out.stderr.contains("never overwrites"));
    assert!(out
        .stderr
        .starts_with("git-agent-guard install-hook — pre-commit hook script (written to stdout)"));
}

#[test]
fn cli_install_hook_with_hooks_dir() {
    let tmp = Tmp::new("install_hook");
    let hooks_dir = tmp.path.join("my-hooks");
    let hooks_str = hooks_dir.to_str().unwrap();
    let out = run_cli_in(
        &["install-hook", "--install", "--hooks-dir", hooks_str],
        &tmp.path,
    );
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("installed pre-commit hook"));
    assert!(hooks_dir.join("pre-commit").is_file());
    let out = run_cli_in(
        &["install-hook", "--install", "--hooks-dir", hooks_str],
        &tmp.path,
    );
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("already installed"));
}

#[test]
fn cli_install_hook_conflict_exits_1() {
    let tmp = Tmp::new("install_conflict");
    let hooks_dir = tmp.path.join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::write(hooks_dir.join("pre-commit"), "#!/bin/sh\necho custom\n").unwrap();
    let out = run_cli_in(
        &[
            "install-hook",
            "--install",
            "--hooks-dir",
            hooks_dir.to_str().unwrap(),
        ],
        &tmp.path,
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.is_empty());
    assert!(out.stderr.contains("refusing to overwrite"));
    assert_eq!(
        fs::read_to_string(hooks_dir.join("pre-commit")).unwrap(),
        "#!/bin/sh\necho custom\n"
    );
}

#[test]
fn cli_install_hook_in_repo_uses_git_hooks_dir() {
    let tmp = Tmp::new("install_repo");
    let repo = make_repo(&tmp, &[]);
    let out = run_cli_in(&["install-hook", "--install"], &repo);
    assert_eq!(out.code, 0);
    let hook = repo.join(".git/hooks/pre-commit");
    assert!(hook.is_file());
    let mode = fs::metadata(&hook).unwrap().permissions().mode();
    assert!(mode & 0o100 != 0);
    assert!(out.stdout.contains(".git/hooks/pre-commit"));
}

#[test]
fn cli_install_hook_outside_repo_exits_2() {
    let tmp = Tmp::new("install_outside");
    let out = run_cli_in(&["install-hook", "--install"], &tmp.path);
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("git-agent-guard: error:"));
}

// --------------------------------------------------------------------------- rules command

#[test]
fn rules_command_text() {
    let out = run_cli(&["rules"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("GAG101"));
    assert!(out.stdout.contains("10 rules"));
    assert!(out
        .stdout
        .contains("Each hit prints a fix hint; silence a rule with --ignore-rule <ID>."));
}

#[test]
fn rules_command_json() {
    let out = run_cli(&["rules", "--format", "json"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("\"tool\": \"git-agent-guard\""));
    assert_eq!(out.stdout.matches("\"id\": \"GAG").count(), 10);
    assert!(out.stdout.contains("\"why\""));
    assert!(out.stdout.contains("\"fix\""));
}

#[test]
fn rules_command_markdown_and_severity() {
    let out = run_cli(&["rules", "--format", "markdown", "--severity", "high"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.starts_with("## git-agent-guard rules (4)"));
    assert!(out.stdout.contains("GAG101"));
    assert!(!out.stdout.contains("GAG301"));
}

#[test]
fn rules_markdown_all() {
    let out = run_cli(&["rules", "--format", "markdown"]);
    assert_eq!(out.code, 0);
    assert!(out.stdout.starts_with("## git-agent-guard rules (10)"));
    assert_eq!(out.stdout.matches("\n| `GAG").count(), 10);
}
