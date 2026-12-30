//! Example regeneration test: runs examples/run_demo.sh in an isolated copy of
//! examples/ with the freshly built binary and checks the committed examples.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.file_type().is_symlink() {
            let link = fs::read_link(&path).unwrap();
            std::os::unix::fs::symlink(link, &target).unwrap();
        } else if meta.is_dir() {
            copy_dir(&path, &target);
        } else {
            fs::copy(&path, &target).unwrap();
        }
    }
}

#[test]
fn committed_examples_are_well_formed() {
    let root = repo_root();
    let report = fs::read_to_string(root.join("examples/report.txt")).unwrap();
    assert!(report.starts_with("git-agent-guard 0.2.0 · mode: staged · 10 file(s) changed"));
    assert!(report
        .contains("Summary: 23 finding(s) — 11 high, 8 medium, 4 low · fail-on: medium → BLOCKED"));
    assert!(report.contains("Result: BLOCKED — 19 finding(s) at or above 'medium' (exit 1)"));
    assert!(report.contains("sk-e…0000"));
    assert!(!report.contains("NOT-REAL"));

    let markdown = fs::read_to_string(root.join("examples/report.md")).unwrap();
    assert!(markdown.starts_with("## git-agent-guard: ⛔ BLOCKED (23 finding(s))"));
    assert!(markdown.contains("### Changed files"));
    assert!(!markdown.contains("NOT-REAL"));

    let json = fs::read_to_string(root.join("examples/report.json")).unwrap();
    assert!(json.starts_with("{\n  \"tool\": \"git-agent-guard\",\n  \"version\": \"0.2.0\""));
    assert!(json.contains("\"findings\": 23"));
    assert!(!json.contains("NOT-REAL"));

    let pass = fs::read_to_string(root.join("examples/pass_report.txt")).unwrap();
    assert!(pass.contains("Summary: no findings · fail-on: medium → PASS"));
    assert!(pass.contains("Result: PASS — 0 finding(s) at or above 'medium' (exit 0)"));

    let hook = fs::read_to_string(root.join("examples/pre-commit.sample")).unwrap();
    assert!(hook.starts_with("#!/usr/bin/env sh\n# git-agent-guard pre-commit hook (v0.2.0)\n"));
    assert!(hook.ends_with("exit 1\n"));
}

#[test]
fn demo_script_regenerates_examples_with_binary() {
    let tmp = std::env::temp_dir().join(format!("gag_examples_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let dst = tmp.join("examples");
    copy_dir(&repo_root().join("examples"), &dst);
    for name in [
        "report.txt",
        "report.md",
        "report.json",
        "pass_report.txt",
        "pre-commit.sample",
    ] {
        let _ = fs::remove_file(dst.join(name));
    }
    let out = Command::new("bash")
        .arg(dst.join("run_demo.sh"))
        .current_dir(&tmp)
        .env("GIT_AGENT_GUARD", env!("CARGO_BIN_EXE_git-agent-guard"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "run_demo.sh failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for name in [
        "report.txt",
        "report.md",
        "report.json",
        "pass_report.txt",
        "pre-commit.sample",
    ] {
        let fresh = fs::read_to_string(dst.join(name)).unwrap();
        let committed = fs::read_to_string(repo_root().join("examples").join(name)).unwrap();
        assert_eq!(
            fresh, committed,
            "{name} is stale — rerun examples/run_demo.sh"
        );
    }
    let _ = fs::remove_dir_all(&tmp);
}
