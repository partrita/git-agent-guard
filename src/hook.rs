//! The pre-commit hook script and a never-overwrite installer.

use std::fs;
use std::path::Path;

use crate::pytext::os_error_str;
use crate::VERSION;

pub const HOOK_FILENAME: &str = "pre-commit";

pub const GUIDANCE: &str = r#"git-agent-guard install-hook — pre-commit hook script (written to stdout)

Install it with one of:
  git-agent-guard install-hook --install
  git-agent-guard install-hook > "$(git rev-parse --git-path hooks)/pre-commit" && chmod +x "$(git rev-parse --git-path hooks)/pre-commit"

`--install` never overwrites an existing hook file: when pre-commit already exists and
differs, it stops with exit 1 and leaves the file untouched.
"#;

/// Return the POSIX sh pre-commit hook.
pub fn hook_script(version: &str) -> String {
    format!(
        r#"#!/usr/bin/env sh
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
"#
    )
}

pub fn default_hook_script() -> String {
    hook_script(VERSION)
}

fn target_string(hooks_dir: &str) -> String {
    let dir = hooks_dir.trim_end_matches('/');
    if dir.is_empty() {
        format!("/{}", HOOK_FILENAME)
    } else {
        format!("{}/{}", dir, HOOK_FILENAME)
    }
}

/// Write `pre-commit` into `hooks_dir` without ever overwriting an existing file.
///
/// Returns `(exit_code, message)`: 0 when installed or already up to date,
/// 1 when an existing hook differs (left untouched).
pub fn install_hook(hooks_dir: &str) -> (i32, String) {
    let script = default_hook_script();
    let target_str = target_string(hooks_dir);
    let target = Path::new(&target_str);

    if target.exists() || fs::symlink_metadata(target).is_ok() {
        let existing = match fs::read(target) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(err) => {
                return (
                    1,
                    format!(
                        "cannot read existing hook {}: {}",
                        target_str,
                        os_error_str(&err, Some(&target_str))
                    ),
                );
            }
        };
        if existing == script {
            return (
                0,
                format!(
                    "pre-commit hook already installed at {} (up to date)",
                    target_str
                ),
            );
        }
        return (
            1,
            format!(
                "refusing to overwrite existing hook {}: git-agent-guard never force-overwrites hooks. Review or back up the file, remove it yourself, then re-run `git-agent-guard install-hook --install`.",
                target_str
            ),
        );
    }

    if let Err(err) = fs::create_dir_all(hooks_dir) {
        return (
            1,
            format!(
                "cannot write hook {}: {}",
                target_str,
                os_error_str(&err, Some(&target_str))
            ),
        );
    }
    if let Err(err) = fs::write(target, script.as_bytes()) {
        return (
            1,
            format!(
                "cannot write hook {}: {}",
                target_str,
                os_error_str(&err, Some(&target_str))
            ),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o755));
    }
    (0, format!("installed pre-commit hook at {}", target_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "gag_hook_test_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn hook_script_contents() {
        let script = default_hook_script();
        assert!(script.starts_with("#!/usr/bin/env sh\n"));
        assert!(script.contains(&format!("(v{})", VERSION)));
        assert!(script.contains("git-agent-guard check --staged"));
        assert!(script.contains("uvx --from git+https://github.com/partrita/git-agent-guard"));
        assert!(script.contains("python3 -m git_agent_guard"));
        assert!(script.ends_with("exit 1\n"));
        assert!(!script.contains('\r'));
    }

    #[test]
    fn hook_script_has_no_absolute_paths() {
        let script = default_hook_script();
        assert!(!script.contains("/workspace"));
        assert!(!script.contains("/home/"));
    }

    #[test]
    fn install_hook_creates_executable_file() {
        let dir = temp_dir("create");
        let hooks = dir.join("hooks");
        let (code, message) = install_hook(&hooks.to_string_lossy());
        assert_eq!(code, 0);
        let target = hooks.join("pre-commit");
        assert!(target.is_file());
        assert_eq!(fs::read_to_string(&target).unwrap(), default_hook_script());
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        assert!(mode & 0o100 != 0);
        assert!(message.contains("installed pre-commit hook"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_hook_is_idempotent() {
        let dir = temp_dir("idem");
        let hooks = dir.join("hooks");
        let hooks_str = hooks.to_string_lossy().into_owned();
        assert_eq!(install_hook(&hooks_str).0, 0);
        let (code, message) = install_hook(&hooks_str);
        assert_eq!(code, 0);
        assert!(message.contains("already installed"));
        assert_eq!(
            fs::read_to_string(hooks.join("pre-commit")).unwrap(),
            default_hook_script()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_hook_refuses_to_overwrite_foreign_hook() {
        let dir = temp_dir("foreign");
        let hooks = dir.join("hooks");
        fs::create_dir_all(&hooks).unwrap();
        let target = hooks.join("pre-commit");
        let original = "#!/bin/sh\necho my own hook\n";
        fs::write(&target, original).unwrap();
        let (code, message) = install_hook(&hooks.to_string_lossy());
        assert_eq!(code, 1);
        assert!(message.contains("refusing to overwrite"));
        assert_eq!(fs::read_to_string(&target).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_hook_refuses_to_overwrite_modified_guard_hook() {
        let dir = temp_dir("modified");
        let hooks = dir.join("hooks");
        let hooks_str = hooks.to_string_lossy().into_owned();
        assert_eq!(install_hook(&hooks_str).0, 0);
        let target = hooks.join("pre-commit");
        fs::write(&target, format!("{}# local tweak\n", default_hook_script())).unwrap();
        let (code, message) = install_hook(&hooks_str);
        assert_eq!(code, 1);
        assert!(message.contains("refusing to overwrite"));
        assert!(fs::read_to_string(&target)
            .unwrap()
            .ends_with("# local tweak\n"));
        let _ = fs::remove_dir_all(&dir);
    }
}
