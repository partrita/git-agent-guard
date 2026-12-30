//! Command-line interface for git-agent-guard (argparse-compatible behaviour:
//! same options, help texts, error messages and exit codes as v0.1.0).
//! Deliberate difference: long options must be spelled out in full (argparse's
//! unambiguous-prefix abbreviation is not supported).

use std::io::{IsTerminal, Write};
use std::path::Path;

use crate::gitio::{
    collect_diff, collect_paths, collect_staged, git_path, old_line_count, GuardError,
};
use crate::helptext::{
    CHECK_HELP, CHECK_USAGE, HOOK_HELP, HOOK_USAGE, RULES_HELP, RULES_USAGE, TOP_HELP, TOP_USAGE,
    VERSION_HELP, VERSION_USAGE,
};
use crate::hook::{default_hook_script, install_hook, GUIDANCE};
use crate::pytext::{os_error_str, py_repr_str};
use crate::render::{
    render_json, render_markdown, render_rules_json, render_rules_markdown, render_rules_text,
    render_text, select_rules,
};
use crate::rules::{rule_by_id, RULES};
use crate::scanning::{build_report, GuardConfig};
use crate::VERSION;

pub const EXIT_OK: i32 = 0;
pub const EXIT_BLOCKED: i32 = 1;
pub const EXIT_ERROR: i32 = 2;

const TOP_PROG: &str = "git-agent-guard";
const CHECK_PROG: &str = "git-agent-guard check";
const HOOK_PROG: &str = "git-agent-guard install-hook";
const RULES_PROG: &str = "git-agent-guard rules";

const CHECK_FORMATS: [&str; 3] = ["text", "json", "markdown"];
const FAIL_ON: [&str; 3] = ["high", "medium", "low"];

struct CliError {
    usage: &'static str,
    prog: &'static str,
    msg: String,
}

fn write_stdout(text: &str) {
    let mut out = std::io::stdout();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

fn write_stderr(text: &str) {
    let mut err = std::io::stderr();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

fn emit_error(err: &CliError) -> i32 {
    write_stderr(&format!("{}{}: error: {}\n", err.usage, err.prog, err.msg));
    EXIT_ERROR
}

fn is_negative_number(tok: &str) -> bool {
    let Some(body) = tok.strip_prefix('-') else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    if body.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some((int_part, frac)) = body.split_once('.') {
        return !int_part.is_empty()
            && int_part.bytes().all(|b| b.is_ascii_digit())
            && !frac.is_empty()
            && frac.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn looks_like_option(tok: &str) -> bool {
    tok.starts_with('-') && tok != "-" && !is_negative_number(tok)
}

fn split_inline(tok: &str) -> (&str, Option<&str>) {
    if tok.starts_with("--") {
        if let Some((name, value)) = tok.split_once('=') {
            return (name, Some(value));
        }
    }
    (tok, None)
}

fn option_value(
    argv: &[String],
    i: &mut usize,
    display: &str,
    inline: Option<&str>,
    usage: &'static str,
    prog: &'static str,
) -> Result<String, CliError> {
    if let Some(value) = inline {
        *i += 1;
        return Ok(value.to_string());
    }
    if let Some(next) = argv.get(*i + 1) {
        if !looks_like_option(next) {
            *i += 2;
            return Ok(next.clone());
        }
    }
    Err(CliError {
        usage,
        prog,
        msg: format!("argument {}: expected one argument", display),
    })
}

fn parse_choice(
    value: &str,
    choices: &[&str],
    display: &str,
    usage: &'static str,
    prog: &'static str,
) -> Result<String, CliError> {
    if choices.contains(&value) {
        Ok(value.to_string())
    } else {
        Err(CliError {
            usage,
            prog,
            msg: format!(
                "argument {}: invalid choice: {} (choose from {})",
                display,
                py_repr_str(value),
                choices.join(", ")
            ),
        })
    }
}

fn parse_py_int(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__") {
        return None;
    }
    let cleaned: String = body.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let magnitude: i64 = cleaned.parse().ok()?;
    Some(if negative { -magnitude } else { magnitude })
}

fn parse_py_float(value: &str) -> Option<f64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(v) = text.parse::<f64>() {
        return Some(v);
    }
    if text.contains('_') {
        let cleaned: String = text.chars().filter(|&c| c != '_').collect();
        if let Ok(v) = cleaned.parse::<f64>() {
            return Some(v);
        }
    }
    None
}

fn parse_int_arg(
    value: &str,
    display: &str,
    usage: &'static str,
    prog: &'static str,
) -> Result<i64, CliError> {
    parse_py_int(value).ok_or_else(|| CliError {
        usage,
        prog,
        msg: format!(
            "argument {}: invalid int value: {}",
            display,
            py_repr_str(value)
        ),
    })
}

fn parse_float_arg(
    value: &str,
    display: &str,
    usage: &'static str,
    prog: &'static str,
) -> Result<f64, CliError> {
    parse_py_float(value).ok_or_else(|| CliError {
        usage,
        prog,
        msg: format!(
            "argument {}: invalid float value: {}",
            display,
            py_repr_str(value)
        ),
    })
}

// --------------------------------------------------------------------------- option structs

struct CheckOpts {
    diff: Option<String>,
    paths: Option<Vec<String>>,
    format: String,
    fail_on: String,
    output: Option<String>,
    quiet: bool,
    no_color: bool,
    ignore_rule: Vec<String>,
    max_binary_kb: i64,
    max_text_kb: i64,
    max_deleted_lines: i64,
    max_deletion_ratio: f64,
    min_deletions_for_ratio: i64,
    max_total_deleted: i64,
}

impl Default for CheckOpts {
    fn default() -> Self {
        CheckOpts {
            diff: None,
            paths: None,
            format: "text".to_string(),
            fail_on: "medium".to_string(),
            output: None,
            quiet: false,
            no_color: false,
            ignore_rule: Vec::new(),
            max_binary_kb: 512,
            max_text_kb: 1024,
            max_deleted_lines: 200,
            max_deletion_ratio: 0.5,
            min_deletions_for_ratio: 50,
            max_total_deleted: 400,
        }
    }
}

struct HookOpts {
    install: bool,
    hooks_dir: Option<String>,
}

struct RulesOpts {
    format: String,
    severity: Option<String>,
}

enum Action {
    Help(&'static str),
    Check(CheckOpts),
    InstallHook(HookOpts),
    Rules(RulesOpts),
    Version,
}

// --------------------------------------------------------------------------- sub parsers

fn claim_group(
    group_used: &mut Option<&'static str>,
    name: &'static str,
    usage: &'static str,
    prog: &'static str,
) -> Result<(), CliError> {
    match *group_used {
        Some(previous) if previous != name => Err(CliError {
            usage,
            prog,
            msg: format!("argument {}: not allowed with argument {}", name, previous),
        }),
        _ => {
            *group_used = Some(name);
            Ok(())
        }
    }
}

fn parse_check(argv: &[String], extras: &mut Vec<String>) -> Result<Action, CliError> {
    const PROG: &str = CHECK_PROG;
    const USAGE: &str = CHECK_USAGE;
    let mut opts = CheckOpts::default();
    let mut group_used: Option<&'static str> = None;
    let mut i = 0usize;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "-h" || tok == "--help" {
            return Ok(Action::Help(CHECK_HELP));
        }
        if tok == "--" {
            extras.push("--".to_string());
            extras.extend(argv[i + 1..].iter().cloned());
            break;
        }
        let (name, inline) = split_inline(tok);
        match name {
            "--staged" => {
                claim_group(&mut group_used, "--staged", USAGE, PROG)?;
                if let Some(value) = inline {
                    return Err(CliError {
                        usage: USAGE,
                        prog: PROG,
                        msg: format!(
                            "argument --staged: ignored explicit argument {}",
                            py_repr_str(value)
                        ),
                    });
                }
                i += 1;
            }
            "--diff" => {
                claim_group(&mut group_used, "--diff", USAGE, PROG)?;
                let value = option_value(argv, &mut i, "--diff", inline, USAGE, PROG)?;
                opts.diff = Some(value);
            }
            "--paths" => {
                claim_group(&mut group_used, "--paths", USAGE, PROG)?;
                let mut values: Vec<String> = Vec::new();
                if let Some(value) = inline {
                    values.push(value.to_string());
                    i += 1;
                } else {
                    let mut j = i + 1;
                    while j < argv.len() && !looks_like_option(&argv[j]) {
                        values.push(argv[j].clone());
                        j += 1;
                    }
                    i = j;
                }
                if values.is_empty() {
                    return Err(CliError {
                        usage: USAGE,
                        prog: PROG,
                        msg: "argument --paths: expected at least one argument".to_string(),
                    });
                }
                opts.paths = Some(values);
            }
            "--format" => {
                let value = option_value(argv, &mut i, "--format", inline, USAGE, PROG)?;
                opts.format = parse_choice(&value, &CHECK_FORMATS, "--format", USAGE, PROG)?;
            }
            "--fail-on" => {
                let value = option_value(argv, &mut i, "--fail-on", inline, USAGE, PROG)?;
                opts.fail_on = parse_choice(&value, &FAIL_ON, "--fail-on", USAGE, PROG)?;
            }
            "--output" => {
                let value = option_value(argv, &mut i, "--output", inline, USAGE, PROG)?;
                opts.output = Some(value);
            }
            "--quiet" => {
                opts.quiet = true;
                i += 1;
            }
            "--no-color" => {
                opts.no_color = true;
                i += 1;
            }
            "--ignore-rule" => {
                let value = option_value(argv, &mut i, "--ignore-rule", inline, USAGE, PROG)?;
                opts.ignore_rule.push(value);
            }
            "--max-binary-kb" => {
                let value = option_value(argv, &mut i, "--max-binary-kb", inline, USAGE, PROG)?;
                opts.max_binary_kb = parse_int_arg(&value, "--max-binary-kb", USAGE, PROG)?;
            }
            "--max-text-kb" => {
                let value = option_value(argv, &mut i, "--max-text-kb", inline, USAGE, PROG)?;
                opts.max_text_kb = parse_int_arg(&value, "--max-text-kb", USAGE, PROG)?;
            }
            "--max-deleted-lines" => {
                let value = option_value(argv, &mut i, "--max-deleted-lines", inline, USAGE, PROG)?;
                opts.max_deleted_lines = parse_int_arg(&value, "--max-deleted-lines", USAGE, PROG)?;
            }
            "--max-deletion-ratio" => {
                let value =
                    option_value(argv, &mut i, "--max-deletion-ratio", inline, USAGE, PROG)?;
                opts.max_deletion_ratio =
                    parse_float_arg(&value, "--max-deletion-ratio", USAGE, PROG)?;
            }
            "--min-deletions-for-ratio" => {
                let value = option_value(
                    argv,
                    &mut i,
                    "--min-deletions-for-ratio",
                    inline,
                    USAGE,
                    PROG,
                )?;
                opts.min_deletions_for_ratio =
                    parse_int_arg(&value, "--min-deletions-for-ratio", USAGE, PROG)?;
            }
            "--max-total-deleted" => {
                let value = option_value(argv, &mut i, "--max-total-deleted", inline, USAGE, PROG)?;
                opts.max_total_deleted = parse_int_arg(&value, "--max-total-deleted", USAGE, PROG)?;
            }
            _ => {
                extras.push(tok.clone());
                i += 1;
            }
        }
    }
    Ok(Action::Check(opts))
}

fn parse_hook(argv: &[String], extras: &mut Vec<String>) -> Result<Action, CliError> {
    const PROG: &str = HOOK_PROG;
    const USAGE: &str = HOOK_USAGE;
    let mut opts = HookOpts {
        install: false,
        hooks_dir: None,
    };
    let mut i = 0usize;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "-h" || tok == "--help" {
            return Ok(Action::Help(HOOK_HELP));
        }
        if tok == "--" {
            extras.push("--".to_string());
            extras.extend(argv[i + 1..].iter().cloned());
            break;
        }
        let (name, inline) = split_inline(tok);
        match name {
            "--install" => {
                opts.install = true;
                i += 1;
            }
            "--hooks-dir" => {
                let value = option_value(argv, &mut i, "--hooks-dir", inline, USAGE, PROG)?;
                opts.hooks_dir = Some(value);
            }
            _ => {
                extras.push(tok.clone());
                i += 1;
            }
        }
    }
    Ok(Action::InstallHook(opts))
}

fn parse_rules(argv: &[String], extras: &mut Vec<String>) -> Result<Action, CliError> {
    const PROG: &str = RULES_PROG;
    const USAGE: &str = RULES_USAGE;
    let mut opts = RulesOpts {
        format: "text".to_string(),
        severity: None,
    };
    let mut i = 0usize;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "-h" || tok == "--help" {
            return Ok(Action::Help(RULES_HELP));
        }
        if tok == "--" {
            extras.push("--".to_string());
            extras.extend(argv[i + 1..].iter().cloned());
            break;
        }
        let (name, inline) = split_inline(tok);
        match name {
            "--format" => {
                let value = option_value(argv, &mut i, "--format", inline, USAGE, PROG)?;
                opts.format = parse_choice(&value, &CHECK_FORMATS, "--format", USAGE, PROG)?;
            }
            "--severity" => {
                let value = option_value(argv, &mut i, "--severity", inline, USAGE, PROG)?;
                opts.severity = Some(parse_choice(&value, &FAIL_ON, "--severity", USAGE, PROG)?);
            }
            _ => {
                extras.push(tok.clone());
                i += 1;
            }
        }
    }
    Ok(Action::Rules(opts))
}

fn parse_version(argv: &[String], extras: &mut Vec<String>) -> Result<Action, CliError> {
    let mut i = 0usize;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "-h" || tok == "--help" {
            return Ok(Action::Help(VERSION_HELP));
        }
        if tok == "--" {
            extras.push("--".to_string());
            extras.extend(argv[i + 1..].iter().cloned());
            break;
        }
        extras.push(tok.clone());
        i += 1;
    }
    let _ = VERSION_USAGE;
    Ok(Action::Version)
}

// --------------------------------------------------------------------------- commands

fn stdout_supports_color() -> bool {
    if let Ok(no_color) = std::env::var("NO_COLOR") {
        if !no_color.is_empty() {
            return false;
        }
    }
    if std::env::var("TERM").unwrap_or_default() == "dumb" {
        return false;
    }
    std::io::stdout().is_terminal()
}

fn cmd_rules(opts: &RulesOpts) -> i32 {
    let rules = select_rules(opts.severity.as_deref());
    let text = match opts.format.as_str() {
        "json" => render_rules_json(&rules),
        "markdown" => render_rules_markdown(&rules),
        _ => render_rules_text(&rules),
    };
    write_stdout(&text);
    EXIT_OK
}

fn cmd_install_hook(cwd: &Path, opts: &HookOpts) -> i32 {
    if opts.install {
        let hooks_dir = match opts.hooks_dir.as_deref().filter(|s| !s.is_empty()) {
            Some(dir) => dir.to_string(),
            None => match git_path(cwd, "hooks") {
                Ok(path) => path,
                Err(err) => {
                    write_stderr(&format!("git-agent-guard: error: {}\n", err));
                    return EXIT_ERROR;
                }
            },
        };
        let (code, message) = install_hook(&hooks_dir);
        if code == 0 {
            write_stdout(&format!("{}\n", message));
        } else {
            write_stderr(&format!("{}\n", message));
        }
        return code;
    }
    write_stderr(GUIDANCE);
    write_stdout(&default_hook_script());
    EXIT_OK
}

fn cmd_check(cwd: &Path, opts: &CheckOpts) -> i32 {
    let mut ignore: Vec<String> = Vec::new();
    for rule_id in &opts.ignore_rule {
        let upper = rule_id.to_uppercase();
        if !ignore.contains(&upper) {
            ignore.push(upper);
        }
    }
    let unknown: Vec<&str> = ignore
        .iter()
        .filter(|rule_id| rule_by_id(rule_id).is_none())
        .map(|s| s.as_str())
        .collect();
    if !unknown.is_empty() {
        write_stderr(&format!(
            "git-agent-guard: error: unknown rule id(s): {} (see `git-agent-guard rules`)\n",
            unknown.join(", ")
        ));
        return EXIT_ERROR;
    }

    let cfg = GuardConfig {
        fail_on: opts.fail_on.clone(),
        max_binary_kb: opts.max_binary_kb,
        max_text_kb: opts.max_text_kb,
        max_deleted_lines: opts.max_deleted_lines,
        max_deletion_ratio: opts.max_deletion_ratio,
        min_deletions_for_ratio: opts.min_deletions_for_ratio,
        max_total_deleted: opts.max_total_deleted,
        ignore,
        mask_reveal: 4,
    };

    struct Collected {
        changes: Vec<crate::gitio::Change>,
        mode: &'static str,
        ref_: Option<String>,
        diff_available: bool,
    }
    let collected: Result<Collected, GuardError> = if let Some(paths) = &opts.paths {
        collect_paths(cwd, paths).map(|changes| Collected {
            changes,
            mode: "paths",
            ref_: None,
            diff_available: false,
        })
    } else if let Some(diff) = opts.diff.as_deref().filter(|s| !s.is_empty()) {
        collect_diff(cwd, diff).map(|changes| Collected {
            changes,
            mode: "diff",
            ref_: Some(diff.to_string()),
            diff_available: true,
        })
    } else {
        collect_staged(cwd).map(|changes| Collected {
            changes,
            mode: "staged",
            ref_: None,
            diff_available: true,
        })
    };
    let Collected {
        changes,
        mode,
        ref_,
        diff_available,
    } = match collected {
        Ok(values) => values,
        Err(err) => {
            write_stderr(&format!("git-agent-guard: error: {}\n", err));
            return EXIT_ERROR;
        }
    };

    let report = build_report(
        mode,
        ref_.as_deref(),
        changes,
        &cfg,
        diff_available,
        &|change| old_line_count(cwd, change),
    );

    let output = opts.output.as_deref().filter(|s| !s.is_empty());
    let use_color = !opts.no_color && output.is_none() && stdout_supports_color();
    let text = match opts.format.as_str() {
        "json" => render_json(&report),
        "markdown" => render_markdown(&report),
        _ => render_text(&report, use_color),
    };

    if let Some(out_path) = output {
        if let Err(err) = std::fs::write(out_path, text.as_bytes()) {
            write_stderr(&format!(
                "git-agent-guard: error: cannot write {}: {}\n",
                out_path,
                os_error_str(&err, Some(out_path))
            ));
            return EXIT_ERROR;
        }
    }
    if !opts.quiet {
        write_stdout(&text);
    }
    report.exit_code
}

// --------------------------------------------------------------------------- entry point

pub fn run(argv: &[String]) -> i32 {
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(err) => {
            write_stderr(&format!("git-agent-guard: error: {}\n", err));
            return EXIT_ERROR;
        }
    };

    let mut extras: Vec<String> = Vec::new();
    let mut index = 0usize;
    let mut subcommand: Option<&'static str> = None;
    while index < argv.len() {
        let tok = &argv[index];
        if tok == "-h" || tok == "--help" {
            write_stdout(TOP_HELP);
            return EXIT_OK;
        }
        if tok == "--version" {
            write_stdout(&format!("git-agent-guard {}\n", VERSION));
            return EXIT_OK;
        }
        if tok == "--" {
            index += 1;
            if index < argv.len() {
                let name = argv[index].as_str();
                match name {
                    "check" => subcommand = Some("check"),
                    "install-hook" => subcommand = Some("install-hook"),
                    "rules" => subcommand = Some("rules"),
                    "version" => subcommand = Some("version"),
                    other => {
                        let err = CliError {
                            usage: TOP_USAGE,
                            prog: TOP_PROG,
                            msg: format!(
                                "argument <command>: invalid choice: {} (choose from check, install-hook, rules, version)",
                                py_repr_str(other)
                            ),
                        };
                        return emit_error(&err);
                    }
                }
                index += 1;
            } else {
                break;
            }
        } else if tok.starts_with('-') && tok != "-" {
            extras.push(tok.clone());
            index += 1;
        } else {
            match tok.as_str() {
                "check" => {
                    subcommand = Some("check");
                    index += 1;
                    break;
                }
                "install-hook" => {
                    subcommand = Some("install-hook");
                    index += 1;
                    break;
                }
                "rules" => {
                    subcommand = Some("rules");
                    index += 1;
                    break;
                }
                "version" => {
                    subcommand = Some("version");
                    index += 1;
                    break;
                }
                other => {
                    let err = CliError {
                        usage: TOP_USAGE,
                        prog: TOP_PROG,
                        msg: format!(
                            "argument <command>: invalid choice: {} (choose from check, install-hook, rules, version)",
                            py_repr_str(other)
                        ),
                    };
                    return emit_error(&err);
                }
            }
        }
    }

    let Some(subcommand) = subcommand else {
        let err = CliError {
            usage: TOP_USAGE,
            prog: TOP_PROG,
            msg: "the following arguments are required: <command>".to_string(),
        };
        return emit_error(&err);
    };

    let rest = &argv[index..];
    let parsed = match subcommand {
        "check" => parse_check(rest, &mut extras),
        "install-hook" => parse_hook(rest, &mut extras),
        "rules" => parse_rules(rest, &mut extras),
        _ => parse_version(rest, &mut extras),
    };
    let action = match parsed {
        Ok(action) => action,
        Err(err) => return emit_error(&err),
    };
    if let Action::Help(text) = action {
        write_stdout(text);
        return EXIT_OK;
    }
    if !extras.is_empty() {
        let err = CliError {
            usage: TOP_USAGE,
            prog: TOP_PROG,
            msg: format!("unrecognized arguments: {}", extras.join(" ")),
        };
        return emit_error(&err);
    }
    match action {
        Action::Check(opts) => cmd_check(&cwd, &opts),
        Action::InstallHook(opts) => cmd_install_hook(&cwd, &opts),
        Action::Rules(opts) => cmd_rules(&opts),
        Action::Version => {
            write_stdout(&format!("git-agent-guard {}\n", VERSION));
            EXIT_OK
        }
        Action::Help(_) => EXIT_OK,
    }
}

/// Number of rules in the catalog (used by smoke tests).
pub fn catalog_size() -> usize {
    RULES.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_parsing_matches_python() {
        assert_eq!(parse_py_int("512"), Some(512));
        assert_eq!(parse_py_int("-5"), Some(-5));
        assert_eq!(parse_py_int("+7"), Some(7));
        assert_eq!(parse_py_int(" 42 "), Some(42));
        assert_eq!(parse_py_int("1_000"), Some(1000));
        assert_eq!(parse_py_int("abc"), None);
        assert_eq!(parse_py_int(""), None);
        assert_eq!(parse_py_int("1.5"), None);
        assert_eq!(parse_py_int("_1"), None);
    }

    #[test]
    fn float_parsing_matches_python() {
        assert_eq!(parse_py_float("0.5"), Some(0.5));
        assert_eq!(parse_py_float("1e3"), Some(1000.0));
        assert_eq!(parse_py_float("nan").map(|v| v.is_nan()), Some(true));
        assert_eq!(parse_py_float("inf"), Some(f64::INFINITY));
        assert_eq!(parse_py_float("abc"), None);
        assert_eq!(parse_py_float(""), None);
    }

    #[test]
    fn option_detection() {
        assert!(looks_like_option("--staged"));
        assert!(looks_like_option("-x"));
        assert!(!looks_like_option("-"));
        assert!(!looks_like_option("-5"));
        assert!(!looks_like_option("-0.5"));
        assert!(!looks_like_option("file.py"));
    }

    #[test]
    fn inline_values_split() {
        assert_eq!(split_inline("--format=json"), ("--format", Some("json")));
        assert_eq!(split_inline("--format"), ("--format", None));
    }

    #[test]
    fn catalog_size_is_ten() {
        assert_eq!(catalog_size(), 10);
    }
}
