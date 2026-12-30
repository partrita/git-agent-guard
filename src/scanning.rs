//! Turn a change set into findings: sensitive files, secrets, big files, deletions and stubs.

use crate::gitio::Change;
use crate::pytext::{snippet, splitlines};
use crate::rules::{
    agent_footprint_patterns, credential_patterns, debug_patterns, mask_secret,
    not_implemented_patterns, placeholder_value_re, rule_by_id, sensitive_file_label,
    severity_order, todo_re, Rule,
};

pub const SNIPPET_LIMIT: usize = 140;

#[derive(Debug, Clone)]
pub struct GuardConfig {
    pub fail_on: String,
    pub max_binary_kb: i64,
    pub max_text_kb: i64,
    pub max_deleted_lines: i64,
    pub max_deletion_ratio: f64,
    pub min_deletions_for_ratio: i64,
    pub max_total_deleted: i64,
    pub ignore: Vec<String>,
    pub mask_reveal: usize,
}

impl Default for GuardConfig {
    fn default() -> Self {
        GuardConfig {
            fail_on: "medium".to_string(),
            max_binary_kb: 512,
            max_text_kb: 1024,
            max_deleted_lines: 200,
            max_deletion_ratio: 0.5,
            min_deletions_for_ratio: 50,
            max_total_deleted: 400,
            ignore: Vec::new(),
            mask_reveal: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub path: String,
    pub message: String,
    pub line: Option<usize>,
    pub pattern: Option<String>,
    pub matched: Option<String>,
    pub evidence: String,
    pub order: usize,
}

impl Finding {
    pub fn rule(&self) -> &'static Rule {
        rule_by_id(&self.rule_id).expect("finding has a catalog rule")
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    /// "staged" | "diff" | "paths"
    pub mode: String,
    pub ref_: Option<String>,
    pub fail_on: String,
    pub changes: Vec<Change>,
    pub findings: Vec<Finding>,
    /// "blocked" | "pass"
    pub status: String,
    pub exit_code: i32,
    pub added_total: usize,
    pub deleted_total: usize,
    pub diff_available: bool,
    pub by_rule: Vec<(String, usize)>,
}

impl Report {
    pub fn files_count(&self) -> usize {
        self.changes.len()
    }
}

pub fn build_report(
    mode: &str,
    ref_: Option<&str>,
    changes: Vec<Change>,
    cfg: &GuardConfig,
    diff_available: bool,
    line_counter: &dyn Fn(&Change) -> Option<usize>,
) -> Report {
    let mut findings = collect_findings(&changes, cfg, diff_available, line_counter);
    findings.sort_by(|a, b| {
        let a_sev = severity_order(a.rule().severity).unwrap_or(0);
        let b_sev = severity_order(b.rule().severity).unwrap_or(0);
        b_sev
            .cmp(&a_sev)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.order.cmp(&b.order))
    });
    for (position, finding) in findings.iter_mut().enumerate() {
        finding.order = position;
    }

    let threshold = severity_order(&cfg.fail_on).unwrap_or(0);
    let failing = findings
        .iter()
        .filter(|f| severity_order(f.rule().severity).unwrap_or(0) >= threshold)
        .count();
    let added_total: usize = changes.iter().map(|c| c.added_lines.len()).sum();
    let deleted_total: usize = changes.iter().map(|c| c.deleted_lines).sum();
    let mut by_rule: Vec<(String, usize)> = Vec::new();
    for finding in &findings {
        if let Some(slot) = by_rule.iter_mut().find(|(id, _)| id == &finding.rule_id) {
            slot.1 += 1;
        } else {
            by_rule.push((finding.rule_id.clone(), 1));
        }
    }
    Report {
        mode: mode.to_string(),
        ref_: ref_.map(|r| r.to_string()),
        fail_on: cfg.fail_on.clone(),
        changes,
        findings,
        status: if failing > 0 { "blocked" } else { "pass" }.to_string(),
        exit_code: if failing > 0 { 1 } else { 0 },
        added_total,
        deleted_total,
        diff_available,
        by_rule,
    }
}

pub fn failing_count(report: &Report) -> usize {
    let threshold = severity_order(&report.fail_on).unwrap_or(0);
    report
        .findings
        .iter()
        .filter(|f| severity_order(f.rule().severity).unwrap_or(0) >= threshold)
        .count()
}

pub fn collect_findings(
    changes: &[Change],
    cfg: &GuardConfig,
    diff_available: bool,
    line_counter: &dyn Fn(&Change) -> Option<usize>,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut total_deleted: i64 = 0;

    let mut sorted_changes: Vec<&Change> = changes.iter().collect();
    sorted_changes.sort_by(|a, b| a.path.cmp(&b.path));

    for change in sorted_changes {
        // ---- sensitive files: block outright and skip the content scans for that file
        if change.status != "D" {
            if let Some(label) = sensitive_file_label(&change.path) {
                if let Some(finding) = make(
                    cfg,
                    "GAG101",
                    &change.path,
                    None,
                    format!(
                        "staging \"{}\" is blocked — it matches the sensitive-file pattern \"{}\"",
                        change.path, label
                    ),
                    None,
                    None,
                    String::new(),
                ) {
                    findings.push(finding);
                }
                continue;
            }

            // ---- size limits
            let size = change.size as i64;
            if change.is_binary {
                let limit = cfg.max_binary_kb * 1024;
                if size > limit {
                    if let Some(finding) = make(
                        cfg,
                        "GAG201",
                        &change.path,
                        None,
                        format!(
                            "binary file is {} — above the {} KiB limit; use Git LFS or keep it out of git",
                            kib(change.size),
                            cfg.max_binary_kb
                        ),
                        None,
                        None,
                        format!("{} bytes", change.size),
                    ) {
                        findings.push(finding);
                    }
                }
            } else {
                let limit = cfg.max_text_kb * 1024;
                if size > limit {
                    if let Some(finding) = make(
                        cfg,
                        "GAG202",
                        &change.path,
                        None,
                        format!(
                            "text file is {} — above the {} KiB limit; commit the generator or a sample instead",
                            kib(change.size),
                            cfg.max_text_kb
                        ),
                        None,
                        None,
                        format!("{} bytes", change.size),
                    ) {
                        findings.push(finding);
                    }
                }
            }
        }

        // ---- large deletions (only meaningful with real diff statistics)
        let deleted = change.deleted_lines as i64;
        total_deleted += deleted;
        if diff_available && change.deleted_lines > 0 {
            let old_total = line_counter(change);
            let ratio = match old_total {
                Some(total) if total > 0 => change.deleted_lines as f64 / total as f64,
                _ => 0.0,
            };
            let over_abs = deleted > cfg.max_deleted_lines;
            let over_ratio =
                deleted >= cfg.min_deletions_for_ratio && ratio >= cfg.max_deletion_ratio;
            if over_abs || over_ratio {
                let detail = if change.status == "D" {
                    let mut detail =
                        format!("deletes the whole file ({} lines", change.deleted_lines);
                    if old_total.filter(|&t| t > 0).is_some() {
                        detail += &format!(", {:.0}% of it)", ratio * 100.0);
                    } else {
                        detail.push(')');
                    }
                    detail
                } else {
                    let mut detail = format!("deletes {}", change.deleted_lines);
                    if let Some(total) = old_total.filter(|&t| t > 0) {
                        detail += &format!(" of {} lines ({:.0}%)", total, ratio * 100.0);
                    } else {
                        detail += " lines";
                    }
                    detail += " in one change";
                    detail
                };
                let guard_text = format!(
                    ">{} lines, or ≥{} lines and ≥{:.0}% of the file",
                    cfg.max_deleted_lines,
                    cfg.min_deletions_for_ratio,
                    cfg.max_deletion_ratio * 100.0
                );
                if let Some(finding) = make(
                    cfg,
                    "GAG203",
                    &change.path,
                    None,
                    format!("{} — above the deletion guard ({})", detail, guard_text),
                    None,
                    None,
                    format!(
                        "status {}, -{} / +{} lines",
                        change.status,
                        change.deleted_lines,
                        change.added_lines.len()
                    ),
                ) {
                    findings.push(finding);
                }
            }
        }

        // ---- added lines
        for (line_no, text) in &change.added_lines {
            findings.extend(scan_line(&change.path, *line_no, text, cfg));
        }
    }

    if diff_available && total_deleted > cfg.max_total_deleted {
        if let Some(finding) = make(
            cfg,
            "GAG204",
            "(all files)",
            None,
            format!(
                "this change deletes {} lines across {} file(s) — above the {}-line total guard",
                total_deleted,
                changes.len(),
                cfg.max_total_deleted
            ),
            None,
            None,
            format!("-{} lines", total_deleted),
        ) {
            findings.push(finding);
        }
    }
    findings
}

#[allow(clippy::too_many_arguments)]
fn make(
    cfg: &GuardConfig,
    rule_id: &str,
    path: &str,
    line: Option<usize>,
    message: String,
    pattern: Option<String>,
    matched: Option<String>,
    evidence: String,
) -> Option<Finding> {
    if cfg.ignore.iter().any(|id| id == rule_id) {
        return None;
    }
    Some(Finding {
        rule_id: rule_id.to_string(),
        path: path.to_string(),
        line,
        pattern,
        matched,
        message,
        evidence,
        order: 0,
    })
}

fn scan_line(path: &str, line_no: usize, text: &str, cfg: &GuardConfig) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();

    // ---- credentials (specific patterns first; later matches must not overlap earlier ones)
    let mut claimed: Vec<(usize, usize)> = Vec::new();
    let mut redactions: Vec<(usize, usize, String)> = Vec::new();
    let mut credential_findings: Vec<Finding> = Vec::new();
    for pattern in credential_patterns() {
        for caps in pattern.regex.captures_iter(text) {
            let whole = caps.get(0).unwrap();
            let start = whole.start();
            let end = whole.end();
            if pattern.lookbehind_alnum && start > 0 {
                if let Some(prev) = text[..start].chars().next_back() {
                    if prev.is_ascii_alphanumeric() {
                        continue;
                    }
                }
            }
            if claimed.iter().any(|&(os, oe)| start < oe && os < end) {
                continue;
            }
            let (value, redact_start, redact_end) = if pattern.mask_group == 0 {
                (whole.as_str(), start, end)
            } else {
                let value_match = caps.name("value").unwrap();
                (value_match.as_str(), value_match.start(), value_match.end())
            };
            if pattern.name == "generic-assignment" && placeholder_value_re().is_match(value) {
                continue;
            }
            let masked = mask_secret(value, cfg.mask_reveal);
            claimed.push((start, end));
            redactions.push((redact_start, redact_end, masked.clone()));
            if let Some(finding) = make(
                cfg,
                "GAG102",
                path,
                Some(line_no),
                format!(
                    "line looks like a plaintext credential ({}); value masked as {}",
                    pattern.name, masked
                ),
                Some(pattern.name.to_string()),
                Some(masked),
                String::new(),
            ) {
                credential_findings.push(finding);
            }
        }
    }

    let redacted_line = if redactions.is_empty() {
        text.to_string()
    } else {
        apply_redactions(text, &redactions)
    };
    let credential_evidence = snippet(&redacted_line, SNIPPET_LIMIT);
    for finding in credential_findings.iter_mut() {
        finding.evidence = credential_evidence.clone();
    }
    out.extend(credential_findings.iter().cloned());
    let line_evidence = if credential_findings.is_empty() {
        snippet(text, SNIPPET_LIMIT)
    } else {
        credential_evidence
    };

    // ---- TODO / FIXME / XXX / HACK / TBD markers
    if let Some(caps) = todo_re().captures(text) {
        let keyword = caps.get(1).unwrap().as_str().to_string();
        if let Some(finding) = make(
            cfg,
            "GAG301",
            path,
            Some(line_no),
            format!(
                "added line contains a {} marker (\"{}\") — stub left behind?",
                keyword,
                snippet(text, 60)
            ),
            Some(keyword.clone()),
            Some(keyword),
            line_evidence.clone(),
        ) {
            out.push(finding);
        }
    }

    // ---- not-implemented stubs
    for pattern in not_implemented_patterns() {
        if let Some(m) = pattern.find(text) {
            let snip = snippet(m.as_str(), 60);
            if let Some(finding) = make(
                cfg,
                "GAG302",
                path,
                Some(line_no),
                format!("added line leaves an unimplemented stub: {}", snip),
                None,
                Some(snip),
                line_evidence.clone(),
            ) {
                out.push(finding);
            }
            break;
        }
    }

    // ---- debug leftovers
    for pattern in debug_patterns() {
        if let Some(m) = pattern.find(text) {
            let snip = snippet(m.as_str(), 60);
            if let Some(finding) = make(
                cfg,
                "GAG303",
                path,
                Some(line_no),
                format!("added line leaves a debug leftover: {}", snip),
                None,
                Some(snip),
                line_evidence.clone(),
            ) {
                out.push(finding);
            }
            break;
        }
    }

    // ---- AI-agent attribution footers
    for pattern in agent_footprint_patterns() {
        if let Some(m) = pattern.find(text) {
            let snip = snippet(m.as_str(), 60);
            if let Some(finding) = make(
                cfg,
                "GAG304",
                path,
                Some(line_no),
                format!(
                    "added line carries an AI-agent attribution footer: {}",
                    snip
                ),
                None,
                Some(snip),
                line_evidence.clone(),
            ) {
                out.push(finding);
            }
            break;
        }
    }

    out
}

fn apply_redactions(text: &str, redactions: &[(usize, usize, String)]) -> String {
    let mut sorted: Vec<&(usize, usize, String)> = redactions.iter().collect();
    sorted.sort_by_key(|item| std::cmp::Reverse(item.0));
    let mut result = text.to_string();
    for (start, end, replacement) in sorted {
        result.replace_range(*start..*end, replacement);
    }
    result
}

fn kib(size: usize) -> String {
    let kib = size as f64 / 1024.0;
    if kib >= 1024.0 {
        format!("{:.1} MiB ({} bytes, {:.0} KiB)", kib / 1024.0, size, kib)
    } else {
        format!("{:.1} KiB ({} bytes)", kib, size)
    }
}

/// Sum of code points in `lines` — helper used only by tests/synthetic changes.
pub fn lines_size(lines: &[String]) -> usize {
    lines.iter().map(|line| line.chars().count()).sum()
}

/// Build a synthetic added-lines change (for tests).
pub fn synthetic_change(path: &str, lines: &[&str]) -> Change {
    Change {
        path: path.to_string(),
        status: "A".to_string(),
        added_lines: lines
            .iter()
            .enumerate()
            .map(|(i, line)| (i + 1, line.to_string()))
            .collect(),
        size: lines.iter().map(|line| line.len()).sum(),
        ..Default::default()
    }
}

/// Split change content into lines (re-exported for tests).
pub fn split_lines_for_test(text: &str) -> Vec<&str> {
    splitlines(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_lines_cfg(lines: &[&str], cfg: GuardConfig) -> Report {
        let change = synthetic_change("src/example.py", lines);
        build_report("paths", None, vec![change], &cfg, false, &|_| None)
    }

    fn scan_lines(lines: &[&str]) -> Report {
        scan_lines_cfg(lines, GuardConfig::default())
    }

    fn rule_ids(report: &Report) -> Vec<String> {
        report.findings.iter().map(|f| f.rule_id.clone()).collect()
    }

    fn report_with(
        changes: Vec<Change>,
        diff_available: bool,
        line_counter: &dyn Fn(&Change) -> Option<usize>,
        cfg: &GuardConfig,
    ) -> Report {
        build_report("staged", None, changes, cfg, diff_available, line_counter)
    }

    const FAKE_OPENAI: &str = concat!("sk-example-", "NOT-REAL-0000");

    #[test]
    fn sensitive_file_is_blocked_and_content_skipped() {
        let change = Change {
            path: ".env".to_string(),
            status: "A".to_string(),
            added_lines: vec![(1, format!("OPENAI_API_KEY = \"{}\"", FAKE_OPENAI))],
            size: 40,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| None, &GuardConfig::default());
        assert_eq!(rule_ids(&report), vec!["GAG101"]);
        let finding = &report.findings[0];
        assert!(finding.line.is_none());
        assert!(finding.message.contains(".env"));
        assert_eq!(finding.rule().severity, "high");
    }

    #[test]
    fn env_example_is_not_blocked() {
        let change = Change {
            path: ".env.example".to_string(),
            status: "A".to_string(),
            added_lines: vec![(1, "OPENAI_API_KEY=".to_string())],
            size: 16,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| None, &GuardConfig::default());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn deleted_sensitive_file_is_not_flagged() {
        let change = Change {
            path: ".env".to_string(),
            status: "D".to_string(),
            deleted_lines: 3,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| None, &GuardConfig::default());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn large_binary_is_flagged() {
        let change = Change {
            path: "models/blob.bin".to_string(),
            status: "A".to_string(),
            is_binary: true,
            size: 600 * 1024,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| None, &GuardConfig::default());
        assert_eq!(rule_ids(&report), vec!["GAG201"]);
        assert!(report.findings[0].message.contains("600.0 KiB"));
    }

    #[test]
    fn binary_at_the_limit_is_allowed() {
        let change = Change {
            path: "models/blob.bin".to_string(),
            status: "A".to_string(),
            is_binary: true,
            size: 512 * 1024,
            ..Default::default()
        };
        assert!(report_with(
            vec![change.clone()],
            true,
            &|_| None,
            &GuardConfig::default()
        )
        .findings
        .is_empty());
        let cfg = GuardConfig {
            max_binary_kb: 256,
            ..Default::default()
        };
        assert_eq!(
            rule_ids(&report_with(vec![change], true, &|_| None, &cfg)),
            vec!["GAG201"]
        );
    }

    #[test]
    fn large_text_is_flagged_as_medium() {
        let change = Change {
            path: "data/export.csv".to_string(),
            status: "A".to_string(),
            size: 2 * 1024 * 1024,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| None, &GuardConfig::default());
        assert_eq!(rule_ids(&report), vec!["GAG202"]);
        assert_eq!(report.findings[0].rule().severity, "medium");
        assert!(report.findings[0].message.contains("2.0 MiB"));
    }

    #[test]
    fn small_binary_and_text_pass() {
        let changes = vec![
            Change {
                path: "a.bin".to_string(),
                status: "A".to_string(),
                is_binary: true,
                size: 1024,
                ..Default::default()
            },
            Change {
                path: "b.txt".to_string(),
                status: "A".to_string(),
                size: 1024,
                ..Default::default()
            },
        ];
        assert!(
            report_with(changes, true, &|_| None, &GuardConfig::default())
                .findings
                .is_empty()
        );
    }

    #[test]
    fn size_rules_skip_deleted_files() {
        let change = Change {
            path: "a.bin".to_string(),
            status: "D".to_string(),
            is_binary: false,
            size: 0,
            deleted_lines: 1,
            ..Default::default()
        };
        assert!(
            report_with(vec![change], true, &|_| Some(5), &GuardConfig::default())
                .findings
                .is_empty()
        );
    }

    #[test]
    fn large_deletion_by_absolute_threshold() {
        let change = Change {
            path: "src/big.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 201,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(1000), &GuardConfig::default());
        assert!(rule_ids(&report).contains(&"GAG203".to_string()));
        assert!(report.findings[0]
            .message
            .contains("deletes 201 of 1000 lines (20%)"));
    }

    #[test]
    fn deletion_at_absolute_limit_passes() {
        let change = Change {
            path: "src/big.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 200,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(1000), &GuardConfig::default());
        assert!(!rule_ids(&report).contains(&"GAG203".to_string()));
    }

    #[test]
    fn large_deletion_by_ratio() {
        let change = Change {
            path: "src/small.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 60,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(100), &GuardConfig::default());
        assert!(rule_ids(&report).contains(&"GAG203".to_string()));
        assert!(report.findings[0].message.contains("60 of 100 lines (60%)"));
    }

    #[test]
    fn ratio_requires_minimum_deletions() {
        let change = Change {
            path: "src/tiny.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 40,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(60), &GuardConfig::default());
        assert!(!rule_ids(&report).contains(&"GAG203".to_string()));
    }

    #[test]
    fn ratio_threshold_is_inclusive_and_configurable() {
        let change = Change {
            path: "src/half.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 55,
            ..Default::default()
        };
        let report = report_with(
            vec![change.clone()],
            true,
            &|_| Some(110),
            &GuardConfig::default(),
        );
        assert!(rule_ids(&report).contains(&"GAG203".to_string()));
        let cfg = GuardConfig {
            max_deletion_ratio: 0.6,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(110), &cfg);
        assert!(!rule_ids(&report).contains(&"GAG203".to_string()));
    }

    #[test]
    fn whole_file_deletion_message() {
        let change = Change {
            path: "src/gone.py".to_string(),
            status: "D".to_string(),
            deleted_lines: 80,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(80), &GuardConfig::default());
        assert!(rule_ids(&report).contains(&"GAG203".to_string()));
        assert!(report.findings[0]
            .message
            .contains("deletes the whole file (80 lines, 100% of it)"));
    }

    #[test]
    fn small_file_deletion_is_not_flagged() {
        let change = Change {
            path: "src/tiny.py".to_string(),
            status: "D".to_string(),
            deleted_lines: 20,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| Some(20), &GuardConfig::default());
        assert!(!rule_ids(&report).contains(&"GAG203".to_string()));
    }

    #[test]
    fn deletion_without_old_size_uses_absolute_rule_only() {
        let change = Change {
            path: "src/mod.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 80,
            ..Default::default()
        };
        let report = report_with(vec![change], true, &|_| None, &GuardConfig::default());
        assert!(!rule_ids(&report).contains(&"GAG203".to_string()));
        let change_big = Change {
            path: "src/mod.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 250,
            ..Default::default()
        };
        let report = report_with(vec![change_big], true, &|_| None, &GuardConfig::default());
        assert!(rule_ids(&report).contains(&"GAG203".to_string()));
    }

    #[test]
    fn deletion_rules_need_diff_statistics() {
        let change = Change {
            path: "src/big.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 500,
            ..Default::default()
        };
        let report = report_with(
            vec![change],
            false,
            &|_| Some(1000),
            &GuardConfig::default(),
        );
        assert!(!rule_ids(&report).contains(&"GAG203".to_string()));
        assert!(!rule_ids(&report).contains(&"GAG204".to_string()));
    }

    #[test]
    fn bulk_deletion_total_is_flagged() {
        let changes: Vec<Change> = (0..3)
            .map(|i| Change {
                path: format!("src/f{}.py", i),
                status: "M".to_string(),
                deleted_lines: 150,
                ..Default::default()
            })
            .collect();
        let report = report_with(changes, true, &|_| Some(5000), &GuardConfig::default());
        assert!(rule_ids(&report).contains(&"GAG204".to_string()));
        let message = report
            .findings
            .iter()
            .find(|f| f.rule_id == "GAG204")
            .unwrap()
            .message
            .clone();
        assert!(message.contains("deletes 450 lines across 3 file(s)"));
        assert_eq!(report.findings.last().unwrap().path, "(all files)");
    }

    #[test]
    fn bulk_deletion_at_limit_passes() {
        let changes = vec![Change {
            path: "src/a.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 400,
            ..Default::default()
        }];
        let report = report_with(changes, true, &|_| Some(5000), &GuardConfig::default());
        assert!(!rule_ids(&report).contains(&"GAG204".to_string()));
    }

    #[test]
    fn bulk_total_is_configurable() {
        let changes = vec![Change {
            path: "src/a.py".to_string(),
            status: "M".to_string(),
            deleted_lines: 100,
            ..Default::default()
        }];
        let cfg = GuardConfig {
            max_total_deleted: 50,
            ..Default::default()
        };
        let report = report_with(changes, true, &|_| Some(5000), &cfg);
        assert!(rule_ids(&report).contains(&"GAG204".to_string()));
    }

    #[test]
    fn ignore_rule_removes_findings() {
        let cfg = GuardConfig {
            ignore: vec!["GAG301".to_string(), "GAG303".to_string()],
            ..Default::default()
        };
        let report = scan_lines_cfg(&["# TODO: later", "    breakpoint()"], cfg);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn fail_on_thresholds_control_exit_code() {
        let todo_line = ["# TODO: wire the retry queue"];
        let cfg = GuardConfig::default();
        assert_eq!(scan_lines_cfg(&todo_line, cfg.clone()).exit_code, 1);
        let cfg_high = GuardConfig {
            fail_on: "high".to_string(),
            ..Default::default()
        };
        assert_eq!(scan_lines_cfg(&todo_line, cfg_high).exit_code, 0);
        let debug_line = ["    breakpoint()"];
        let cfg_low = GuardConfig {
            fail_on: "low".to_string(),
            ..Default::default()
        };
        assert_eq!(scan_lines_cfg(&debug_line, cfg_low).exit_code, 1);
        assert_eq!(scan_lines_cfg(&debug_line, cfg).exit_code, 0);
    }

    #[test]
    fn findings_are_sorted_by_severity_then_path_then_line() {
        let changes = vec![
            Change {
                path: "src/b.py".to_string(),
                status: "A".to_string(),
                added_lines: vec![
                    (3, "# TODO: beta".to_string()),
                    (1, format!("key = \"{}\"", FAKE_OPENAI)),
                ],
                ..Default::default()
            },
            Change {
                path: "src/a.py".to_string(),
                status: "A".to_string(),
                added_lines: vec![
                    (2, "    breakpoint()".to_string()),
                    (1, "# FIXME: alpha".to_string()),
                ],
                ..Default::default()
            },
        ];
        let report = report_with(changes, false, &|_| None, &GuardConfig::default());
        let order: Vec<(&str, &str, Option<usize>)> = report
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str(), f.line))
            .collect();
        assert_eq!(order[0], ("GAG102", "src/b.py", Some(1)));
        let severities: Vec<&str> = report.findings.iter().map(|f| f.rule().severity).collect();
        assert_eq!(severities, vec!["high", "medium", "medium", "low"]);
    }

    #[test]
    fn report_counts_and_rule_summary() {
        let report = scan_lines(&[
            &format!("key = \"{}\"", FAKE_OPENAI),
            "# TODO: finish",
            "    breakpoint()",
        ]);
        assert_eq!(
            report.by_rule,
            vec![
                ("GAG102".to_string(), 1),
                ("GAG301".to_string(), 1),
                ("GAG303".to_string(), 1)
            ]
        );
        assert_eq!(report.added_total, 3);
        assert_eq!(report.deleted_total, 0);
        assert_eq!(report.status, "blocked");
        assert_eq!(report.files_count(), 1);
    }

    #[test]
    fn clean_report_passes() {
        let report = scan_lines(&["x = 1", "y = 2"]);
        assert!(report.findings.is_empty());
        assert_eq!(report.status, "pass");
        assert_eq!(report.exit_code, 0);
    }

    #[test]
    fn multiple_secrets_on_one_line_are_all_masked() {
        let second = FAKE_OPENAI.replace("0000", "1111");
        let line = format!("A = \"{}\", B = \"{}\"", FAKE_OPENAI, second);
        let report = scan_lines(&[&line]);
        let credentials: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "GAG102")
            .collect();
        assert_eq!(credentials.len(), 2);
        assert!(line.contains("NOT-REAL"));
        for finding in credentials {
            assert!(!finding.evidence.contains("NOT-REAL"));
            assert!(!finding.message.contains("NOT-REAL"));
        }
    }

    #[test]
    fn evidence_is_redacted_but_keeps_context() {
        let line = format!("client = OpenAI(api_key=\"{}\")  # local demo", FAKE_OPENAI);
        let report = scan_lines(&[&line]);
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == "GAG102")
            .unwrap();
        assert!(finding.evidence.contains("client = OpenAI(api_key="));
        assert!(finding.evidence.contains("sk-e…0000"));
        assert!(finding.evidence.contains("# local demo"));
        assert_eq!(finding.pattern.as_deref(), Some("openai-api-key"));
    }

    #[test]
    fn long_lines_are_snippet_truncated() {
        let line = format!("x = '{}'  # TODO: trim this later", "a".repeat(400));
        let report = scan_lines(&[&line]);
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == "GAG301")
            .unwrap();
        assert!(finding.evidence.chars().count() <= 140);
        assert!(finding.evidence.ends_with('…'));
    }

    #[test]
    fn credential_patterns_are_detected_and_masked() {
        let cases: Vec<(String, &str)> = vec![
            (
                format!("OPENAI_API_KEY = \"{}\"", FAKE_OPENAI),
                "openai-api-key",
            ),
            (
                format!(
                    "key = \"{}\"",
                    concat!("sk-ant-", "example0000NOTREAL0000placeholder")
                ),
                "anthropic-api-key",
            ),
            (
                format!(
                    "token: \"{}\"",
                    concat!("ghp_", "EXAMPLE0000NOTREAL0000placehold")
                ),
                "github-token",
            ),
            (
                format!(
                    "token = \"{}\"",
                    concat!("github_pat_", "EXAMPLE0000NOTREAL0000")
                ),
                "github-token",
            ),
            (
                format!("aws = \"{}\"", concat!("AKIA", "IOSFODNN7EXAMPLE")),
                "aws-access-key-id",
            ),
            (
                format!(
                    "g = \"{}\"",
                    concat!("AIza", "SyEXAMPLE0000NOTREAL0000placeholder00")
                ),
                "google-api-key",
            ),
            (
                format!("slack = \"{}\"", concat!("xoxb-", "example-0000-notreal")),
                "slack-token",
            ),
            (
                format!("stripe = \"{}\"", concat!("sk_live_", "example0000NOTREAL")),
                "stripe-live-key",
            ),
            (
                format!(
                    "sg = \"{}\"",
                    concat!("SG.", "exampleNOTREAL0000.placeholderNOTREAL00000000")
                ),
                "sendgrid-api-key",
            ),
            (
                format!("hf = \"{}\"", concat!("hf_", "EXAMPLE0000NOTREAL0000")),
                "huggingface-token",
            ),
            (
                format!(
                    "authorization = \"Bearer {}\"",
                    concat!(
                        "eyJhbGciOiJIUzI1NiJ9.",
                        "eyJzdWIiOiJleGFtcGxlIn0.",
                        "EXAMPLE0000notREAL0000signature"
                    )
                ),
                "jwt",
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----".to_string(),
                "private-key-block",
            ),
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(),
                "private-key-block",
            ),
            (
                "INTERNAL_API_KEY = \"demo-token-0000-1111-2222\"".to_string(),
                "generic-assignment",
            ),
            (
                "db_password = \"correct-horse-battery\"".to_string(),
                "generic-assignment",
            ),
            (
                "password: 's3cr3tValue99x'".to_string(),
                "generic-assignment",
            ),
        ];
        for (line, expected_pattern) in cases {
            let report = scan_lines(&[&line]);
            let findings: Vec<&Finding> = report
                .findings
                .iter()
                .filter(|f| f.rule_id == "GAG102")
                .collect();
            assert!(!findings.is_empty(), "no credential finding for: {}", line);
            let finding = findings
                .iter()
                .find(|f| f.pattern.as_deref() == Some(expected_pattern))
                .unwrap_or_else(|| panic!("{} not found for {}", expected_pattern, line));
            assert!(finding.matched.is_some());
            assert_eq!(finding.line, Some(1));
            let raw_tail = if line.contains('"') {
                line.split('"').nth(1).unwrap_or(&line)
            } else {
                &line
            };
            if raw_tail.chars().count() > 16 {
                let middle: String = raw_tail.chars().skip(6).take(10).collect();
                assert!(!finding.message.contains(&middle));
                assert!(!finding.evidence.contains(&middle));
            }
        }
    }

    #[test]
    fn specific_pattern_wins_over_generic_assignment() {
        let line = format!("OPENAI_API_KEY = \"{}\"", FAKE_OPENAI);
        let report = scan_lines(&[&line]);
        let credential: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "GAG102")
            .collect();
        assert_eq!(credential.len(), 1);
        assert_eq!(credential[0].pattern.as_deref(), Some("openai-api-key"));
    }

    #[test]
    fn ambiguous_slack_style_value_is_not_double_reported() {
        let line = format!(
            "SLACK_BOT_TOKEN = \"{}\"",
            concat!("xoxb-", "example-0000-notreal")
        );
        let report = scan_lines(&[&line]);
        let credential: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "GAG102")
            .collect();
        assert_eq!(credential.len(), 1);
        assert_eq!(credential[0].pattern.as_deref(), Some("slack-token"));
    }

    #[test]
    fn generic_placeholders_are_skipped() {
        for line in [
            "password = \"changeme123456\"",
            "API_KEY = \"your-api-key-here\"",
            "api_key = \"EXAMPLE_KEY_PLACEHOLDER\"",
            "password = \"dummy-password-123\"",
            "secret = \"${MY_SECRET_VALUE}\"",
            "password = \"{{ password }}\"",
            "token = \"TODO-put-real-token-here\"",
            "password = \"************\"",
            "api_key = \"xxxxxxxxxxxx\"",
        ] {
            let report = scan_lines(&[line]);
            assert!(!rule_ids(&report).contains(&"GAG102".to_string()), "{line}");
        }
    }

    #[test]
    fn safe_code_is_not_flagged() {
        for line in [
            "password = os.environ['DB_PASSWORD']",
            "api_key = getenv('API_KEY')",
            "const key = process.env.OPENAI_API_KEY;",
            "api_key = input('enter key: ')",
            "password_hash = bcrypt.hash(password)",
        ] {
            let report = scan_lines(&[line]);
            assert!(!rule_ids(&report).contains(&"GAG102".to_string()), "{line}");
        }
    }

    #[test]
    fn todo_markers_are_flagged() {
        for keyword in ["TODO", "FIXME", "XXX", "HACK", "TBD"] {
            let line = format!("# {}: finish this before release", keyword);
            let report = scan_lines(&[&line]);
            assert!(rule_ids(&report).contains(&"GAG301".to_string()));
            let finding = report
                .findings
                .iter()
                .find(|f| f.rule_id == "GAG301")
                .unwrap();
            assert_eq!(finding.pattern.as_deref(), Some(keyword));
        }
    }

    #[test]
    fn todo_matching_is_case_sensitive_on_word_boundaries() {
        for line in [
            "# todo list for later",
            "# todos are lowercase here",
            "# SomethingToDoLater",
        ] {
            let report = scan_lines(&[line]);
            assert!(!rule_ids(&report).contains(&"GAG301".to_string()), "{line}");
        }
    }

    #[test]
    fn not_implemented_stubs_are_flagged() {
        for line in [
            "raise NotImplementedError",
            "raise NotImplementedError(\"soon\")",
            "unimplemented!();",
            "todo!(\"later\");",
            "panic!(\"not implemented\");",
            "throw new Error(\"Not implemented yet\");",
            "raise NotImplemented",
        ] {
            let report = scan_lines(&[line]);
            assert!(rule_ids(&report).contains(&"GAG302".to_string()), "{line}");
        }
    }

    #[test]
    fn debug_leftovers_are_flagged() {
        for line in [
            "    breakpoint()",
            "    pdb.set_trace()",
            "import pdb",
            "  debugger;",
            "console.log(\"DEBUG payload\", payload);",
            "print(\"DEBUG retrying\", attempt)",
            "print(\"TODO debug\")",
        ] {
            let report = scan_lines(&[line]);
            assert!(rule_ids(&report).contains(&"GAG303".to_string()), "{line}");
            let finding = report
                .findings
                .iter()
                .find(|f| f.rule_id == "GAG303")
                .unwrap();
            assert_eq!(finding.rule().severity, "low");
        }
    }

    #[test]
    fn agent_footprints_are_flagged() {
        for line in [
            "# 🤖 Generated with [Claude Code](https://claude.com/claude-code)",
            "Co-Authored-By: Claude <noreply@anthropic.com>",
            "// Generated by Copilot",
            "Generated with Claude Code",
        ] {
            let report = scan_lines(&[line]);
            assert!(rule_ids(&report).contains(&"GAG304".to_string()), "{line}");
        }
    }

    #[test]
    fn plain_code_produces_no_findings() {
        let lines = [
            "def add(a: int, b: int) -> int:",
            "    \"\"\"Return the sum of two integers.\"\"\"",
            "    return a + b",
            "",
            "MAX_RETRIES = 3",
        ];
        let report = scan_lines(&lines);
        assert!(report.findings.is_empty());
        assert_eq!(report.exit_code, 0);
    }

    #[test]
    fn default_config_fail_on_is_medium() {
        assert_eq!(GuardConfig::default().fail_on, "medium");
    }

    #[test]
    fn kib_formatting() {
        assert_eq!(kib(600 * 1024), "600.0 KiB (614400 bytes)");
        assert_eq!(kib(3 * 1024 * 1024), "3.0 MiB (3145728 bytes, 3072 KiB)");
        assert_eq!(kib(512 * 1024), "512.0 KiB (524288 bytes)");
    }
}
