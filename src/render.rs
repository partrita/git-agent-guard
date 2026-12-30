//! Text, Markdown and JSON renderers for guard reports and the rule catalog.

use crate::json::{dump_pretty, JsonValue};
use crate::pytext::{char_len, collapse_whitespace, take_chars};
use crate::rules::{rule_by_id, severity_order, Rule, RULES};
use crate::scanning::{failing_count, Finding, Report};
use crate::VERSION;

pub fn severity_icon(severity: &str) -> &'static str {
    match severity {
        "high" => "🔴",
        "medium" => "🟠",
        "low" => "🟡",
        _ => "•",
    }
}

fn ansi_code(color: &str) -> &'static str {
    match color {
        "high" => "\x1b[31m",
        "medium" => "\x1b[33m",
        "low" => "\x1b[36m",
        "pass" => "\x1b[32m",
        "blocked" => "\x1b[31m",
        "dim" => "\x1b[2m",
        _ => "\x1b[0m",
    }
}

fn paint(text: &str, color: &str, enabled: bool) -> String {
    if !enabled {
        return text.to_string();
    }
    format!("{}{}\x1b[0m", ansi_code(color), text)
}

/// [high, medium, low] counts.
pub fn severity_counts(report: &Report) -> [usize; 3] {
    let mut counts = [0usize; 3];
    for finding in &report.findings {
        match finding.rule().severity {
            "high" => counts[0] += 1,
            "medium" => counts[1] += 1,
            "low" => counts[2] += 1,
            _ => {}
        }
    }
    counts
}

pub fn rule_counts(report: &Report) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for finding in &report.findings {
        if let Some(slot) = counts.iter_mut().find(|(id, _)| id == &finding.rule_id) {
            slot.1 += 1;
        } else {
            counts.push((finding.rule_id.clone(), 1));
        }
    }
    counts.sort_by(|a, b| {
        let a_order = rule_by_id(&a.0)
            .and_then(|r| severity_order(r.severity))
            .unwrap_or(0);
        let b_order = rule_by_id(&b.0)
            .and_then(|r| severity_order(r.severity))
            .unwrap_or(0);
        b_order.cmp(&a_order).then_with(|| a.0.cmp(&b.0))
    });
    counts
}

pub fn mode_label(report: &Report) -> String {
    if report.mode == "diff" {
        if let Some(ref_) = &report.ref_ {
            if !ref_.is_empty() {
                return format!("diff {}", ref_);
            }
        }
    }
    report.mode.clone()
}

fn change_word(report: &Report) -> &'static str {
    if report.mode == "paths" {
        "scanned"
    } else {
        "changed"
    }
}

// --------------------------------------------------------------------------- text

pub fn render_text(report: &Report, color: bool) -> String {
    let mut lines: Vec<String> = Vec::new();
    let counts = severity_counts(report);
    let total = report.findings.len();
    let mut header = format!(
        "git-agent-guard {} · mode: {} · {} file(s) {}",
        VERSION,
        mode_label(report),
        report.files_count(),
        change_word(report)
    );
    if report.diff_available {
        header += &format!(
            " · {} line(s) added · {} line(s) deleted",
            report.added_total, report.deleted_total
        );
    } else {
        header += &format!(" · {} line(s) read", report.added_total);
    }
    lines.push(header);
    lines.push(String::new());

    let status = paint(&report.status.to_uppercase(), &report.status, color);
    if report.changes.is_empty() {
        lines.push("No changes to check.".to_string());
        lines.push(String::new());
    }
    if total == 0 {
        lines.push(format!(
            "Summary: no findings · fail-on: {} → {}",
            report.fail_on, status
        ));
    } else {
        lines.push(format!(
            "Summary: {} finding(s) — {} high, {} medium, {} low · fail-on: {} → {}",
            total, counts[0], counts[1], counts[2], report.fail_on, status
        ));
        lines.push(String::new());
        for (rule_id, count) in rule_counts(report) {
            let rule = rule_by_id(&rule_id).expect("known rule");
            let label = paint(&format!("{:<6}", rule.severity), rule.severity, color);
            lines.push(format!(
                "  {} {:<28} {} x{}",
                rule.id, rule.name, label, count
            ));
        }
        lines.push(String::new());
        for finding in &report.findings {
            let rule = finding.rule();
            let tag = paint(&format!("[{:<6}]", rule.severity), rule.severity, color);
            let mut location = match finding.line {
                Some(line) if line != 0 => format!("{}:{}", finding.path, line),
                _ => finding.path.clone(),
            };
            if rule.id == "GAG102" {
                if let Some(pattern) = &finding.pattern {
                    location += &format!(" · {}", pattern);
                }
            }
            lines.push(format!(
                "  {} {} {} · {}",
                tag, finding.rule_id, rule.name, location
            ));
            lines.push(format!("           {}", finding.message));
            if !finding.evidence.is_empty() {
                lines.push(format!("           evidence: {}", finding.evidence));
            }
            lines.push(format!("           fix: {}", rule.fix));
        }
    }

    lines.push(String::new());
    if report.exit_code == 1 {
        lines.push(format!(
            "Result: BLOCKED — {} finding(s) at or above '{}' (exit 1)",
            failing_count(report),
            report.fail_on
        ));
    } else {
        lines.push(format!(
            "Result: PASS — 0 finding(s) at or above '{}' (exit 0)",
            report.fail_on
        ));
    }
    lines.join("\n") + "\n"
}

// --------------------------------------------------------------------------- markdown

pub fn md_cell(text: &str, limit: usize) -> String {
    let mut collapsed = collapse_whitespace(text);
    if char_len(&collapsed) > limit {
        collapsed = format!("{}…", take_chars(&collapsed, limit - 1));
    }
    collapsed.replace('|', "\\|").replace('`', "'")
}

pub fn render_markdown(report: &Report) -> String {
    let counts = severity_counts(report);
    let total = report.findings.len();
    let headline = if report.status == "blocked" {
        "⛔ BLOCKED"
    } else {
        "✅ PASS"
    };
    let mut stats = format!("{} file(s) {}", report.files_count(), change_word(report));
    if report.diff_available {
        stats += &format!(
            " · {} line(s) added · {} line(s) deleted",
            report.added_total, report.deleted_total
        );
    }
    let mut lines: Vec<String> = vec![
        format!("## git-agent-guard: {} ({} finding(s))", headline, total),
        String::new(),
        format!(
            "`mode: {}` · {} · fail-on `{}` · exit `{}`",
            mode_label(report),
            stats,
            report.fail_on,
            report.exit_code
        ),
        String::new(),
        "| Severity | Count |".to_string(),
        "|---|---|".to_string(),
        format!("| 🔴 high | {} |", counts[0]),
        format!("| 🟠 medium | {} |", counts[1]),
        format!("| 🟡 low | {} |", counts[2]),
    ];
    if total > 0 {
        lines.push(String::new());
        lines.push("### Findings by rule".to_string());
        lines.push(String::new());
        lines.push("| Rule | Severity | Count | What it catches |".to_string());
        lines.push("|---|---|---|---|".to_string());
        for (rule_id, count) in rule_counts(report) {
            let rule = rule_by_id(&rule_id).expect("known rule");
            lines.push(format!(
                "| `{}` {} | {} {} | {} | {} |",
                rule.id,
                rule.name,
                severity_icon(rule.severity),
                rule.severity,
                count,
                md_cell(rule.summary, 110)
            ));
        }
        lines.push(String::new());
        lines.push("### Findings".to_string());
        lines.push(String::new());
        lines.push("| Severity | Rule | Location | Message | Evidence (masked) |".to_string());
        lines.push("|---|---|---|---|---|".to_string());
        for finding in &report.findings {
            let rule = finding.rule();
            let mut location = match finding.line {
                Some(line) if line != 0 => format!("{}:{}", finding.path, line),
                _ => finding.path.clone(),
            };
            if rule.id == "GAG102" {
                if let Some(pattern) = &finding.pattern {
                    location += &format!(" ({})", pattern);
                }
            }
            let evidence = if !finding.evidence.is_empty() {
                format!("`{}`", md_cell(&finding.evidence, 70))
            } else {
                "—".to_string()
            };
            lines.push(format!(
                "| {} {} | `{}` {} | `{}` | {} | {} |",
                severity_icon(rule.severity),
                rule.severity,
                finding.rule_id,
                rule.name,
                md_cell(&location, 80),
                md_cell(&finding.message, 140),
                evidence
            ));
        }
    }
    if !report.changes.is_empty() {
        lines.push(String::new());
        lines.push("### Changed files".to_string());
        lines.push(String::new());
        lines.push("| File | Status | +lines | -lines | Size | Binary |".to_string());
        lines.push("|---|---|---|---|---|---|".to_string());
        let mut changes: Vec<&crate::gitio::Change> = report.changes.iter().collect();
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        for change in changes {
            lines.push(format!(
                "| `{}` | {} | {} | {} | {} B | {} |",
                md_cell(&change.path, 70),
                change.status,
                change.added_lines.len(),
                change.deleted_lines,
                change.size,
                if change.is_binary { "yes" } else { "no" }
            ));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

// --------------------------------------------------------------------------- json

fn finding_to_json(finding: &Finding) -> JsonValue {
    let rule = finding.rule();
    JsonValue::obj(vec![
        ("rule", JsonValue::str(finding.rule_id.clone())),
        ("name", JsonValue::str(rule.name)),
        ("severity", JsonValue::str(rule.severity)),
        ("category", JsonValue::str(rule.category)),
        ("path", JsonValue::str(finding.path.clone())),
        (
            "line",
            match finding.line {
                Some(line) => JsonValue::Int(line as i64),
                None => JsonValue::Null,
            },
        ),
        ("pattern", JsonValue::opt_string(finding.pattern.as_ref())),
        ("match", JsonValue::opt_string(finding.matched.as_ref())),
        ("message", JsonValue::str(finding.message.clone())),
        ("evidence", JsonValue::str(finding.evidence.clone())),
        ("hint", JsonValue::str(rule.fix)),
    ])
}

pub fn report_to_dict(report: &Report) -> JsonValue {
    let counts = severity_counts(report);
    let by_rule: Vec<JsonValue> = rule_counts(report)
        .into_iter()
        .map(|(rule_id, count)| {
            let rule = rule_by_id(&rule_id).expect("known rule");
            JsonValue::obj(vec![
                ("id", JsonValue::str(rule.id)),
                ("name", JsonValue::str(rule.name)),
                ("severity", JsonValue::str(rule.severity)),
                ("count", JsonValue::Int(count as i64)),
            ])
        })
        .collect();
    let mut changes: Vec<&crate::gitio::Change> = report.changes.iter().collect();
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    let changes_json: Vec<JsonValue> = changes
        .into_iter()
        .map(|change| {
            JsonValue::obj(vec![
                ("path", JsonValue::str(change.path.clone())),
                ("status", JsonValue::str(change.status.clone())),
                ("old_path", JsonValue::opt_string(change.old_path.as_ref())),
                (
                    "added_lines",
                    JsonValue::Int(change.added_lines.len() as i64),
                ),
                ("deleted_lines", JsonValue::Int(change.deleted_lines as i64)),
                ("size", JsonValue::Int(change.size as i64)),
                ("binary", JsonValue::Bool(change.is_binary)),
            ])
        })
        .collect();
    JsonValue::obj(vec![
        ("tool", JsonValue::str("git-agent-guard")),
        ("version", JsonValue::str(VERSION)),
        ("mode", JsonValue::str(report.mode.clone())),
        ("ref", JsonValue::opt_string(report.ref_.as_ref())),
        ("fail_on", JsonValue::str(report.fail_on.clone())),
        ("status", JsonValue::str(report.status.clone())),
        ("exit_code", JsonValue::Int(report.exit_code as i64)),
        (
            "summary",
            JsonValue::obj(vec![
                ("files", JsonValue::Int(report.files_count() as i64)),
                ("findings", JsonValue::Int(report.findings.len() as i64)),
                ("failing", JsonValue::Int(failing_count(report) as i64)),
                (
                    "by_severity",
                    JsonValue::obj(vec![
                        ("high", JsonValue::Int(counts[0] as i64)),
                        ("medium", JsonValue::Int(counts[1] as i64)),
                        ("low", JsonValue::Int(counts[2] as i64)),
                    ]),
                ),
                ("by_rule", JsonValue::arr(by_rule)),
                ("added_lines", JsonValue::Int(report.added_total as i64)),
                ("deleted_lines", JsonValue::Int(report.deleted_total as i64)),
            ]),
        ),
        ("changes", JsonValue::arr(changes_json)),
        (
            "findings",
            JsonValue::arr(report.findings.iter().map(finding_to_json).collect()),
        ),
    ])
}

pub fn render_json(report: &Report) -> String {
    dump_pretty(&report_to_dict(report)) + "\n"
}

// --------------------------------------------------------------------------- rule catalog

pub fn render_rules_text(rules: &[&Rule]) -> String {
    let mut lines = vec![
        format!("git-agent-guard {} · {} rules", VERSION, rules.len()),
        String::new(),
    ];
    lines.push(format!(
        "{:<7} {:<8} {:<10} {:<24} Summary",
        "ID", "Severity", "Category", "Name"
    ));
    lines.push(format!(
        "{} {} {} {} {}",
        "-".repeat(7),
        "-".repeat(8),
        "-".repeat(10),
        "-".repeat(24),
        "-".repeat(40)
    ));
    for rule in rules {
        lines.push(format!(
            "{:<7} {:<8} {:<10} {:<24} {}",
            rule.id, rule.severity, rule.category, rule.name, rule.summary
        ));
    }
    lines.push(String::new());
    lines.push("Each hit prints a fix hint; silence a rule with --ignore-rule <ID>.".to_string());
    lines.join("\n") + "\n"
}

pub fn render_rules_markdown(rules: &[&Rule]) -> String {
    let mut lines = vec![
        format!("## git-agent-guard rules ({})", rules.len()),
        String::new(),
        "| ID | Severity | Category | Rule | What it catches |".to_string(),
        "|---|---|---|---|---|".to_string(),
    ];
    for rule in rules {
        lines.push(format!(
            "| `{}` | {} {} | {} | {} | {} |",
            rule.id,
            severity_icon(rule.severity),
            rule.severity,
            rule.category,
            rule.name,
            md_cell(rule.summary, 110)
        ));
    }
    lines.push(String::new());
    lines.join("\n")
}

pub fn render_rules_json(rules: &[&Rule]) -> String {
    let payload = JsonValue::obj(vec![
        ("tool", JsonValue::str("git-agent-guard")),
        ("version", JsonValue::str(VERSION)),
        (
            "rules",
            JsonValue::arr(
                rules
                    .iter()
                    .map(|rule| {
                        JsonValue::obj(vec![
                            ("id", JsonValue::str(rule.id)),
                            ("name", JsonValue::str(rule.name)),
                            ("severity", JsonValue::str(rule.severity)),
                            ("category", JsonValue::str(rule.category)),
                            ("summary", JsonValue::str(rule.summary)),
                            ("why", JsonValue::str(rule.why)),
                            ("fix", JsonValue::str(rule.fix)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    dump_pretty(&payload) + "\n"
}

/// Select rules at or above `severity` (None keeps every rule).
pub fn select_rules(severity: Option<&str>) -> Vec<&'static Rule> {
    match severity {
        None => RULES.iter().collect(),
        Some(level) => {
            let threshold = severity_order(level).unwrap_or(0);
            RULES
                .iter()
                .filter(|rule| severity_order(rule.severity).unwrap_or(0) >= threshold)
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gitio::Change;
    use crate::scanning::{build_report, synthetic_change, GuardConfig};

    const FAKE_OPENAI: &str = concat!("sk-example-", "NOT-REAL-0000");

    fn scan_lines(lines: &[&str]) -> Report {
        let change = synthetic_change("src/example.py", lines);
        build_report(
            "paths",
            None,
            vec![change],
            &GuardConfig::default(),
            false,
            &|_| None,
        )
    }

    fn staged_report(lines: &[&str], cfg: GuardConfig) -> Report {
        let changes = vec![
            Change {
                path: "src/app.py".to_string(),
                status: "M".to_string(),
                added_lines: lines
                    .iter()
                    .enumerate()
                    .map(|(i, line)| (i + 1, line.to_string()))
                    .collect(),
                deleted_lines: 120,
                size: 64,
                ..Default::default()
            },
            Change {
                path: "assets/logo.bin".to_string(),
                status: "A".to_string(),
                size: 2048,
                is_binary: true,
                ..Default::default()
            },
        ];
        build_report("staged", None, changes, &cfg, true, &|_| Some(500))
    }

    #[test]
    fn render_text_blocked() {
        let report = scan_lines(&["# TODO: finish", &format!("key = \"{}\"", FAKE_OPENAI)]);
        let text = render_text(&report, false);
        assert!(text.contains(&format!("git-agent-guard {}", VERSION)));
        assert!(text.contains(
            "Summary: 2 finding(s) — 1 high, 1 medium, 0 low · fail-on: medium → BLOCKED"
        ));
        assert!(text.contains("GAG102 credential-pattern"));
        assert!(text.contains("GAG301 todo-stub"));
        assert!(text.contains("Result: BLOCKED — 2 finding(s) at or above 'medium' (exit 1)"));
        assert!(!text.contains("\x1b["));
        assert!(text.contains("fix:"));
    }

    #[test]
    fn render_text_pass() {
        let report = scan_lines(&["x = 1", "y = 2"]);
        let text = render_text(&report, false);
        assert!(text.contains("Summary: no findings · fail-on: medium → PASS"));
        assert!(text.contains("Result: PASS — 0 finding(s) at or above 'medium' (exit 0)"));
    }

    #[test]
    fn render_text_no_changes() {
        let report = build_report(
            "staged",
            None,
            vec![],
            &GuardConfig::default(),
            true,
            &|_| None,
        );
        let text = render_text(&report, false);
        assert!(text.contains("No changes to check."));
        assert!(text.contains("0 file(s) changed"));
    }

    #[test]
    fn render_text_staged_header_with_counts() {
        let report = staged_report(&["x = 1", "y = 2"], GuardConfig::default());
        let text = render_text(&report, false);
        assert!(text
            .contains("mode: staged · 2 file(s) changed · 2 line(s) added · 120 line(s) deleted"));
    }

    #[test]
    fn render_text_diff_mode_label() {
        let report = build_report(
            "diff",
            Some("origin/main...HEAD"),
            vec![],
            &GuardConfig::default(),
            true,
            &|_| None,
        );
        let text = render_text(&report, false);
        assert!(text.contains("mode: diff origin/main...HEAD"));
    }

    #[test]
    fn render_text_paths_mode_label() {
        let report = scan_lines(&["x = 1"]);
        let text = render_text(&report, false);
        assert!(text.contains("mode: paths"));
        assert!(text.contains("1 file(s) scanned"));
        assert!(text.contains("line(s) read"));
    }

    #[test]
    fn render_text_color_toggle() {
        let report = scan_lines(&["# TODO: finish"]);
        let plain = render_text(&report, false);
        let colored = render_text(&report, true);
        assert!(!plain.contains("\x1b["));
        assert!(colored.contains("\x1b["));
        assert!(colored.contains("BLOCKED"));
    }

    #[test]
    fn render_text_credential_location_includes_pattern() {
        let report = scan_lines(&[&format!("OPENAI_API_KEY = \"{}\"", FAKE_OPENAI)]);
        let text = render_text(&report, false);
        assert!(text.contains("src/example.py:1 · openai-api-key"));
    }

    #[test]
    fn render_markdown_blocked_structure() {
        let report = staged_report(
            &["# TODO: finish", &format!("key = \"{}\"", FAKE_OPENAI)],
            GuardConfig::default(),
        );
        let markdown = render_markdown(&report);
        assert!(markdown.starts_with("## git-agent-guard: ⛔ BLOCKED (2 finding(s))"));
        assert!(markdown.contains("| Severity | Count |"));
        assert!(markdown.contains("### Findings by rule"));
        assert!(markdown.contains("### Findings"));
        assert!(markdown.contains("### Changed files"));
        assert!(markdown.contains("| `GAG102` credential-pattern |"));
        assert!(markdown.contains("sk-e…0000"));
        assert!(!markdown.contains(FAKE_OPENAI));
        assert!(markdown.contains("| `assets/logo.bin` | A |"));
        assert!(markdown.contains("| yes |"));
    }

    #[test]
    fn render_markdown_pass() {
        let report = scan_lines(&["x = 1"]);
        let markdown = render_markdown(&report);
        assert!(markdown.starts_with("## git-agent-guard: ✅ PASS (0 finding(s))"));
        assert!(!markdown.contains("### Findings by rule"));
    }

    #[test]
    fn render_markdown_escapes_pipes() {
        let report = scan_lines(&["# TODO: fix a | b"]);
        let markdown = render_markdown(&report);
        let row = markdown
            .lines()
            .find(|line| line.contains("GAG301") && line.starts_with("| 🟠"))
            .unwrap();
        assert!(row.contains("\\|"));
    }

    #[test]
    fn render_json_is_valid() {
        let report = staged_report(&["# TODO: finish"], GuardConfig::default());
        let payload = report_to_dict(&report);
        assert_eq!(
            payload.get("tool").unwrap().as_str(),
            Some("git-agent-guard")
        );
        let text = render_json(&report);
        assert!(text.ends_with("\n"));
        assert!(text.contains("\"version\": \""));
        let out = crate::json::dump_pretty(&payload);
        assert_eq!(out + "\n", text);
        // structural checks through the JSON value
        let summary = payload.get("summary").unwrap();
        assert_eq!(summary.get("files"), Some(&JsonValue::Int(2)));
        assert_eq!(summary.get("findings"), Some(&JsonValue::Int(1)));
        assert_eq!(summary.get("added_lines"), Some(&JsonValue::Int(1)));
        assert_eq!(summary.get("deleted_lines"), Some(&JsonValue::Int(120)));
        let findings = match payload.get("findings").unwrap() {
            JsonValue::Array(items) => items,
            _ => panic!("findings array"),
        };
        assert_eq!(findings.len(), 1);
        let keys: Vec<&str> = match &findings[0] {
            JsonValue::Object(entries) => entries.iter().map(|(k, _)| k.as_str()).collect(),
            _ => panic!("object"),
        };
        assert_eq!(
            keys,
            vec![
                "rule", "name", "severity", "category", "path", "line", "pattern", "match",
                "message", "evidence", "hint"
            ]
        );
        assert_eq!(findings[0].get("rule").unwrap().as_str(), Some("GAG301"));
    }

    #[test]
    fn json_finding_fields_for_credential() {
        let report = scan_lines(&[&format!("OPENAI_API_KEY = \"{}\"", FAKE_OPENAI)]);
        let payload = report_to_dict(&report);
        let findings = match payload.get("findings").unwrap() {
            JsonValue::Array(items) => items,
            _ => panic!("array"),
        };
        let finding = &findings[0];
        assert_eq!(finding.get("rule").unwrap().as_str(), Some("GAG102"));
        assert_eq!(
            finding.get("pattern").unwrap().as_str(),
            Some("openai-api-key")
        );
        assert_eq!(finding.get("match").unwrap().as_str(), Some("sk-e…0000"));
        assert_eq!(finding.get("line"), Some(&JsonValue::Int(1)));
        assert!(finding.get("hint").unwrap().as_str().unwrap().len() > 10);
    }

    #[test]
    fn rules_text_lists_every_rule() {
        let rules = select_rules(None);
        let text = render_rules_text(&rules);
        for rule in RULES {
            assert!(text.contains(rule.id));
            assert!(text.contains(rule.name));
        }
        assert!(text.contains(&format!("{} rules", RULES.len())));
    }

    #[test]
    fn rules_markdown_is_a_table() {
        let rules = select_rules(None);
        let markdown = render_rules_markdown(&rules);
        assert!(markdown.starts_with(&format!("## git-agent-guard rules ({})", RULES.len())));
        assert_eq!(markdown.matches("\n| `GAG").count(), RULES.len());
    }

    #[test]
    fn rules_json_lists_every_rule() {
        let rules = select_rules(None);
        let text = render_rules_json(&rules);
        assert!(text.contains("\"tool\": \"git-agent-guard\""));
        for rule in RULES {
            assert!(text.contains(&format!("\"id\": \"{}\"", rule.id)));
        }
        let first = text
            .lines()
            .skip_while(|l| !l.contains("\"rules\""))
            .nth(2)
            .unwrap();
        assert!(first.contains("\"id\""));
    }

    #[test]
    fn select_rules_filters_by_severity() {
        let high = select_rules(Some("high"));
        assert_eq!(high.len(), 4);
        assert!(high.iter().all(|r| r.severity == "high"));
        let medium = select_rules(Some("medium"));
        assert_eq!(medium.len(), 8);
        let low = select_rules(Some("low"));
        assert_eq!(low.len(), 10);
    }
}
