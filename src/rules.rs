//! Rule catalog, detection patterns and secret masking for git-agent-guard.
//!
//! Every rule has a stable ID (`GAG###`), a fixed severity, and a short
//! explanation plus fix hint. Detection patterns live here so they can be
//! unit-tested and reviewed in one place.

use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};

use crate::pytext::{char_len, py_strip, take_chars, take_last_chars};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub summary: &'static str,
    pub why: &'static str,
    pub fix: &'static str,
}

pub const SEVERITIES: [&str; 3] = ["high", "medium", "low"];

/// Severity ranking: high 3, medium 2, low 1.
pub fn severity_order(severity: &str) -> Option<u8> {
    match severity {
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        _ => None,
    }
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "GAG101",
        name: "sensitive-file",
        severity: "high",
        category: "secret",
        summary: "A sensitive file is being added (.env, *.pem, id_rsa, credentials.json...).",
        why: "Env files, private keys and credential files must never enter git history — deleting them later does not remove them from history.",
        fix: "Unstage it (git rm --cached <path>), add the path to .gitignore, and rotate the secret if it was ever real.",
    },
    Rule {
        id: "GAG102",
        name: "credential-pattern",
        severity: "high",
        category: "secret",
        summary: "An added line looks like a plaintext credential (API key, token, private key, password).",
        why: "Agents paste real or placeholder keys straight into code; once committed, a real key is compromised within minutes.",
        fix: "Move the value to an environment variable or secret store and rotate the key. Keep only obvious placeholders in tests.",
    },
    Rule {
        id: "GAG201",
        name: "large-binary",
        severity: "high",
        category: "size",
        summary: "A binary file larger than the binary size limit is being added.",
        why: "Committed binaries bloat the repository forever and slow every clone and fetch.",
        fix: "Keep it out of git, store it in Git LFS, or generate it at build time.",
    },
    Rule {
        id: "GAG202",
        name: "large-text",
        severity: "medium",
        category: "size",
        summary: "A text file larger than the text size limit is being added.",
        why: "Large generated blobs in text form (exports, logs, models) bloat history and review diffs.",
        fix: "Commit the generator or a small sample instead; keep large outputs in an artifact store.",
    },
    Rule {
        id: "GAG203",
        name: "large-deletion",
        severity: "high",
        category: "deletion",
        summary: "A single file loses a large number of lines (or is deleted entirely).",
        why: "Agents 'refactor' by rewriting files and silently drop working code; accidental mass deletion is hard to spot in review.",
        fix: "Review the deletion (git diff --cached -- <path>), restore what was lost (git checkout HEAD -- <path>), or split it into a deliberate commit.",
    },
    Rule {
        id: "GAG204",
        name: "bulk-deletion-total",
        severity: "medium",
        category: "deletion",
        summary: "The whole change deletes more lines than the total deletion limit.",
        why: "A large total deletion across many files is the signature of an agent wiping a project and rewriting it.",
        fix: "Inspect the diff summary (git diff --cached --stat), confirm every deletion is intended, or restore from HEAD.",
    },
    Rule {
        id: "GAG301",
        name: "todo-stub",
        severity: "medium",
        category: "stub",
        summary: "An added line contains a TODO/FIXME/XXX/HACK/TBD marker.",
        why: "Agents leave TODO stubs behind when they run out of context or budget; shipping them silently is often not intended.",
        fix: "Finish the work, or turn the TODO into a tracked issue and remove the marker.",
    },
    Rule {
        id: "GAG302",
        name: "not-implemented-stub",
        severity: "medium",
        category: "stub",
        summary: "An added line raises NotImplementedError / unimplemented!() / 'not implemented'.",
        why: "A stub that throws is a placeholder a model wrote to make the code look finished.",
        fix: "Implement the function, or leave it out of this commit until it is real.",
    },
    Rule {
        id: "GAG303",
        name: "debug-leftover",
        severity: "low",
        category: "hygiene",
        summary: "An added line leaves a debug call (breakpoint(), pdb.set_trace(), debugger;, console.log('DEBUG'...)).",
        why: "Debug leftovers pause execution or spam logs when the code reaches production.",
        fix: "Remove the debug statement before committing.",
    },
    Rule {
        id: "GAG304",
        name: "agent-footprint",
        severity: "low",
        category: "hygiene",
        summary: "An added line carries an AI-agent attribution footer ('Generated with Claude Code', 'Co-authored-by: Copilot'...).",
        why: "Tool attribution footers are noise in most repositories and sometimes not what the author wants to publish.",
        fix: "Remove the attribution line if it was not intentional.",
    },
];

pub fn rule_by_id(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|rule| rule.id == id)
}

pub fn rule_ids() -> Vec<&'static str> {
    RULES.iter().map(|rule| rule.id).collect()
}

fn build_regex(pattern: &str, case_insensitive: bool) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .build()
        .expect("valid built-in regex")
}

// --------------------------------------------------------------------------- sensitive files

static ENV_SAMPLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    build_regex(
        r"(?:^|/)\.env\.(?:example|sample|template|dist|defaults?)$",
        true,
    )
});

static SENSITIVE_FILE_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (".env", build_regex(r"(?:^|/)\.env(?:\.[^/]+)?$", true)),
        (
            "private key file (*.pem, *.key, *.p12, *.pfx, *.jks, *.keystore, *.ppk)",
            build_regex(r"\.(?:pem|key|p12|pfx|jks|keystore|ppk)$", true),
        ),
        (
            "ssh private key (id_rsa, id_dsa, id_ecdsa, id_ed25519)",
            build_regex(r"(?:^|/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$", true),
        ),
        (
            "credentials file",
            build_regex(
                r"(?:^|/)(?:credentials|secrets?)\.(?:json|ya?ml|toml|ini)$",
                true,
            ),
        ),
        (
            "dotfile credentials (.netrc, .npmrc, .pypirc)",
            build_regex(r"(?:^|/)(?:\.netrc|\.npmrc|\.pypirc)$", true),
        ),
        (
            "service account key",
            build_regex(r"service[-_ ]?account[^/]*\.json$", true),
        ),
    ]
});

/// Return the matching sensitive-file pattern label, or `None` when the path is fine.
pub fn sensitive_file_label(path: &str) -> Option<&'static str> {
    let normalized = path.replace('\\', "/");
    if ENV_SAMPLE_RE.is_match(&normalized) {
        return None;
    }
    for (label, pattern) in SENSITIVE_FILE_PATTERNS.iter() {
        if pattern.is_match(&normalized) {
            return Some(label);
        }
    }
    None
}

// --------------------------------------------------------------------------- credentials

pub struct CredPattern {
    pub name: &'static str,
    pub regex: Regex,
    /// 0 masks the whole match, 1 masks the named `value` capture group.
    pub mask_group: usize,
    /// generic-assignment: check the character before the match (Python lookbehind).
    pub lookbehind_alnum: bool,
}

static CREDENTIAL_PATTERNS: LazyLock<Vec<CredPattern>> = LazyLock::new(|| {
    vec![
        CredPattern {
            name: "private-key-block",
            regex: build_regex(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "anthropic-api-key",
            regex: build_regex(r"\bsk-ant-[A-Za-z0-9_-]{24,}", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "openai-api-key",
            regex: build_regex(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "github-token",
            regex: build_regex(
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b",
                false,
            ),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "aws-access-key-id",
            regex: build_regex(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "google-api-key",
            regex: build_regex(r"\bAIza[0-9A-Za-z_-]{30,}\b", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "slack-token",
            regex: build_regex(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "stripe-live-key",
            regex: build_regex(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "sendgrid-api-key",
            regex: build_regex(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "huggingface-token",
            regex: build_regex(r"\bhf_[A-Za-z0-9]{20,}\b", false),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "jwt",
            regex: build_regex(
                r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
                false,
            ),
            mask_group: 0,
            lookbehind_alnum: false,
        },
        CredPattern {
            name: "generic-assignment",
            regex: build_regex(
                r#"(api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|pwd)\b\s*[:=]\s*["'](?P<value>[^"'\s]{12,})["']"#,
                true,
            ),
            mask_group: 1,
            lookbehind_alnum: true,
        },
    ]
});

pub fn credential_patterns() -> &'static [CredPattern] {
    &CREDENTIAL_PATTERNS
}

/// Generic `password = "..."` assignments that are obviously placeholders are not flagged.
static PLACEHOLDER_VALUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    build_regex(
        r#"(example|placeholder|dummy|fake|not[_-]?real|changeme|change[_-]?me|your[_-]|xxx+|redacted|sample|test[_-]?key|todo|<[^>]+>|\$\{|\{\{|getenv|environ|process\.env|\*\*\*)"#,
        true,
    )
});

pub fn placeholder_value_re() -> &'static Regex {
    &PLACEHOLDER_VALUE_RE
}

/// Return a masked rendering of a secret: first/last `reveal` characters only.
pub fn mask_secret(value: &str, reveal: usize) -> String {
    let text = py_strip(value);
    let length = char_len(text);
    if length <= reveal * 2 {
        return "*".repeat(length.max(4));
    }
    format!(
        "{}…{}",
        take_chars(text, reveal),
        take_last_chars(text, reveal)
    )
}

// --------------------------------------------------------------------------- added-line patterns

static TODO_RE: LazyLock<Regex> =
    LazyLock::new(|| build_regex(r"\b(TODO|FIXME|XXX|HACK|TBD)\b", false));

pub fn todo_re() -> &'static Regex {
    &TODO_RE
}

static NOT_IMPLEMENTED_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        build_regex(r"\bNotImplementedError\b", false),
        build_regex(r"\bunimplemented!\s*\(", false),
        build_regex(r"\btodo!\s*\(", false),
        build_regex(
            r#"\bpanic!\s*\(\s*"(?:not implemented|unimplemented|todo)"#,
            true,
        ),
        build_regex(r#"throw new Error\s*\(\s*["']not implemented"#, true),
        build_regex(r"\braise NotImplemented\b", false),
    ]
});

static DEBUG_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        build_regex(r"\bbreakpoint\s*\(\s*\)", false),
        build_regex(r"\bpdb\.set_trace\s*\(", false),
        build_regex(r"^\s*import\s+pdb\b", false),
        build_regex(r"\bdebugger\s*;?\s*$", false),
        build_regex(r#"console\.log\s*\(\s*["'`]DEBUG"#, false),
        build_regex(r#"\bprint\s*\(\s*["'](?:DEBUG|XXX|TODO)"#, false),
    ]
});

static AGENT_FOOTPRINT_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        build_regex(r"Generated with \[?Claude Code\]?", true),
        build_regex(r"🤖\s*Generated with", true),
        build_regex(r"Generated by Copilot", true),
        build_regex(
            r"Co-[Aa]uthored-[Bb]y:.*\b(?:Copilot|Claude|Cursor|Codex|Devin)\b",
            true,
        ),
    ]
});

pub fn not_implemented_patterns() -> &'static [Regex] {
    &NOT_IMPLEMENTED_PATTERNS
}

pub fn debug_patterns() -> &'static [Regex] {
    &DEBUG_PATTERNS
}

pub fn agent_footprint_patterns() -> &'static [Regex] {
    &AGENT_FOOTPRINT_PATTERNS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_ids_and_names_are_unique() {
        let ids: HashSet<&str> = RULES.iter().map(|r| r.id).collect();
        let names: HashSet<&str> = RULES.iter().map(|r| r.name).collect();
        assert_eq!(ids.len(), RULES.len());
        assert_eq!(names.len(), RULES.len());
    }

    #[test]
    fn catalog_ids_follow_the_numbering_scheme() {
        for rule in RULES {
            assert_eq!(rule.id.len(), 6, "{}", rule.id);
            assert!(rule.id.starts_with("GAG"));
            assert!(
                rule.id[3..].chars().all(|c| c.is_ascii_digit()),
                "{}",
                rule.id
            );
        }
    }

    #[test]
    fn every_rule_is_valid_and_has_text() {
        for rule in RULES {
            assert!(severity_order(rule.severity).is_some(), "{}", rule.id);
            assert!(!rule.summary.is_empty());
            assert!(!rule.why.is_empty());
            assert!(!rule.fix.is_empty());
            assert!(!rule.category.is_empty());
        }
    }

    #[test]
    fn catalog_order_and_lookup() {
        let ids: Vec<&str> = RULES.iter().map(|r| r.id).collect();
        assert_eq!(
            ids,
            vec![
                "GAG101", "GAG102", "GAG201", "GAG202", "GAG203", "GAG204", "GAG301", "GAG302",
                "GAG303", "GAG304"
            ]
        );
        for rule in RULES {
            assert_eq!(rule_by_id(rule.id).unwrap().name, rule.name);
        }
        assert!(rule_by_id("GAG999").is_none());
    }

    #[test]
    fn severity_order_is_high_medium_low() {
        assert_eq!(SEVERITIES, ["high", "medium", "low"]);
        assert!(severity_order("high") > severity_order("medium"));
        assert!(severity_order("medium") > severity_order("low"));
    }

    #[test]
    fn mask_secret_keeps_only_edges() {
        assert_eq!(
            mask_secret(concat!("sk-example-", "NOT-REAL-0000"), 4),
            "sk-e…0000"
        );
        assert_eq!(mask_secret("abcdefghijklmnop", 2), "ab…op");
    }

    #[test]
    fn mask_secret_short_values_are_fully_masked() {
        assert_eq!(mask_secret("abc", 4), "****");
        assert_eq!(mask_secret("", 4), "****");
        assert_eq!(mask_secret("12345678", 4), "********");
        assert_eq!(mask_secret("123456789", 4), "1234…6789");
    }

    #[test]
    fn mask_secret_never_contains_the_middle() {
        let masked = mask_secret(concat!("sk-example-", "NOT-REAL-0000"), 4);
        assert!(!masked.contains("example"));
        assert!(!masked.contains("NOT-REAL"));
    }

    #[test]
    fn sensitive_paths_are_flagged() {
        let cases = [
            (".env", ".env"),
            ("config/.env.local", ".env"),
            ("apps/api/.env.production", ".env"),
            ("deploy/server.pem", "private key"),
            ("keys/tls.key", "private key"),
            ("certs/store.p12", "private key"),
            ("deploy/id_rsa", "ssh private key"),
            ("home/.ssh/id_ed25519", "ssh private key"),
            ("config/credentials.json", "credentials file"),
            ("secrets.yaml", "credentials file"),
            (".npmrc", "dotfile credentials"),
            ("gcp/service-account-prod.json", "service account key"),
        ];
        for (path, expected) in cases {
            let label = sensitive_file_label(path).unwrap_or_else(|| panic!("{path} not flagged"));
            assert!(label.contains(expected), "{path} -> {label}");
        }
    }

    #[test]
    fn safe_paths_are_not_flagged() {
        for path in [
            ".env.example",
            "config/.env.sample",
            ".env.template",
            "src/.env.dist",
            "deploy/id_rsa.pub",
            "README.md",
            "src/main.py",
            "docs/secrets-guide.md",
            "config/settings.json",
            "keys/public.crt",
        ] {
            assert_eq!(sensitive_file_label(path), None, "{path}");
        }
    }

    #[test]
    fn backslash_paths_are_normalised() {
        assert_eq!(
            sensitive_file_label("deploy\\server.pem"),
            Some("private key file (*.pem, *.key, *.p12, *.pfx, *.jks, *.keystore, *.ppk)")
        );
        assert_eq!(sensitive_file_label("config\\.env"), Some(".env"));
    }

    #[test]
    fn credential_patterns_match_their_samples() {
        let cases = [
            (
                concat!("sk-ant-", "example0000NOTREAL0000placeholder"),
                "anthropic-api-key",
            ),
            (concat!("sk-example-", "NOT-REAL-0000"), "openai-api-key"),
            (
                concat!("ghp_", "EXAMPLE0000NOTREAL0000placehold"),
                "github-token",
            ),
            (
                concat!("github_pat_", "EXAMPLE0000NOTREAL0000"),
                "github-token",
            ),
            (concat!("AKIA", "IOSFODNN7EXAMPLE"), "aws-access-key-id"),
            (
                concat!("AIza", "SyEXAMPLE0000NOTREAL0000placeholder00"),
                "google-api-key",
            ),
            (concat!("xoxb-", "example-0000-notreal"), "slack-token"),
            (concat!("sk_live_", "example0000NOTREAL"), "stripe-live-key"),
            (
                concat!("SG.", "exampleNOTREAL0000.placeholderNOTREAL00000000"),
                "sendgrid-api-key",
            ),
            (
                concat!("hf_", "EXAMPLE0000NOTREAL0000"),
                "huggingface-token",
            ),
            (
                concat!(
                    "eyJhbGciOiJIUzI1NiJ9.",
                    "eyJzdWIiOiJleGFtcGxlIn0.",
                    "EXAMPLE0000notREAL0000signature"
                ),
                "jwt",
            ),
            ("-----BEGIN RSA PRIVATE KEY-----", "private-key-block"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "private-key-block"),
        ];
        for (value, name) in cases {
            let pattern = credential_patterns()
                .iter()
                .find(|p| p.name == name)
                .unwrap();
            assert!(pattern.regex.is_match(value), "{name} should match");
        }
    }

    #[test]
    fn placeholder_regex_matches_obvious_words() {
        for value in [
            "example-value-12345",
            "PLACEHOLDER_0000",
            "dummy_token_value",
            "not_real_key_123",
        ] {
            assert!(placeholder_value_re().is_match(value), "{value}");
        }
        for value in ["correct-horse-battery", "s3cr3tValue99x"] {
            assert!(!placeholder_value_re().is_match(value), "{value}");
        }
    }

    #[test]
    fn todo_regex_is_case_sensitive() {
        assert!(todo_re().is_match("# TODO: x"));
        assert!(!todo_re().is_match("# todo list for later"));
        assert!(!todo_re().is_match("# SomethingToDoLater"));
    }
}
