from __future__ import annotations

import pytest
from conftest import (
    FAKE_ANTHROPIC,
    FAKE_AWS,
    FAKE_GITHUB,
    FAKE_GOOGLE,
    FAKE_HF,
    FAKE_JWT,
    FAKE_OPENAI,
    FAKE_SENDGRID,
    FAKE_SLACK,
    FAKE_STRIPE,
    rule_ids,
    scan_lines,
)

from git_agent_guard.rules import (
    CREDENTIAL_PATTERNS,
    PLACEHOLDER_VALUE_RE,
    TODO_RE,
    mask_secret,
    sensitive_file_label,
)

# --------------------------------------------------------------------------- masking


def test_mask_secret_keeps_only_edges():
    assert mask_secret(FAKE_OPENAI) == "sk-e…0000"
    assert mask_secret("abcdefghijklmnop", reveal=2) == "ab…op"


def test_mask_secret_short_values_are_fully_masked():
    assert mask_secret("abc") == "****"
    assert mask_secret("") == "****"
    assert mask_secret("12345678") == "********"
    assert mask_secret("123456789", reveal=4) == "1234…6789"


def test_mask_secret_output_never_contains_the_middle():
    masked = mask_secret(FAKE_OPENAI)
    assert "example" not in masked
    assert "NOT-REAL" not in masked


# --------------------------------------------------------------------------- sensitive files


@pytest.mark.parametrize(
    ("path", "expected"),
    [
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
    ],
)
def test_sensitive_paths_are_flagged(path: str, expected: str):
    label = sensitive_file_label(path)
    assert label is not None
    assert expected in label


@pytest.mark.parametrize(
    "path",
    [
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
    ],
)
def test_safe_paths_are_not_flagged(path: str):
    assert sensitive_file_label(path) is None


# --------------------------------------------------------------------------- credentials


@pytest.mark.parametrize(
    ("line", "expected_pattern"),
    [
        (f'OPENAI_API_KEY = "{FAKE_OPENAI}"', "openai-api-key"),
        (f'key = "{FAKE_ANTHROPIC}"', "anthropic-api-key"),
        (f'token: "{FAKE_GITHUB}"', "github-token"),
        ('token = "github_pat_EXAMPLE0000NOTREAL0000"', "github-token"),
        (f'aws = "{FAKE_AWS}"', "aws-access-key-id"),
        (f'g = "{FAKE_GOOGLE}"', "google-api-key"),
        (f'slack = "{FAKE_SLACK}"', "slack-token"),
        (f'stripe = "{FAKE_STRIPE}"', "stripe-live-key"),
        (f'sg = "{FAKE_SENDGRID}"', "sendgrid-api-key"),
        (f'hf = "{FAKE_HF}"', "huggingface-token"),
        (f'authorization = "Bearer {FAKE_JWT}"', "jwt"),
        ("-----BEGIN RSA PRIVATE KEY-----", "private-key-block"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "private-key-block"),
        ('INTERNAL_API_KEY = "demo-token-0000-1111-2222"', "generic-assignment"),
        ('db_password = "correct-horse-battery"', "generic-assignment"),
        ("password: 's3cr3tValue99x'", "generic-assignment"),
    ],
)
def test_credential_patterns_are_detected_and_masked(line: str, expected_pattern: str):
    report = scan_lines([line])
    findings = [f for f in report.findings if f.rule_id == "GAG102"]
    assert findings, f"no credential finding for: {line}"
    assert expected_pattern in [f.pattern for f in findings]
    finding = next(f for f in findings if f.pattern == expected_pattern)
    assert finding.match is not None
    assert finding.line == 1
    # the raw secret must never show up in the message or evidence
    raw_tail = line.split('"')[1] if '"' in line else line
    if len(raw_tail) > 16:
        assert raw_tail[6:16] not in finding.message
        assert raw_tail[6:16] not in finding.evidence


def test_each_provider_pattern_matches_its_dummy():
    samples = {
        "anthropic-api-key": FAKE_ANTHROPIC,
        "openai-api-key": FAKE_OPENAI,
        "github-token": FAKE_GITHUB,
        "aws-access-key-id": FAKE_AWS,
        "google-api-key": FAKE_GOOGLE,
        "slack-token": FAKE_SLACK,
        "stripe-live-key": FAKE_STRIPE,
        "sendgrid-api-key": FAKE_SENDGRID,
        "huggingface-token": FAKE_HF,
        "jwt": FAKE_JWT,
    }
    patterns = {name: regex for name, regex, _ in CREDENTIAL_PATTERNS}
    for name, value in samples.items():
        assert patterns[name].search(value), name


def test_specific_pattern_wins_over_generic_assignment():
    report = scan_lines([f'OPENAI_API_KEY = "{FAKE_OPENAI}"'])
    credential = [f for f in report.findings if f.rule_id == "GAG102"]
    assert len(credential) == 1
    assert credential[0].pattern == "openai-api-key"


def test_ambiguous_slack_style_value_is_not_double_reported():
    report = scan_lines([f'SLACK_BOT_TOKEN = "{FAKE_SLACK}"'])
    credential = [f for f in report.findings if f.rule_id == "GAG102"]
    assert len(credential) == 1
    assert credential[0].pattern == "slack-token"


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme123456"',
        'API_KEY = "your-api-key-here"',
        'api_key = "EXAMPLE_KEY_PLACEHOLDER"',
        'password = "dummy-password-123"',
        'secret = "${MY_SECRET_VALUE}"',
        'password = "{{ password }}"',
        'token = "TODO-put-real-token-here"',
        'password = "************"',
        'api_key = "xxxxxxxxxxxx"',
    ],
)
def test_generic_placeholders_are_skipped(line: str):
    report = scan_lines([line])
    assert "GAG102" not in rule_ids(report)


@pytest.mark.parametrize(
    "line",
    [
        "password = os.environ['DB_PASSWORD']",
        "api_key = getenv('API_KEY')",
        "const key = process.env.OPENAI_API_KEY;",
        "api_key = input('enter key: ')",
        "password_hash = bcrypt.hash(password)",
    ],
)
def test_safe_code_is_not_flagged(line: str):
    report = scan_lines([line])
    assert "GAG102" not in rule_ids(report)


def test_placeholder_regex_matches_obvious_words():
    for value in ("example-value-12345", "PLACEHOLDER_0000", "dummy_token_value", "not_real_key_123"):
        assert PLACEHOLDER_VALUE_RE.search(value), value


# --------------------------------------------------------------------------- TODO and stubs


@pytest.mark.parametrize("keyword", ["TODO", "FIXME", "XXX", "HACK", "TBD"])
def test_todo_markers_are_flagged(keyword: str):
    report = scan_lines([f"# {keyword}: finish this before release"])
    assert "GAG301" in rule_ids(report)
    finding = next(f for f in report.findings if f.rule_id == "GAG301")
    assert finding.pattern == keyword


@pytest.mark.parametrize(
    "line", ["# todo list for later", "# todos are lowercase here", "# SomethingToDoLater"]
)
def test_todo_matching_is_case_sensitive_on_word_boundaries(line: str):
    assert TODO_RE.search(line) is None
    assert "GAG301" not in rule_ids(scan_lines([line]))


@pytest.mark.parametrize(
    "line",
    [
        "raise NotImplementedError",
        'raise NotImplementedError("soon")',
        "unimplemented!();",
        'todo!("later");',
        'panic!("not implemented");',
        'throw new Error("Not implemented yet");',
        "raise NotImplemented",
    ],
)
def test_not_implemented_stubs_are_flagged(line: str):
    assert "GAG302" in rule_ids(scan_lines([line]))


@pytest.mark.parametrize(
    "line",
    [
        "    breakpoint()",
        "    pdb.set_trace()",
        "import pdb",
        "  debugger;",
        'console.log("DEBUG payload", payload);',
        'print("DEBUG retrying", attempt)',
        'print("TODO debug")',
    ],
)
def test_debug_leftovers_are_flagged(line: str):
    report = scan_lines([line])
    assert "GAG303" in rule_ids(report)
    finding = next(f for f in report.findings if f.rule_id == "GAG303")
    assert finding.rule.severity == "low"


@pytest.mark.parametrize(
    "line",
    [
        "# 🤖 Generated with [Claude Code](https://claude.com/claude-code)",
        "Co-Authored-By: Claude <noreply@anthropic.com>",
        "// Generated by Copilot",
        "Generated with Claude Code",
    ],
)
def test_agent_footprints_are_flagged(line: str):
    report = scan_lines([line])
    assert "GAG304" in rule_ids(report)


def test_plain_code_produces_no_findings():
    lines = [
        "def add(a: int, b: int) -> int:",
        '    """Return the sum of two integers."""',
        "    return a + b",
        "",
        "MAX_RETRIES = 3",
    ]
    report = scan_lines(lines)
    assert report.findings == []
    assert report.exit_code == 0
