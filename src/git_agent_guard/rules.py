"""Rule catalog, detection patterns and secret masking for git-agent-guard.

Every rule has a stable ID (``GAG###``), a fixed severity, and a short
explanation plus fix hint. Detection patterns live here so they can be
unit-tested and reviewed in one place.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3}
SEVERITIES: tuple[str, ...] = ("high", "medium", "low")


@dataclass(frozen=True)
class Rule:
    """One guard rule."""

    id: str
    name: str
    severity: str
    category: str
    summary: str
    why: str
    fix: str


RULES: tuple[Rule, ...] = (
    Rule(
        id="GAG101",
        name="sensitive-file",
        severity="high",
        category="secret",
        summary="A sensitive file is being added (.env, *.pem, id_rsa, credentials.json...).",
        why="Env files, private keys and credential files must never enter git history — deleting them later does not remove them from history.",
        fix="Unstage it (git rm --cached <path>), add the path to .gitignore, and rotate the secret if it was ever real.",
    ),
    Rule(
        id="GAG102",
        name="credential-pattern",
        severity="high",
        category="secret",
        summary="An added line looks like a plaintext credential (API key, token, private key, password).",
        why="Agents paste real or placeholder keys straight into code; once committed, a real key is compromised within minutes.",
        fix="Move the value to an environment variable or secret store and rotate the key. Keep only obvious placeholders in tests.",
    ),
    Rule(
        id="GAG201",
        name="large-binary",
        severity="high",
        category="size",
        summary="A binary file larger than the binary size limit is being added.",
        why="Committed binaries bloat the repository forever and slow every clone and fetch.",
        fix="Keep it out of git, store it in Git LFS, or generate it at build time.",
    ),
    Rule(
        id="GAG202",
        name="large-text",
        severity="medium",
        category="size",
        summary="A text file larger than the text size limit is being added.",
        why="Large generated blobs in text form (exports, logs, models) bloat history and review diffs.",
        fix="Commit the generator or a small sample instead; keep large outputs in an artifact store.",
    ),
    Rule(
        id="GAG203",
        name="large-deletion",
        severity="high",
        category="deletion",
        summary="A single file loses a large number of lines (or is deleted entirely).",
        why="Agents 'refactor' by rewriting files and silently drop working code; accidental mass deletion is hard to spot in review.",
        fix="Review the deletion (git diff --cached -- <path>), restore what was lost (git checkout HEAD -- <path>), or split it into a deliberate commit.",
    ),
    Rule(
        id="GAG204",
        name="bulk-deletion-total",
        severity="medium",
        category="deletion",
        summary="The whole change deletes more lines than the total deletion limit.",
        why="A large total deletion across many files is the signature of an agent wiping a project and rewriting it.",
        fix="Inspect the diff summary (git diff --cached --stat), confirm every deletion is intended, or restore from HEAD.",
    ),
    Rule(
        id="GAG301",
        name="todo-stub",
        severity="medium",
        category="stub",
        summary="An added line contains a TODO/FIXME/XXX/HACK/TBD marker.",
        why="Agents leave TODO stubs behind when they run out of context or budget; shipping them silently is often not intended.",
        fix="Finish the work, or turn the TODO into a tracked issue and remove the marker.",
    ),
    Rule(
        id="GAG302",
        name="not-implemented-stub",
        severity="medium",
        category="stub",
        summary="An added line raises NotImplementedError / unimplemented!() / 'not implemented'.",
        why="A stub that throws is a placeholder a model wrote to make the code look finished.",
        fix="Implement the function, or leave it out of this commit until it is real.",
    ),
    Rule(
        id="GAG303",
        name="debug-leftover",
        severity="low",
        category="hygiene",
        summary="An added line leaves a debug call (breakpoint(), pdb.set_trace(), debugger;, console.log('DEBUG'...)).",
        why="Debug leftovers pause execution or spam logs when the code reaches production.",
        fix="Remove the debug statement before committing.",
    ),
    Rule(
        id="GAG304",
        name="agent-footprint",
        severity="low",
        category="hygiene",
        summary="An added line carries an AI-agent attribution footer ('Generated with Claude Code', 'Co-authored-by: Copilot'...).",
        why="Tool attribution footers are noise in most repositories and sometimes not what the author wants to publish.",
        fix="Remove the attribution line if it was not intentional.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


# --------------------------------------------------------------------------- sensitive files

ENV_SAMPLE_RE = re.compile(r"(?:^|/)\.env\.(?:example|sample|template|dist|defaults?)$", re.IGNORECASE)

SENSITIVE_FILE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (".env", re.compile(r"(?:^|/)\.env(?:\.[^/]+)?$", re.IGNORECASE)),
    (
        "private key file (*.pem, *.key, *.p12, *.pfx, *.jks, *.keystore, *.ppk)",
        re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore|ppk)$", re.IGNORECASE),
    ),
    (
        "ssh private key (id_rsa, id_dsa, id_ecdsa, id_ed25519)",
        re.compile(r"(?:^|/)(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$", re.IGNORECASE),
    ),
    (
        "credentials file",
        re.compile(r"(?:^|/)(?:credentials|secrets?)\.(?:json|ya?ml|toml|ini)$", re.IGNORECASE),
    ),
    (
        "dotfile credentials (.netrc, .npmrc, .pypirc)",
        re.compile(r"(?:^|/)(?:\.netrc|\.npmrc|\.pypirc)$", re.IGNORECASE),
    ),
    ("service account key", re.compile(r"service[-_ ]?account[^/]*\.json$", re.IGNORECASE)),
)


def sensitive_file_label(path: str) -> str | None:
    """Return the matching sensitive-file pattern label, or ``None`` when the path is fine."""

    normalized = path.replace("\\", "/")
    if ENV_SAMPLE_RE.search(normalized):
        return None
    for label, pattern in SENSITIVE_FILE_PATTERNS:
        if pattern.search(normalized):
            return label
    return None


# --------------------------------------------------------------------------- credentials

# (pattern name, regex, mask_group) — mask_group 0 masks the whole match, 1 masks capture group 1.
CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    ("private-key-block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"), 0),
    ("anthropic-api-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{24,}"), 0),
    ("openai-api-key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"), 0),
    (
        "github-token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        0,
    ),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), 0),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), 0),
    ("stripe-live-key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"), 0),
    ("sendgrid-api-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"), 0),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), 0),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 0),
    (
        "generic-assignment",
        re.compile(
            r"""(?i)(?<![A-Za-z0-9])(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|"""
            r"""client[_-]?secret|password|passwd|pwd)\b\s*[:=]\s*["'](?P<value>[^"'\s]{12,})["']"""
        ),
        1,
    ),
)

# Generic `password = "..."` assignments that are obviously placeholders are not flagged.
PLACEHOLDER_VALUE_RE = re.compile(
    r"""(?i)(example|placeholder|dummy|fake|not[_-]?real|changeme|change[_-]?me|your[_-]|xxx+|redacted|"""
    r"""sample|test[_-]?key|todo|<[^>]+>|\$\{|\{\{|getenv|environ|process\.env|\*\*\*)"""
)


def mask_secret(value: str, reveal: int = 4) -> str:
    """Return a masked rendering of a secret: first/last ``reveal`` characters only."""

    text = value.strip()
    if len(text) <= reveal * 2:
        return "*" * max(len(text), 4)
    return f"{text[:reveal]}…{text[-reveal:]}"


# --------------------------------------------------------------------------- added-line patterns

TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK|TBD)\b")

NOT_IMPLEMENTED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bNotImplementedError\b"),
    re.compile(r"\bunimplemented!\s*\("),
    re.compile(r"\btodo!\s*\("),
    re.compile(r"\bpanic!\s*\(\s*\"(?:not implemented|unimplemented|todo)", re.IGNORECASE),
    re.compile(r"throw new Error\s*\(\s*[\"']not implemented", re.IGNORECASE),
    re.compile(r"\braise NotImplemented\b"),
)

DEBUG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bbreakpoint\s*\(\s*\)"),
    re.compile(r"\bpdb\.set_trace\s*\("),
    re.compile(r"^\s*import\s+pdb\b"),
    re.compile(r"\bdebugger\s*;?\s*$"),
    re.compile(r"console\.log\s*\(\s*[\"'`]DEBUG"),
    re.compile(r"\bprint\s*\(\s*[\"'](?:DEBUG|XXX|TODO)"),
)

AGENT_FOOTPRINT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Generated with \[?Claude Code\]?", re.IGNORECASE),
    re.compile(r"🤖\s*Generated with", re.IGNORECASE),
    re.compile(r"Generated by Copilot", re.IGNORECASE),
    re.compile(r"Co-[Aa]uthored-[Bb]y:.*\b(?:Copilot|Claude|Cursor|Codex|Devin)\b", re.IGNORECASE),
)
