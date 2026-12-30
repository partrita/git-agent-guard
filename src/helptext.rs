//! Verbatim `--help` texts and usage lines (argparse wording from v0.1.0).

pub const TOP_USAGE: &str = "usage: git-agent-guard [-h] [--version] <command> ...\n";

pub const TOP_HELP: &str = r#"usage: git-agent-guard [-h] [--version] <command> ...

Block AI-agent leftovers before they reach git history: TODO/FIXME stubs,
plaintext API keys (masked output), oversized binaries, mass deletions and
sensitive files. Zero runtime dependencies.

positional arguments:
  <command>
    check         scan staged changes, a diff range or files on disk
    install-hook  print the pre-commit hook script, or install it
    rules         list the built-in rules
    version       print the version

options:
  -h, --help      show this help message and exit
  --version       show program's version number and exit
"#;

pub const CHECK_USAGE: &str = r#"usage: git-agent-guard check [-h]
                             [--staged | --diff REF | --paths PATH [PATH ...]]
                             [--format {text,json,markdown}]
                             [--fail-on {high,medium,low}] [--output FILE]
                             [--quiet] [--no-color] [--ignore-rule RULE_ID]
                             [--max-binary-kb MAX_BINARY_KB]
                             [--max-text-kb MAX_TEXT_KB]
                             [--max-deleted-lines MAX_DELETED_LINES]
                             [--max-deletion-ratio MAX_DELETION_RATIO]
                             [--min-deletions-for-ratio MIN_DELETIONS_FOR_RATIO]
                             [--max-total-deleted MAX_TOTAL_DELETED]
"#;

pub const CHECK_HELP: &str = r#"usage: git-agent-guard check [-h]
                             [--staged | --diff REF | --paths PATH [PATH ...]]
                             [--format {text,json,markdown}]
                             [--fail-on {high,medium,low}] [--output FILE]
                             [--quiet] [--no-color] [--ignore-rule RULE_ID]
                             [--max-binary-kb MAX_BINARY_KB]
                             [--max-text-kb MAX_TEXT_KB]
                             [--max-deleted-lines MAX_DELETED_LINES]
                             [--max-deletion-ratio MAX_DELETION_RATIO]
                             [--min-deletions-for-ratio MIN_DELETIONS_FOR_RATIO]
                             [--max-total-deleted MAX_TOTAL_DELETED]

options:
  -h, --help            show this help message and exit
  --staged              scan what is staged for the next commit (default)
  --diff REF            scan `git diff REF` (e.g. HEAD~1, origin/main...HEAD)
  --paths PATH [PATH ...]
                        scan these files or directories from disk
  --format {text,json,markdown}
                        report format
  --fail-on {high,medium,low}
                        exit 1 when a finding at or above this severity exists
                        (default: medium)
  --output FILE         also write the report to FILE
  --quiet               do not print the report to stdout
  --no-color            disable ANSI colors in text output
  --ignore-rule RULE_ID
                        ignore a rule id, e.g. GAG303 (repeatable)
  --max-binary-kb MAX_BINARY_KB
                        binary size limit in KiB (default 512)
  --max-text-kb MAX_TEXT_KB
                        text size limit in KiB (default 1024)
  --max-deleted-lines MAX_DELETED_LINES
                        max deleted lines per file (default 200)
  --max-deletion-ratio MAX_DELETION_RATIO
                        max deleted share of a file (default 0.5)
  --min-deletions-for-ratio MIN_DELETIONS_FOR_RATIO
                        min deletions before the ratio rule applies
  --max-total-deleted MAX_TOTAL_DELETED
                        max deleted lines across the change (default 400)
"#;

pub const HOOK_USAGE: &str =
    "usage: git-agent-guard install-hook [-h] [--install] [--hooks-dir DIR]\n";

pub const HOOK_HELP: &str = r#"usage: git-agent-guard install-hook [-h] [--install] [--hooks-dir DIR]

options:
  -h, --help       show this help message and exit
  --install        write the hook into the hooks directory (never overwrites
                   an existing file)
  --hooks-dir DIR  hooks directory override instead of `git rev-parse --git-
                   path hooks`
"#;

pub const RULES_USAGE: &str = r#"usage: git-agent-guard rules [-h] [--format {text,json,markdown}]
                             [--severity {high,medium,low}]
"#;

pub const RULES_HELP: &str = r#"usage: git-agent-guard rules [-h] [--format {text,json,markdown}]
                             [--severity {high,medium,low}]

options:
  -h, --help            show this help message and exit
  --format {text,json,markdown}
  --severity {high,medium,low}
                        only show rules of this severity
"#;

pub const VERSION_USAGE: &str = "usage: git-agent-guard version [-h]\n";

pub const VERSION_HELP: &str = r#"usage: git-agent-guard version [-h]

options:
  -h, --help  show this help message and exit
"#;
