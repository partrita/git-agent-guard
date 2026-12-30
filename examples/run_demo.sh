#!/usr/bin/env bash
# Reproduce examples/report.{txt,md,json}, examples/pass_report.txt and examples/pre-commit.sample.
#
# Builds a throwaway git repository, commits a clean baseline, stages a realistic
# "AI agent commit" (TODO stubs, placeholder keys, a 3 MiB binary, two mass deletions,
# sensitive files) and runs git-agent-guard on it. The blocked run must exit 1.
#
# Usage:
#   examples/run_demo.sh
#   GIT_AGENT_GUARD="/path/to/git-agent-guard" examples/run_demo.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
SCENARIO="$HERE/scenario"
if [ -n "${GIT_AGENT_GUARD:-}" ]; then
  GUARD="$GIT_AGENT_GUARD"
elif [ -x "$REPO/target/x86_64-unknown-linux-musl/release/git-agent-guard" ]; then
  GUARD="$REPO/target/x86_64-unknown-linux-musl/release/git-agent-guard"
elif [ -x "$REPO/target/release/git-agent-guard" ]; then
  GUARD="$REPO/target/release/git-agent-guard"
else
  GUARD="git-agent-guard"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------- 1. clean baseline commit ------------------------------------------------
cp -R "$SCENARIO/baseline/." "$WORK/"
python3 - "$WORK" <<'PY'
import pathlib
import sys

work = pathlib.Path(sys.argv[1])

# 300-line regions table
rows = ["region_code,region_name,country,latency_tier"]
for i in range(1, 300):
    rows.append(f"REG-{i:03d},Demo Region {i},KR,{(i % 5) + 1}")
(work / "data").mkdir(parents=True, exist_ok=True)
(work / "data" / "regions.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")

# ~310-line product catalogue the "agent" will later rewrite
lines = ['"""Product catalogue (generated baseline for the demo)."""', "", "PRODUCTS = ["]
for i in range(1, 300):
    lines.append(
        f'    {{"sku": "SKU-{i:04d}", "name": "Demo product {i}", "price_cents": {(i * 7) % 9000 + 100}}},'
    )
lines += [
    "]",
    "",
    "",
    "def find(sku: str):",
    '    """Return the product with this SKU, or None."""',
    "    for product in PRODUCTS:",
    '        if product["sku"] == sku:',
    "            return product",
    "    return None",
    "",
]
(work / "src" / "catalog").mkdir(parents=True, exist_ok=True)
(work / "src" / "catalog" / "products.py").write_text("\n".join(lines), encoding="utf-8")
PY

cd "$WORK"
git init -q -b main
git config user.email "demo@example.invalid"
git config user.name "demo"
git add -A
git -c commit.gpgsign=false commit -qm "baseline"

# ---------- 2. stage the "agent commit" ---------------------------------------------
cp -R "$SCENARIO/agent_commit/." "$WORK/"
python3 - "$WORK" <<'PY'
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
blob = bytes(range(256)) * 12288  # 3 MiB, contains NUL bytes -> binary
(work / "models").mkdir(exist_ok=True)
(work / "models" / "embedding_cache.bin").write_bytes(blob)
PY
git add -A

blocked=0
"$GUARD" check --staged --quiet --format text --output "$HERE/report.txt" || blocked=$?
if [ "$blocked" -ne 1 ]; then
  echo "error: expected exit 1 from the blocked demo, got $blocked" >&2
  exit 1
fi
"$GUARD" check --staged --quiet --format markdown --output "$HERE/report.md" || true
"$GUARD" check --staged --quiet --format json --output "$HERE/report.json" || true
"$GUARD" install-hook > "$HERE/pre-commit.sample" 2>/dev/null

# ---------- 3. clean pass: stage only one tidy new file ----------------------------
git reset -q
cat > src/utils_format.py <<'EOF'
"""Small formatting helpers added in a clean follow-up commit."""

from __future__ import annotations


def format_cents(cents: int) -> str:
    """Format an amount in cents as a dollar string."""
    return f"${cents / 100:.2f}"
EOF
git add src/utils_format.py
"$GUARD" check --staged --quiet --format text --output "$HERE/pass_report.txt"

echo "wrote report.txt, report.md, report.json, pass_report.txt and pre-commit.sample to $HERE"
