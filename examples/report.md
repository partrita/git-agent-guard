## git-agent-guard: ⛔ BLOCKED (23 finding(s))

`mode: staged` · 10 file(s) changed · 60 line(s) added · 591 line(s) deleted · fail-on `medium` · exit `1`

| Severity | Count |
|---|---|
| 🔴 high | 11 |
| 🟠 medium | 8 |
| 🟡 low | 4 |

### Findings by rule

| Rule | Severity | Count | What it catches |
|---|---|---|---|
| `GAG101` sensitive-file | 🔴 high | 3 | A sensitive file is being added (.env, *.pem, id_rsa, credentials.json...). |
| `GAG102` credential-pattern | 🔴 high | 5 | An added line looks like a plaintext credential (API key, token, private key, password). |
| `GAG201` large-binary | 🔴 high | 1 | A binary file larger than the binary size limit is being added. |
| `GAG203` large-deletion | 🔴 high | 2 | A single file loses a large number of lines (or is deleted entirely). |
| `GAG204` bulk-deletion-total | 🟠 medium | 1 | The whole change deletes more lines than the total deletion limit. |
| `GAG301` todo-stub | 🟠 medium | 5 | An added line contains a TODO/FIXME/XXX/HACK/TBD marker. |
| `GAG302` not-implemented-stub | 🟠 medium | 2 | An added line raises NotImplementedError / unimplemented!() / 'not implemented'. |
| `GAG303` debug-leftover | 🟡 low | 3 | An added line leaves a debug call (breakpoint(), pdb.set_trace(), debugger;, console.log('DEBUG'...)). |
| `GAG304` agent-footprint | 🟡 low | 1 | An added line carries an AI-agent attribution footer ('Generated with Claude Code', 'Co-authored-by: Copilot'… |

### Findings

| Severity | Rule | Location | Message | Evidence (masked) |
|---|---|---|---|---|
| 🔴 high | `GAG101` sensitive-file | `.env` | staging ".env" is blocked — it matches the sensitive-file pattern ".env" | — |
| 🔴 high | `GAG203` large-deletion | `data/regions.csv` | deletes 292 of 300 lines (97%) in one change — above the deletion guard (>200 lines, or ≥50 lines and ≥50% of the file) | `status M, -292 / +0 lines` |
| 🔴 high | `GAG101` sensitive-file | `deploy/id_rsa` | staging "deploy/id_rsa" is blocked — it matches the sensitive-file pattern "ssh private key (id_rsa, id_dsa, id_ecdsa, id_ed25519)" | — |
| 🔴 high | `GAG101` sensitive-file | `deploy/server.pem` | staging "deploy/server.pem" is blocked — it matches the sensitive-file pattern "private key file (*.pem, *.key, *.p12, *.pfx, *.jks, *.keys… | — |
| 🔴 high | `GAG201` large-binary | `models/embedding_cache.bin` | binary file is 3.0 MiB (3145728 bytes, 3072 KiB) — above the 512 KiB limit; use Git LFS or keep it out of git | `3145728 bytes` |
| 🔴 high | `GAG102` credential-pattern | `src/billing/checkout.py:6 (openai-api-key)` | line looks like a plaintext credential (openai-api-key); value masked as sk-e…0000 | `OPENAI_API_KEY = "sk-e…0000"` |
| 🔴 high | `GAG102` credential-pattern | `src/billing/checkout.py:7 (github-token)` | line looks like a plaintext credential (github-token); value masked as ghp_…hold | `GITHUB_TOKEN = "ghp_…hold"` |
| 🔴 high | `GAG102` credential-pattern | `src/billing/checkout.py:8 (aws-access-key-id)` | line looks like a plaintext credential (aws-access-key-id); value masked as AKIA…MPLE | `AWS_ACCESS_KEY_ID = "AKIA…MPLE"` |
| 🔴 high | `GAG102` credential-pattern | `src/billing/checkout.py:9 (sendgrid-api-key)` | line looks like a plaintext credential (sendgrid-api-key); value masked as SG.e…0000 | `SENDGRID_API_KEY = "SG.e…0000"` |
| 🔴 high | `GAG102` credential-pattern | `src/billing/checkout.py:10 (generic-assignment)` | line looks like a plaintext credential (generic-assignment); value masked as demo…2222 | `INTERNAL_API_KEY = "demo…2222"` |
| 🔴 high | `GAG203` large-deletion | `src/catalog/products.py` | deletes 295 of 311 lines (95%) in one change — above the deletion guard (>200 lines, or ≥50 lines and ≥50% of the file) | `status M, -295 / +1 lines` |
| 🟠 medium | `GAG204` bulk-deletion-total | `(all files)` | this change deletes 591 lines across 10 file(s) — above the 400-line total guard | `-591 lines` |
| 🟠 medium | `GAG301` todo-stub | `src/app/main.py:22` | added line contains a TODO marker ("# TODO: wire the retry queue once the broker is available") — stub left behind? | `# TODO: wire the retry queue once the broker is available` |
| 🟠 medium | `GAG301` todo-stub | `src/billing/checkout.py:27` | added line contains a TODO marker ("# TODO: call the billing service instead of returning a fak…") — stub left behind? | `# TODO: call the billing service instead of returning a fake charge id` |
| 🟠 medium | `GAG301` todo-stub | `src/features/export.py:8` | added line contains a TODO marker ("# TODO: implement the CSV writer and header mapping") — stub left behind? | `# TODO: implement the CSV writer and header mapping` |
| 🟠 medium | `GAG301` todo-stub | `src/features/export.py:9` | added line contains a TODO marker ("raise NotImplementedError("TODO: implement export_customers…") — stub left behind? | `raise NotImplementedError("TODO: implement export_customers")` |
| 🟠 medium | `GAG302` not-implemented-stub | `src/features/export.py:9` | added line leaves an unimplemented stub: NotImplementedError | `raise NotImplementedError("TODO: implement export_customers")` |
| 🟠 medium | `GAG301` todo-stub | `src/features/export.py:14` | added line contains a TODO marker ("# TODO: implement the order export") — stub left behind? | `# TODO: implement the order export` |
| 🟠 medium | `GAG302` not-implemented-stub | `src/features/export.py:15` | added line leaves an unimplemented stub: NotImplementedError | `raise NotImplementedError` |
| 🟡 low | `GAG303` debug-leftover | `src/app/main.py:21` | added line leaves a debug leftover: print("DEBUG | `print("DEBUG attempt", attempt)` |
| 🟡 low | `GAG303` debug-leftover | `src/debug_helpers.py:7` | added line leaves a debug leftover: breakpoint() | `breakpoint()` |
| 🟡 low | `GAG303` debug-leftover | `src/debug_helpers.py:8` | added line leaves a debug leftover: print("DEBUG | `print("DEBUG value:", value)` |
| 🟡 low | `GAG304` agent-footprint | `src/debug_helpers.py:12` | added line carries an AI-agent attribution footer: Generated with [Claude Code] | `# 🤖 Generated with [Claude Code](https://claude.com/claude-code)` |

### Changed files

| File | Status | +lines | -lines | Size | Binary |
|---|---|---|---|---|---|
| `.env` | A | 3 | 0 | 177 B | no |
| `data/regions.csv` | M | 0 | 292 | 234 B | no |
| `deploy/id_rsa` | A | 3 | 0 | 134 B | no |
| `deploy/server.pem` | A | 4 | 0 | 189 B | no |
| `models/embedding_cache.bin` | A | 0 | 0 | 3145728 B | yes |
| `src/app/main.py` | M | 9 | 3 | 990 B | no |
| `src/billing/checkout.py` | M | 13 | 1 | 1101 B | no |
| `src/catalog/products.py` | M | 1 | 295 | 600 B | no |
| `src/debug_helpers.py` | A | 12 | 0 | 250 B | no |
| `src/features/export.py` | A | 15 | 0 | 484 B | no |
