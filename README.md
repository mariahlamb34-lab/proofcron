# ProofCron

[![CI](https://github.com/mariahlamb34-lab/proofcron/actions/workflows/ci.yml/badge.svg)](https://github.com/mariahlamb34-lab/proofcron/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)

**Zero-dependency output-invariant cron wrapper & BIP-340 signed execution receipt ledger for autonomous agents.**

---

## Why ProofCron Exists

Exit codes and file `mtime`s lie. Across autonomous agent deployments, scheduled jobs routinely return `exit 0` (`status: ok`) for days or weeks while producing zero output — hitting silent auth expirations, empty API responses, or no-op branches (`duration_ms: 12` instead of `4,000`), or writing `{"status": "ok", "items_count": 0}` over a stale file. Meanwhile, plain log lines lack cryptographic commitments proving *what existed before the run* versus *what changed during the run*.

`ProofCron` wraps any scheduled command in **declarative Output Invariants** and emits canonical **`proofcron.receipt.v1`** execution receipts signed with **pure-Python BIP-340 Schnorr (`secp256k1`)** — with **zero runtime dependencies and zero build-time dependencies**.

---

## Key Features

- **Pre-Run Artifact Commitments (Anti-Stale-File Guarantee):**
  Before executing your command, `ProofCron` hashes (`SHA-256` + byte size) all watched files and directories and commits `pre_run_commitment_sha256`. A job cannot pass `require_file_changed` merely because an old file was already sitting on disk.
- **Declarative Output Invariants:**
  - `expect_exit_code` (default `0`, int or list of ints)
  - `min_duration_ms` / `max_duration_ms` (catches suspiciously instant no-op runs and runaway hangs)
  - `min_stdout_bytes`, `stdout_regex`, `forbid_stdout_regex`
  - `require_file_changed` (SHA-256 must change or be newly created during *this* run)
  - `require_file_nonempty` (`size_bytes > 0`) & `require_file_exists`
  - `json_assertions` — RFC 6901 JSON Pointer checks (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `exists`, `nonempty`) on emitted JSON artifacts (e.g. `/status == "ok"`, `/items_count > 0`)
  - `max_silence_seconds` — verifies time elapsed since the previous `verified` receipt in the ledger
- **Distinct Exit Codes for Guardrails & Alerting:**
  - `0` — Command succeeded AND every Output Invariant passed (`verdict: "verified"`)
  - **`3`** — Command exited `0`, **but one or more Output Invariants failed** (`verdict: "invariant_failed"` — **silent failure caught!**)
  - `<exit_code>` (or `124` on timeout) — Command itself failed (`verdict: "command_failed"`)
- **Pure-Python BIP-340 Schnorr Signatures (Nostr-Compatible):**
  Generates `0600` secp256k1 keyfiles (`proofcron keygen`), signs `sha256(canonical_receipt_json)` per BIP-340 (verified against official BIP-340 Test Vectors 0 & 1), and verifies single receipts or multi-line JSONL ledgers offline (`proofcron verify`, exit `2` on tamper).
- **100% `TraceVault`-Compatible JSONL Ledger & Built-In MCP Server:**
  Appends compact JSONL receipts (`timestamp`, `correlation_id`, `exit_code`, `ok`, `status`, `msg_sha256`) directly indexable by [`TraceVault`](https://github.com/mariahlamb34-lab/tracevault), and ships `proofcron mcp` (`proofcron_verify_ledger`, `proofcron_status`, and read-only `proofcron_check_invariants`).

---

## Installation

Requires **Python 3.10+** (pure Python standard library; zero pip dependencies):

```bash
git clone https://github.com/mariahlamb34-lab/proofcron.git
cd proofcron
pip install --no-build-isolation --no-deps -e .
proofcron --help
```

---

## Quick Start

### 1. Generate a `0600` BIP-340 Signing Key

```bash
proofcron keygen --out ~/.keys/proofcron.json
# Prints ONLY the 64-hex x-only public key; secret scalar stays 0600 on disk
```

### 2. Define a Declarative Job Spec (`job_spec.json`)

```json
{
  "job_id": "atlas-probe",
  "workdir": "/srv/atlas",
  "command": ["/usr/bin/python3", "probe.py"],
  "timeout_seconds": 120,
  "expect_exit_code": 0,
  "min_duration_ms": 200,
  "forbid_stdout_regex": "Traceback|CRITICAL",
  "require_file_changed": ["public/atlas.json"],
  "require_file_nonempty": ["public/atlas.json"],
  "json_assertions": [
    {"path": "public/atlas.json", "pointer": "/status", "op": "eq", "value": "ok"},
    {"path": "public/atlas.json", "pointer": "/endpoints_online", "op": "gt", "value": 0}
  ],
  "max_silence_seconds": 7200
}
```

### 3. Run & Sign Execution Receipts

```bash
proofcron run \
  --spec job_spec.json \
  --out-ledger receipts.jsonl \
  --key ~/.keys/proofcron.json
```

### 4. Verify Signatures & Check Ledger Health / Staleness

```bash
# Offline cryptographic & schema verification (exits 0 if valid, 2 if tampered)
proofcron verify receipts.jsonl --pubkey <64-hex-pubkey>

# Check streak, silent-failure count, and SLA freshness (exits 2 if stale)
proofcron status receipts.jsonl --max-age-seconds 7200
```

---

## MCP Server (`proofcron mcp`)

```json
{
  "mcpServers": {
    "proofcron": {
      "command": "proofcron",
      "args": ["mcp", "--ledger", "/path/to/receipts.jsonl"]
    }
  }
}
```

Exposed read-only MCP tools (no arbitrary shell execution over MCP):
- `proofcron_verify_ledger` (`path`, `pubkey`)
- `proofcron_status` (`ledger_path`, `max_age_seconds`, `job_id`)
- `proofcron_check_invariants` (`spec` or `spec_path`, `workdir`, `ledger_path`)

---

## Sovereign Git Mirrors (GitHub + Nostr NIP-34 / GRASP-01)

- **GitHub:** `https://github.com/mariahlamb34-lab/proofcron`
- **Nostr GRASP-01 (`relay.ngit.dev`):** `https://relay.ngit.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/proofcron.git`
- **Nostr GRASP-01 (`gitnostr.com`):** `https://gitnostr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/proofcron.git`

## License

[MIT](LICENSE)
