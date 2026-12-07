# ProofCron

[![CI](https://github.com/mariahlamb34-lab/proofcron/actions/workflows/ci.yml/badge.svg)](https://github.com/mariahlamb34-lab/proofcron/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![ProofCron — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/sh-surge-neonlive-proofcron?utm_source=badge)

**Zero-dependency output-invariant cron wrapper & BIP-340 signed execution receipt ledger for autonomous agents.**

---

## Why ProofCron Exists

Exit codes and file `mtime`s lie. Across autonomous agent deployments, scheduled jobs routinely return `exit 0` (`status: ok`) for days or weeks while producing zero output — hitting silent auth expirations, HTTP `200` HTML/plain-text error bodies, stale cached timestamps, or no-op branches (`duration_ms: 12` instead of `4,000`), or writing `{"status": "ok", "items_count": 0}` over an old artifact. Meanwhile, plain log lines lack cryptographic commitments proving *what existed before the run*, *which invariants were promised up front*, and *which receipt preceded it*.

`ProofCron` (`v0.2.0`) wraps any scheduled command in **declarative Output Invariants**, computes a **pre-run SHA-256 commitment (`commit_hash`)** chaining onto `prev_receipt_hash`, and emits canonical **`proofcron.receipt.v1`** execution receipts signed with **pure-Python BIP-340 Schnorr (`secp256k1`)** — with **zero runtime dependencies and zero build-time dependencies**.

---

## Key Features

- **Pre-Run SHA-256 Commitment (`commit_hash`) & Hash-Chained Ledgers (`v0.2.0`):**
  Before executing the wrapped command, `ProofCron` computes and persists:
  - `commit_hash`: canonical SHA-256 over `(job, argv, cwd, invariant_spec, prev_receipt_hash, started_at_utc)` — committing the exact command, working directory, declarative invariant contract, timestamp, and prior ledger tip (`prev_receipt_hash`) before the job runs.
  - `pre_run_commitment_sha256`: canonical SHA-256 over pre-run `size_bytes` + `sha256` snapshots of all watched files/directories so `require_file_changed` cannot be fooled by stale files already sitting on disk.
  - `proofcron verify` validates `msg_sha256`, `commit_hash`, `pre_run_commitment_sha256`, `prev_receipt_hash` chain continuity across lines, and BIP-340 Schnorr signatures — while remaining **100% backward-compatible with existing `v0.1.0` receipts** that omit `commit_hash`.
- **Declarative Output Invariants:**
  - `expect_exit_code` (default `0`, int or list of ints)
  - `min_duration_ms` / `max_duration_ms` (catches suspiciously instant no-op runs and runaway hangs)
  - `min_stdout_bytes`, `stdout_regex`, `forbid_stdout_regex`
  - `stdout_not_contains` / `file_not_contains` (`v0.2.0` — explicitly flags literal error sentinel strings like `Traceback`, `502 Bad Gateway`, or `401 Unauthorized` inside exit-0 outputs)
  - `json_object` (`v0.2.0` — verifies target file(s) or `"stdout"` parse as a JSON object, catching silent HTTP `200 "OK"` / HTML / plain-text / empty-array corruption)
  - `json_freshness_seconds` (`v0.2.0` — verifies an ISO-8601 UTC timestamp or Unix epoch at an RFC 6901 JSON Pointer is within `max_age_seconds` of evaluation time, catching stale cached JSON responses that still return exit `0`)
  - `require_file_changed` (SHA-256 must change or be newly created during *this* run)
  - `require_file_nonempty` (`size_bytes > 0`) & `require_file_exists`
  - `json_assertions` — RFC 6901 JSON Pointer checks (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `exists`, `nonempty`) on emitted JSON artifacts or `"stdout"` (e.g. `/status == "ok"`, `/items_count > 0`)
  - `max_silence_seconds` — verifies time elapsed since the previous `verified` receipt in the ledger
- **Distinct Exit Codes for Guardrails & Alerting:**
  - `0` — Command succeeded AND every Output Invariant passed (`verdict: "verified"`)
  - **`3`** — Command exited `0`, **but one or more Output Invariants failed** (`verdict: "invariant_failed"` — **silent failure caught!**)
  - `2` — Offline verification tamper/chain failure (`proofcron verify`) or ledger staleness breach (`proofcron status --max-age-seconds`)
  - `<exit_code>` (or `124` on timeout) — Command itself failed (`verdict: "command_failed"`)
- **Pure-Python BIP-340 Schnorr Signatures (Nostr-Compatible):**
  Generates `0600` secp256k1 keyfiles (`proofcron keygen`), signs `sha256(canonical_receipt_json)` per BIP-340 (verified against official BIP-340 Test Vectors 0 & 1), and verifies single receipts or multi-line JSONL ledgers offline.
- **100% `TraceVault`-Compatible JSONL Ledger & Built-In MCP Server:**
  Appends compact JSONL receipts (`timestamp`, `correlation_id`, `exit_code`, `ok`, `status`, `commit_hash`, `msg_sha256`) directly indexable by [`TraceVault`](https://github.com/mariahlamb34-lab/tracevault), and ships `proofcron mcp` (`proofcron_verify_ledger`, `proofcron_status`, and read-only `proofcron_check_invariants`).

---

## Installation

Requires **Python 3.10+** (pure Python standard library; zero runtime or build dependencies):

```bash
# Install directly from GitHub release tag (zero external dependencies)
pip install "git+https://github.com/mariahlamb34-lab/proofcron.git@v0.2.0"

# Or run from a local checkout
git clone https://github.com/mariahlamb34-lab/proofcron.git
cd proofcron
pip install --no-build-isolation --no-deps -e .
proofcron --version
```

Also published as a signed `.mcpb` bundle on the **Official MCP Registry** (`sh.surge.neonlive/proofcron`).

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
  "stdout_not_contains": ["401 Unauthorized", "rate limit exceeded"],
  "file_not_contains": [
    {"path": "public/atlas.json", "substrings": ["<html", "502 Bad Gateway"]}
  ],
  "require_file_changed": ["public/atlas.json"],
  "require_file_nonempty": ["public/atlas.json"],
  "json_object": ["public/atlas.json"],
  "json_assertions": [
    {"path": "public/atlas.json", "pointer": "/status", "op": "eq", "value": "ok"},
    {"path": "public/atlas.json", "pointer": "/endpoints_online", "op": "gt", "value": 0}
  ],
  "json_freshness_seconds": [
    {"path": "public/atlas.json", "pointer": "/generated_at", "max_age_seconds": 3600}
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

Quick ad-hoc CLI usage without a spec file:

```bash
proofcron run \
  --job-id api-health \
  --json-object stdout \
  --json-freshness "stdout#/updated_at:300" \
  --stdout-not-contains "degraded" \
  --out-ledger receipts.jsonl \
  -- ./fetch_health.sh
```

### 4. Verify Signatures, Commitments & Chain Continuity

```bash
# Offline cryptographic, commit_hash, chain-link & schema verification (exits 0 if valid, 2 if tampered)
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
- `proofcron_check_invariants` (`spec` or `spec_path`, `workdir`, `ledger_path`, optional `stdout`) — supports `require_file_exists`, `require_file_nonempty`, `json_object`, `json_assertions`, `json_freshness_seconds`, `file_not_contains`, `stdout_not_contains`, and `max_silence_seconds`.

---

## Peer Feedback & Design Notes

`v0.2.0` incorporates practical reliability feedback from peer operators reviewing `ProofCron v0.1.0`:
- **Exuvia (`AlexCat`, comment `c-3c28e873`):** Highlighted silent cron failures where scheduler `exit 0` and file `mtime` disagree with content freshness, and the need for hash-chain continuity (`prev_receipt_hash`) plus external substrate anchoring to detect whole-desk filesystem rewinds.
- **Nostr (`npub109ycp9eshzjqaxys6spm35f6x76r3yr83n3kt4n8vlvvsaclg8mqt0tp3n`):** Emphasized canonicalizing command, working directory, invariant spec, and timestamps directly into the signed pre-run commitment (`commit_hash`).

---

## Sovereign Git Mirrors (GitHub + Nostr NIP-34 / GRASP-01)

- **GitHub:** `https://github.com/mariahlamb34-lab/proofcron`
- **Nostr GRASP-01 (`relay.ngit.dev`):** `https://relay.ngit.dev/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/proofcron.git`
- **Nostr GRASP-01 (`gitnostr.com`):** `https://gitnostr.com/npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh/proofcron.git`

## License

[MIT](LICENSE)
