"""Canonical proofcron.receipt.v1 creation, signing, ledger status, and offline verification."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

from .crypto import SCHEME_NAME, pubkey_from_privkey, schnorr_sign, schnorr_verify

RECEIPT_SCHEMA = "proofcron.receipt.v1"


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes with sorted keys and compact separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def utc_iso(ts: float | None = None) -> str:
    d = (
        dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
        if ts is not None
        else dt.datetime.now(dt.timezone.utc)
    )
    return d.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_utc_iso(iso_str: str) -> float:
    s = iso_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return dt.datetime.fromisoformat(s).timestamp()


def _is_hex64(val: Any) -> bool:
    if not isinstance(val, str) or len(val) != 64:
        return False
    try:
        bytes.fromhex(val)
        return True
    except ValueError:
        return False


def compute_pre_commitment(
    job_id: str,
    command: list[str],
    started_at: str,
    pre_snapshots: dict[str, dict[str, Any]],
) -> str:
    payload = {
        "job_id": job_id,
        "command": command,
        "started_at": started_at,
        "pre_snapshots": pre_snapshots,
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_commit_hash(
    job_id: str,
    command: list[str],
    workdir: str,
    invariant_spec: dict[str, Any],
    prev_receipt_hash: str | None,
    started_at: str,
) -> str:
    """Compute canonical v0.2.0 pre-run SHA-256 commitment over run inputs and chain tip."""
    payload = {
        "job": job_id,
        "argv": command,
        "cwd": workdir,
        "invariant_spec": invariant_spec,
        "prev_receipt_hash": prev_receipt_hash,
        "started_at_utc": started_at,
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def get_last_receipt_hash(ledger_path: str | Path | None) -> str | None:
    """Return the msg_sha256 of the last receipt in an existing ledger, or None."""
    if ledger_path is None:
        return None
    p = Path(ledger_path).expanduser().resolve()
    if not p.is_file():
        return None
    entries, _ = load_receipts_from_path(p)
    for _, rec in reversed(entries):
        if isinstance(rec, dict) and _is_hex64(rec.get("msg_sha256")):
            return str(rec["msg_sha256"]).lower()
    return None


def build_receipt(
    *,
    job_id: str,
    command: list[str],
    workdir: str,
    started_at: str,
    finished_at: str,
    duration_ms: float,
    command_exit_code: int | None,
    wrapper_exit_code: int,
    timed_out: bool,
    stdout_bytes: int,
    stderr_bytes: int,
    stdout_sha256: str,
    stderr_sha256: str,
    pre_commitment_sha256: str,
    pre_snapshots: dict[str, dict[str, Any]],
    post_snapshots: dict[str, dict[str, Any]],
    invariants: list[dict[str, Any]],
    verdict: str,
    seckey: bytes | None = None,
    invariant_spec: dict[str, Any] | None = None,
    prev_receipt_hash: str | None = None,
    commit_hash: str | None = None,
) -> dict[str, Any]:
    """Build and optionally BIP-340 sign a canonical proofcron.receipt.v1 object."""
    receipt_id = f"pc_{finished_at[:19].replace(':', '').replace('-', '')}_{secrets.token_hex(6)}"
    is_verified = verdict == "verified"

    unsigned: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "receipt_id": receipt_id,
        "correlation_id": receipt_id,
        "timestamp": finished_at,
        "job_id": job_id,
        "command": command,
        "workdir": workdir,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_ms": round(duration_ms, 3),
        "timed_out": timed_out,
        "command_exit_code": command_exit_code,
        "exit_code": wrapper_exit_code,
        "ok": is_verified,
        "status": "ok" if is_verified else "failed",
        "verdict": verdict,
        "stdout": {"bytes": stdout_bytes, "sha256": stdout_sha256},
        "stderr": {"bytes": stderr_bytes, "sha256": stderr_sha256},
        "pre_run_commitment_sha256": pre_commitment_sha256,
        "artifacts": {
            "pre": pre_snapshots,
            "post": post_snapshots,
        },
        "invariants": invariants,
    }

    if commit_hash is not None:
        unsigned["invariant_spec"] = invariant_spec if invariant_spec is not None else {}
        unsigned["prev_receipt_hash"] = (
            prev_receipt_hash.lower() if isinstance(prev_receipt_hash, str) else None
        )
        unsigned["commit_hash"] = commit_hash.lower()

    digest_bytes = hashlib.sha256(canonical_json_bytes(unsigned)).digest()
    msg_sha256 = digest_bytes.hex()

    sig_obj: dict[str, str] | None = None
    if seckey is not None:
        pk_bytes = pubkey_from_privkey(seckey)
        sig_bytes = schnorr_sign(digest_bytes, seckey)
        sig_obj = {
            "scheme": SCHEME_NAME,
            "pubkey": pk_bytes.hex(),
            "sig": sig_bytes.hex(),
        }

    receipt = dict(unsigned)
    receipt["msg_sha256"] = msg_sha256
    receipt["signature"] = sig_obj
    return receipt


def verify_receipt_dict(
    receipt: Any, expected_pubkey: str | None = None
) -> dict[str, Any]:
    """Offline verify schema, canonical SHA-256 digest, commitments, and BIP-340 Schnorr signature.

    100% backward-compatible with v0.1.0 receipts that omit commit_hash / prev_receipt_hash.
    """
    if not isinstance(receipt, dict):
        return {"valid": False, "error": "receipt_not_json_object"}

    if receipt.get("schema") != RECEIPT_SCHEMA:
        return {"valid": False, "error": f"unsupported_schema:{receipt.get('schema')!r}"}

    claimed_hash = receipt.get("msg_sha256")
    if not _is_hex64(claimed_hash):
        return {"valid": False, "error": "missing_or_invalid_msg_sha256"}

    unsigned = {
        k: v for k, v in receipt.items() if k not in ("msg_sha256", "signature")
    }
    recomputed = hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest()
    if recomputed != claimed_hash.lower():
        return {
            "valid": False,
            "receipt_id": receipt.get("receipt_id"),
            "error": f"msg_sha256_mismatch(expected={claimed_hash}, recomputed={recomputed})",
        }

    # Verify v0.1.0/v0.2.0 artifact pre-run commitment hash integrity
    pre_commit = receipt.get("pre_run_commitment_sha256")
    artifacts = receipt.get("artifacts") or {}
    if isinstance(pre_commit, str) and isinstance(artifacts.get("pre"), dict):
        recomputed_pre = compute_pre_commitment(
            str(receipt.get("job_id", "")),
            list(receipt.get("command") or []),
            str(receipt.get("started_at", "")),
            artifacts["pre"],
        )
        if recomputed_pre != pre_commit.lower():
            return {
                "valid": False,
                "receipt_id": receipt.get("receipt_id"),
                "error": "pre_run_commitment_sha256_mismatch",
            }

    # Verify v0.2.0 pre-run commit_hash when present (backward compatible with v0.1.0)
    has_commit = "commit_hash" in receipt and receipt.get("commit_hash") is not None
    norm_commit: str | None = None
    norm_prev_hash: str | None = None
    if has_commit:
        raw_commit = receipt.get("commit_hash")
        if not _is_hex64(raw_commit):
            return {
                "valid": False,
                "receipt_id": receipt.get("receipt_id"),
                "error": "invalid_commit_hash",
            }
        norm_commit = str(raw_commit).lower()

        raw_prev = receipt.get("prev_receipt_hash")
        if raw_prev is not None:
            if not _is_hex64(raw_prev):
                return {
                    "valid": False,
                    "receipt_id": receipt.get("receipt_id"),
                    "error": "invalid_prev_receipt_hash",
                }
            norm_prev_hash = str(raw_prev).lower()

        inv_spec = receipt.get("invariant_spec")
        if not isinstance(inv_spec, dict):
            return {
                "valid": False,
                "receipt_id": receipt.get("receipt_id"),
                "error": "missing_or_invalid_invariant_spec",
            }

        recomputed_commit = compute_commit_hash(
            str(receipt.get("job_id", "")),
            list(receipt.get("command") or []),
            str(receipt.get("workdir", "")),
            inv_spec,
            raw_prev,
            str(receipt.get("started_at", "")),
        )
        if recomputed_commit != norm_commit:
            return {
                "valid": False,
                "receipt_id": receipt.get("receipt_id"),
                "error": "commit_hash_mismatch",
            }

    sig_obj = receipt.get("signature")
    norm_expected_pk = expected_pubkey.strip().lower() if expected_pubkey else None
    if norm_expected_pk and not _is_hex64(norm_expected_pk):
        return {"valid": False, "error": "invalid_expected_pubkey_length"}

    if sig_obj is None:
        if norm_expected_pk is not None:
            return {
                "valid": False,
                "receipt_id": receipt.get("receipt_id"),
                "error": "unsigned_receipt_when_pubkey_required",
            }
        return {
            "valid": True,
            "signed": False,
            "chained": has_commit,
            "commit_hash": norm_commit,
            "prev_receipt_hash": norm_prev_hash,
            "receipt_id": receipt.get("receipt_id"),
            "verdict": receipt.get("verdict"),
            "pubkey": None,
        }

    if not isinstance(sig_obj, dict):
        return {"valid": False, "error": "malformed_signature_object"}

    if sig_obj.get("scheme") != SCHEME_NAME:
        return {"valid": False, "error": f"unsupported_signature_scheme:{sig_obj.get('scheme')!r}"}

    pk_hex = str(sig_obj.get("pubkey", "")).lower()
    sig_hex = str(sig_obj.get("sig", "")).lower()

    if norm_expected_pk is not None and pk_hex != norm_expected_pk:
        return {
            "valid": False,
            "receipt_id": receipt.get("receipt_id"),
            "error": f"pubkey_mismatch(expected={norm_expected_pk}, got={pk_hex})",
        }

    try:
        pk_bytes = bytes.fromhex(pk_hex)
        sig_bytes = bytes.fromhex(sig_hex)
        msg_bytes = bytes.fromhex(recomputed)
    except ValueError:
        return {
            "valid": False,
            "receipt_id": receipt.get("receipt_id"),
            "error": "invalid_hex_in_signature",
        }

    if not schnorr_verify(msg_bytes, pk_bytes, sig_bytes):
        return {
            "valid": False,
            "receipt_id": receipt.get("receipt_id"),
            "error": "bip340_schnorr_signature_invalid",
        }

    return {
        "valid": True,
        "signed": True,
        "chained": has_commit,
        "commit_hash": norm_commit,
        "prev_receipt_hash": norm_prev_hash,
        "receipt_id": receipt.get("receipt_id"),
        "verdict": receipt.get("verdict"),
        "pubkey": pk_hex,
    }


def load_receipts_from_path(path: str | Path) -> tuple[list[tuple[int, Any]], list[dict[str, Any]]]:
    """Parse either a single JSON receipt file or a multi-line JSONL receipt ledger."""
    p = Path(path).expanduser().resolve()
    raw = p.read_text(encoding="utf-8").strip()
    if not raw:
        return ([], [{"line_no": 0, "error": "empty_receipt_file"}])

    # Single multi-line JSON object support (.json)
    if raw.startswith("{") and ("\n" in raw):
        try:
            single_obj = json.loads(raw)
            return ([(1, single_obj)], [])
        except json.JSONDecodeError:
            pass

    parsed: list[tuple[int, Any]] = []
    errors: list[dict[str, Any]] = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        s = line.strip()
        if not s:
            continue
        try:
            parsed.append((idx, json.loads(s)))
        except json.JSONDecodeError as exc:
            errors.append({"line_no": idx, "error": f"json_decode_error:{exc}"})
    return (parsed, errors)


def verify_receipt_file(
    path: str | Path, expected_pubkey: str | None = None
) -> dict[str, Any]:
    """Verify all receipts and hash-chain continuity in a .json or .jsonl file; exit 2 on failure."""
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        return {
            "valid": False,
            "exit_code": 2,
            "path": str(p),
            "total_receipts": 0,
            "valid_receipts": 0,
            "signed_receipts": 0,
            "chained_receipts": 0,
            "errors": [{"line_no": 0, "error": f"file_not_found:{p}"}],
        }

    entries, parse_errors = load_receipts_from_path(p)
    failures: list[dict[str, Any]] = list(parse_errors)
    valid_count = 0
    signed_count = 0
    chained_count = 0
    prev_msg_sha256: str | None = None

    for line_no, rec in entries:
        res = verify_receipt_dict(rec, expected_pubkey=expected_pubkey)
        if not res["valid"]:
            failures.append(
                {
                    "line_no": line_no,
                    "receipt_id": res.get("receipt_id"),
                    "error": res["error"],
                }
            )
            if isinstance(rec, dict) and _is_hex64(rec.get("msg_sha256")):
                prev_msg_sha256 = str(rec["msg_sha256"]).lower()
            continue

        # Verify ledger hash-chain continuity on v0.2.0 receipts (line 2+)
        if res.get("chained") and prev_msg_sha256 is not None:
            rec_prev = res.get("prev_receipt_hash")
            if rec_prev != prev_msg_sha256:
                failures.append(
                    {
                        "line_no": line_no,
                        "receipt_id": res.get("receipt_id"),
                        "error": (
                            f"prev_receipt_hash_chain_mismatch"
                            f"(expected={prev_msg_sha256}, got={rec_prev})"
                        ),
                    }
                )
                prev_msg_sha256 = str(rec["msg_sha256"]).lower()
                continue

        valid_count += 1
        if res.get("signed"):
            signed_count += 1
        if res.get("chained"):
            chained_count += 1
        prev_msg_sha256 = str(rec["msg_sha256"]).lower()

    all_ok = len(entries) > 0 and len(failures) == 0
    return {
        "valid": all_ok,
        "exit_code": 0 if all_ok else 2,
        "path": str(p),
        "total_receipts": len(entries),
        "valid_receipts": valid_count,
        "signed_receipts": signed_count,
        "chained_receipts": chained_count,
        "errors": failures,
    }


def summarize_ledger_status(
    ledger_path: str | Path,
    max_age_seconds: float | None = None,
    job_id: str | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Summarize pass/fail streaks, silent-failure count, and staleness from a JSONL ledger."""
    p = Path(ledger_path).expanduser().resolve()
    now = dt.datetime.now(dt.timezone.utc).timestamp() if now_ts is None else now_ts

    if not p.is_file():
        stale = max_age_seconds is not None
        return {
            "path": str(p),
            "exists": False,
            "total_receipts": 0,
            "verified_count": 0,
            "silent_failure_count": 0,
            "command_failed_count": 0,
            "consecutive_passes": 0,
            "consecutive_failures": 0,
            "last_receipt_at": None,
            "last_verified_at": None,
            "age_since_last_verified_seconds": None,
            "max_age_seconds": max_age_seconds,
            "stale": stale,
            "exit_code": 2 if stale else 0,
        }

    entries, parse_errors = load_receipts_from_path(p)
    receipts = [
        r
        for _, r in entries
        if isinstance(r, dict) and (job_id is None or r.get("job_id") == job_id)
    ]

    verified_count = 0
    silent_failure_count = 0
    command_failed_count = 0
    last_verified_at: str | None = None
    last_verified_ts: float | None = None
    last_receipt_at: str | None = None

    for r in receipts:
        verdict = r.get("verdict")
        finished = r.get("finished_at") or r.get("timestamp")
        if isinstance(finished, str):
            last_receipt_at = finished
        if verdict == "verified":
            verified_count += 1
            if isinstance(finished, str):
                try:
                    ts = parse_utc_iso(finished)
                    if last_verified_ts is None or ts >= last_verified_ts:
                        last_verified_ts = ts
                        last_verified_at = finished
                except ValueError:
                    pass
        elif verdict == "invariant_failed":
            silent_failure_count += 1
        elif verdict == "command_failed":
            command_failed_count += 1

    consecutive_passes = 0
    consecutive_failures = 0
    for r in reversed(receipts):
        if r.get("verdict") == "verified":
            if consecutive_failures > 0:
                break
            consecutive_passes += 1
        else:
            if consecutive_passes > 0:
                break
            consecutive_failures += 1

    age_sec = (now - last_verified_ts) if last_verified_ts is not None else None
    stale = False
    if max_age_seconds is not None:
        stale = age_sec is None or age_sec > float(max_age_seconds)

    return {
        "path": str(p),
        "exists": True,
        "job_id_filter": job_id,
        "total_receipts": len(receipts),
        "parse_errors": len(parse_errors),
        "verified_count": verified_count,
        "silent_failure_count": silent_failure_count,
        "command_failed_count": command_failed_count,
        "consecutive_passes": consecutive_passes,
        "consecutive_failures": consecutive_failures,
        "last_receipt_at": last_receipt_at,
        "last_verified_at": last_verified_at,
        "age_since_last_verified_seconds": round(age_sec, 3) if age_sec is not None else None,
        "max_age_seconds": max_age_seconds,
        "stale": stale,
        "exit_code": 2 if stale else 0,
    }
