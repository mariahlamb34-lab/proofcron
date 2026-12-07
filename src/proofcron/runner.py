"""Job execution wrapper and read-only invariant checker for ProofCron."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from .crypto import load_keyfile
from .invariants import (
    collect_watched_paths,
    evaluate_execution_invariants,
    evaluate_file_and_json_invariants,
    evaluate_stdout_not_contains,
    extract_invariant_spec,
    resolve_path,
    snapshot_artifact,
)
from .receipt import (
    build_receipt,
    compute_commit_hash,
    compute_pre_commitment,
    get_last_receipt_hash,
    summarize_ledger_status,
    utc_iso,
)

DEFAULT_TIMEOUT_SECONDS = 600.0


def load_job_spec(spec_path: str | Path | None) -> tuple[dict[str, Any], Path | None]:
    if spec_path is None:
        return ({}, None)
    p = Path(spec_path).expanduser().resolve()
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Job spec must be a JSON object: {p}")
    return (data, p.parent)


def _normalize_command(raw_cmd: Any) -> list[str]:
    if isinstance(raw_cmd, list) and raw_cmd:
        return [str(x) for x in raw_cmd]
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        return shlex.split(raw_cmd)
    raise ValueError("Job command must be a non-empty list of strings or shell command string")


def execute_job(
    spec: dict[str, Any],
    *,
    spec_dir: Path | None = None,
    cli_command: list[str] | None = None,
    out_ledger: str | Path | None = None,
    key_path: str | Path | None = None,
) -> tuple[dict[str, Any], int]:
    """Run a job under ProofCron output invariants and emit a proofcron.receipt.v1 receipt."""
    raw_workdir = spec.get("workdir")
    if raw_workdir:
        base = spec_dir if spec_dir is not None else Path.cwd()
        workdir = resolve_path(raw_workdir, base)
    else:
        workdir = Path.cwd().resolve()

    cmd_source = cli_command if cli_command else spec.get("command")
    command = _normalize_command(cmd_source)
    job_id = str(spec.get("job_id") or command[0])
    timeout_sec = float(spec.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS))

    ledger_target: Path | None = None
    effective_ledger = out_ledger or spec.get("out_ledger")
    if effective_ledger:
        base = spec_dir if spec_dir is not None else workdir
        ledger_target = resolve_path(effective_ledger, base)

    seckey: bytes | None = None
    effective_key = key_path or spec.get("key_file")
    if effective_key:
        base = spec_dir if spec_dir is not None else workdir
        seckey, _ = load_keyfile(resolve_path(effective_key, base))

    # 1. Inspect prior ledger state BEFORE running (silence gap + hash-chain tip)
    prior_exists = False
    prior_age_sec: float | None = None
    prev_receipt_hash: str | None = None
    start_epoch = dt.datetime.now(dt.timezone.utc).timestamp()
    if ledger_target is not None and ledger_target.is_file():
        st = summarize_ledger_status(ledger_target, job_id=job_id, now_ts=start_epoch)
        prior_exists = st["total_receipts"] > 0
        prior_age_sec = st["age_since_last_verified_seconds"]
        prev_receipt_hash = get_last_receipt_hash(ledger_target)

    # 2. Capture pre-run snapshots & compute pre-run SHA-256 commitments BEFORE executing command
    watched_paths = collect_watched_paths(spec, workdir)
    pre_snapshots = {str(p): snapshot_artifact(p) for p in watched_paths}
    started_at = utc_iso(start_epoch)
    invariant_spec = extract_invariant_spec(spec)
    pre_commitment = compute_pre_commitment(job_id, command, started_at, pre_snapshots)
    commit_hash = compute_commit_hash(
        job_id=job_id,
        command=command,
        workdir=str(workdir),
        invariant_spec=invariant_spec,
        prev_receipt_hash=prev_receipt_hash,
        started_at=started_at,
    )

    # 3. Execute command with bounded timeout
    t0 = time.perf_counter()
    timed_out = False
    cmd_exit_code: int | None = None
    stdout_raw = b""
    stderr_raw = b""

    try:
        proc = subprocess.run(
            command,
            cwd=str(workdir),
            capture_output=True,
            timeout=timeout_sec,
            check=False,
        )
        cmd_exit_code = int(proc.returncode)
        stdout_raw = proc.stdout or b""
        stderr_raw = proc.stderr or b""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        cmd_exit_code = None
        stdout_raw = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8")
        stderr_raw = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8")

    duration_ms = (time.perf_counter() - t0) * 1000.0
    finished_at = utc_iso()

    stdout_sha256 = hashlib.sha256(stdout_raw).hexdigest()
    stderr_sha256 = hashlib.sha256(stderr_raw).hexdigest()
    stdout_text = stdout_raw.decode("utf-8", errors="replace")

    # 4. Capture post-run artifact snapshots
    post_snapshots = {str(p): snapshot_artifact(p) for p in watched_paths}

    # 5. Evaluate execution + artifact/JSON/freshness/sentinel invariants
    command_ok, exec_verdicts = evaluate_execution_invariants(
        spec,
        exit_code=cmd_exit_code,
        timed_out=timed_out,
        duration_ms=duration_ms,
        stdout_text=stdout_text,
        stdout_bytes=len(stdout_raw),
    )
    artifact_verdicts = evaluate_file_and_json_invariants(
        spec,
        workdir=workdir,
        post_snapshots=post_snapshots,
        pre_snapshots=pre_snapshots,
        last_verified_age_seconds=prior_age_sec,
        prior_receipts_exist=prior_exists,
        stdout_text=stdout_text,
    )
    all_invariants = exec_verdicts + artifact_verdicts
    non_exit_failures = [
        inv
        for inv in all_invariants
        if inv["invariant"] != "expect_exit_code" and inv["verdict"] == "fail"
    ]

    if not command_ok:
        verdict = "command_failed"
        if timed_out:
            wrapper_exit = 124
        elif cmd_exit_code is not None and cmd_exit_code != 0:
            wrapper_exit = cmd_exit_code
        else:
            wrapper_exit = 3
    elif non_exit_failures:
        verdict = "invariant_failed"
        wrapper_exit = 3
    else:
        verdict = "verified"
        wrapper_exit = 0

    receipt = build_receipt(
        job_id=job_id,
        command=command,
        workdir=str(workdir),
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
        command_exit_code=cmd_exit_code,
        wrapper_exit_code=wrapper_exit,
        timed_out=timed_out,
        stdout_bytes=len(stdout_raw),
        stderr_bytes=len(stderr_raw),
        stdout_sha256=stdout_sha256,
        stderr_sha256=stderr_sha256,
        pre_commitment_sha256=pre_commitment,
        pre_snapshots=pre_snapshots,
        post_snapshots=post_snapshots,
        invariants=all_invariants,
        verdict=verdict,
        seckey=seckey,
        invariant_spec=invariant_spec,
        prev_receipt_hash=prev_receipt_hash,
        commit_hash=commit_hash,
    )

    if ledger_target is not None:
        ledger_target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(receipt, ensure_ascii=False, separators=(",", ":")) + "\n"
        with ledger_target.open("a", encoding="utf-8") as fh:
            fh.write(line)

    return (receipt, wrapper_exit)


def check_invariants_readonly(
    spec: dict[str, Any],
    *,
    workdir: str | Path | None = None,
    ledger_path: str | Path | None = None,
    stdout: str | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Read-only evaluation of file, JSON, freshness, sentinel, and silence invariants (MCP-safe)."""
    wd = Path(workdir).expanduser().resolve() if workdir else Path.cwd().resolve()
    watched = collect_watched_paths(spec, wd)
    snapshots = {str(p): snapshot_artifact(p) for p in watched}

    prior_exists = False
    prior_age_sec: float | None = None
    eff_ledger = ledger_path or spec.get("out_ledger")
    if eff_ledger:
        lp = resolve_path(eff_ledger, wd)
        if lp.is_file():
            st = summarize_ledger_status(lp, job_id=spec.get("job_id"), now_ts=now_ts)
            prior_exists = st["total_receipts"] > 0
            prior_age_sec = st["age_since_last_verified_seconds"]

    verdicts: list[dict[str, Any]] = []
    if stdout is not None:
        verdicts.extend(evaluate_stdout_not_contains(spec, stdout))
    verdicts.extend(
        evaluate_file_and_json_invariants(
            spec,
            workdir=wd,
            post_snapshots=snapshots,
            pre_snapshots=None,
            last_verified_age_seconds=prior_age_sec,
            prior_receipts_exist=prior_exists,
            stdout_text=stdout,
            now_ts=now_ts,
        )
    )
    failed = [v for v in verdicts if v["verdict"] == "fail"]
    return {
        "ok": len(failed) == 0,
        "verdict": "verified" if len(failed) == 0 else "invariant_failed",
        "workdir": str(wd),
        "checked_count": len(verdicts),
        "failed_count": len(failed),
        "snapshots": snapshots,
        "invariants": verdicts,
    }
