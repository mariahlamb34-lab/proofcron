"""Command-line interface for ProofCron."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from . import __version__
from .crypto import save_keyfile
from .mcp_server import serve_mcp_stdio
from .receipt import summarize_ledger_status, verify_receipt_file
from .runner import execute_job, load_job_spec


def _parse_file_not_contains_arg(raw: str) -> dict[str, str]:
    if "=" not in raw:
        raise ValueError(
            f"--file-not-contains expects 'PATH=SUBSTRING', got: {raw!r}"
        )
    path_part, sub_part = raw.split("=", 1)
    if not path_part.strip() or not sub_part:
        raise ValueError(
            f"--file-not-contains requires non-empty path and substring, got: {raw!r}"
        )
    return {"path": path_part.strip(), "substring": sub_part}


def _parse_json_freshness_arg(raw: str) -> dict[str, Any]:
    if "#" not in raw or ":" not in raw:
        raise ValueError(
            f"--json-freshness expects 'PATH#POINTER:MAX_AGE_SECONDS', got: {raw!r}"
        )
    path_part, rest = raw.split("#", 1)
    ptr_part, age_part = rest.rsplit(":", 1)
    if not path_part.strip():
        raise ValueError(f"--json-freshness missing target path: {raw!r}")
    return {
        "path": path_part.strip(),
        "pointer": ptr_part,
        "max_age_seconds": float(age_part),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proofcron",
        description=(
            "ProofCron — Zero-dependency output-invariant cron wrapper & "
            "BIP-340 signed execution receipt ledger."
        ),
    )
    parser.add_argument("--version", action="version", version=f"proofcron {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # proofcron keygen
    p_key = sub.add_parser(
        "keygen",
        help="Generate a local 0600 BIP-340 Schnorr keypair (prints only public key).",
    )
    p_key.add_argument("--out", required=True, help="Output path for 0600 JSON keyfile.")
    p_key.add_argument("--force", action="store_true", help="Overwrite existing keyfile.")
    p_key.add_argument("--json", action="store_true", help="Emit JSON output.")

    # proofcron run
    p_run = sub.add_parser(
        "run",
        help="Execute a job under declarative Output Invariants and emit a signed receipt.",
    )
    p_run.add_argument("--spec", default=None, help="Path to declarative job_spec.json.")
    p_run.add_argument(
        "--out-ledger",
        default=None,
        help="Append canonical proofcron.receipt.v1 JSONL row to this ledger file.",
    )
    p_run.add_argument("--key", default=None, help="BIP-340 keyfile to sign the receipt.")
    p_run.add_argument("--job-id", default=None, help="Override job_id.")
    p_run.add_argument("--workdir", default=None, help="Override working directory.")
    p_run.add_argument("--timeout", type=float, default=None, help="Command timeout in seconds.")
    p_run.add_argument("--expect-exit-code", type=int, default=None, help="Expected command exit code.")
    p_run.add_argument("--min-duration-ms", type=float, default=None, help="Minimum valid duration (ms).")
    p_run.add_argument("--max-duration-ms", type=float, default=None, help="Maximum valid duration (ms).")
    p_run.add_argument("--min-stdout-bytes", type=int, default=None, help="Minimum stdout byte length.")
    p_run.add_argument("--stdout-regex", default=None, help="Regex that must match stdout.")
    p_run.add_argument("--forbid-stdout-regex", default=None, help="Regex forbidden in stdout.")
    p_run.add_argument(
        "--stdout-not-contains",
        action="append",
        default=None,
        help="Literal error sentinel string forbidden in stdout (repeatable).",
    )
    p_run.add_argument(
        "--file-not-contains",
        action="append",
        default=None,
        help="Literal error sentinel forbidden in a file, formatted PATH=SUBSTRING (repeatable).",
    )
    p_run.add_argument(
        "--json-object",
        action="append",
        default=None,
        help="Target file path or 'stdout' that must parse as a JSON object (repeatable).",
    )
    p_run.add_argument(
        "--json-freshness",
        action="append",
        default=None,
        help="Timestamp freshness rule formatted PATH#POINTER:MAX_AGE_SECONDS (repeatable).",
    )
    p_run.add_argument(
        "--require-file-changed",
        action="append",
        default=None,
        help="Path whose SHA-256 must change or be created during this run (repeatable).",
    )
    p_run.add_argument(
        "--require-file-nonempty",
        action="append",
        default=None,
        help="Path that must exist with size > 0 after run (repeatable).",
    )
    p_run.add_argument(
        "--require-file-exists",
        action="append",
        default=None,
        help="Path that must exist after run (repeatable).",
    )
    p_run.add_argument(
        "--max-silence-seconds",
        type=float,
        default=None,
        help="Maximum allowed gap since previous verified receipt in --out-ledger.",
    )
    p_run.add_argument("--json", action="store_true", help="Emit full JSON receipt to stdout.")
    p_run.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Optional command override after '--' (e.g. proofcron run --spec job.json -- ./task.sh).",
    )

    # proofcron verify
    p_ver = sub.add_parser(
        "verify",
        help="Offline verify receipt schema, canonical SHA-256 commitments, chain links, and BIP-340 signatures.",
    )
    p_ver.add_argument("target", help="Path to a receipt .json or .jsonl ledger.")
    p_ver.add_argument("--pubkey", default=None, help="Expected 64-hex BIP-340 x-only pubkey.")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output.")

    # proofcron status
    p_stat = sub.add_parser(
        "status",
        help="Summarize pass/fail streaks, silent-failure count, and staleness from a ledger.",
    )
    p_stat.add_argument("ledger", help="Path to receipts.jsonl.")
    p_stat.add_argument(
        "--max-age-seconds",
        type=float,
        default=None,
        help="Exit 2 if no verified run exists within N seconds.",
    )
    p_stat.add_argument("--job-id", default=None, help="Optional job_id filter.")
    p_stat.add_argument("--json", action="store_true", help="Emit JSON output.")

    # proofcron mcp
    p_mcp = sub.add_parser(
        "mcp",
        help="Run the zero-dependency MCP stdio server (JSON-RPC 2.0).",
    )
    p_mcp.add_argument("--ledger", default=None, help="Default receipts.jsonl path.")

    return parser


def _merge_run_spec(spec: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    merged = dict(spec)
    if args.job_id is not None:
        merged["job_id"] = args.job_id
    if args.workdir is not None:
        merged["workdir"] = args.workdir
    if args.timeout is not None:
        merged["timeout_seconds"] = args.timeout
    if args.expect_exit_code is not None:
        merged["expect_exit_code"] = args.expect_exit_code
    if args.min_duration_ms is not None:
        merged["min_duration_ms"] = args.min_duration_ms
    if args.max_duration_ms is not None:
        merged["max_duration_ms"] = args.max_duration_ms
    if args.min_stdout_bytes is not None:
        merged["min_stdout_bytes"] = args.min_stdout_bytes
    if args.stdout_regex is not None:
        merged["stdout_regex"] = args.stdout_regex
    if args.forbid_stdout_regex is not None:
        merged["forbid_stdout_regex"] = args.forbid_stdout_regex
    if args.max_silence_seconds is not None:
        merged["max_silence_seconds"] = args.max_silence_seconds

    for list_key, cli_vals in (
        ("require_file_changed", args.require_file_changed),
        ("require_file_nonempty", args.require_file_nonempty),
        ("require_file_exists", args.require_file_exists),
    ):
        if cli_vals:
            existing = list(merged.get(list_key) or [])
            existing.extend(cli_vals)
            merged[list_key] = existing

    if args.stdout_not_contains:
        raw_existing = merged.get("stdout_not_contains")
        if isinstance(raw_existing, str):
            existing_snc = [raw_existing]
        elif isinstance(raw_existing, list):
            existing_snc = list(raw_existing)
        else:
            existing_snc = []
        existing_snc.extend(args.stdout_not_contains)
        merged["stdout_not_contains"] = existing_snc

    if args.json_object:
        raw_jo = merged.get("json_object")
        if raw_jo is True:
            existing_jo = ["stdout"]
        elif isinstance(raw_jo, str):
            existing_jo = [raw_jo]
        elif isinstance(raw_jo, list):
            existing_jo = list(raw_jo)
        else:
            existing_jo = []
        existing_jo.extend(args.json_object)
        merged["json_object"] = existing_jo

    if args.file_not_contains:
        raw_fnc = merged.get("file_not_contains")
        if isinstance(raw_fnc, list):
            existing_fnc = list(raw_fnc)
        elif isinstance(raw_fnc, dict):
            existing_fnc = [raw_fnc] if "path" in raw_fnc else [
                {"path": k, "substrings": v if isinstance(v, list) else [v]}
                for k, v in raw_fnc.items()
            ]
        else:
            existing_fnc = []
        for item in args.file_not_contains:
            existing_fnc.append(_parse_file_not_contains_arg(item))
        merged["file_not_contains"] = existing_fnc

    if args.json_freshness:
        raw_jf = merged.get("json_freshness_seconds")
        if isinstance(raw_jf, list):
            existing_jf = list(raw_jf)
        elif isinstance(raw_jf, dict):
            existing_jf = [raw_jf]
        else:
            existing_jf = []
        for item in args.json_freshness:
            existing_jf.append(_parse_json_freshness_arg(item))
        merged["json_freshness_seconds"] = existing_jf

    return merged


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            pub_meta = save_keyfile(args.out, force=args.force)
            if args.json:
                print(json.dumps(pub_meta, indent=2))
            else:
                print(
                    f"Generated BIP-340 keyfile: {pub_meta['key_file']} (mode 0600)\n"
                    f"Public key (hex): {pub_meta['pubkey']}"
                )
            return 0

        if args.command == "run":
            spec, spec_dir = load_job_spec(args.spec)
            merged_spec = _merge_run_spec(spec, args)
            cli_cmd = list(args.cmd) if args.cmd else []
            if cli_cmd and cli_cmd[0] == "--":
                cli_cmd = cli_cmd[1:]

            receipt, exit_code = execute_job(
                merged_spec,
                spec_dir=spec_dir,
                cli_command=cli_cmd if cli_cmd else None,
                out_ledger=args.out_ledger,
                key_path=args.key,
            )

            if args.json:
                print(json.dumps(receipt, indent=2, ensure_ascii=False))
            else:
                failed_invs = [
                    i for i in receipt["invariants"] if i["verdict"] == "fail"
                ]
                sig_note = (
                    f"signed(pubkey={receipt['signature']['pubkey'][:16]}...)"
                    if receipt.get("signature")
                    else "unsigned"
                )
                print(
                    f"ProofCron [{receipt['verdict'].upper()}] job={receipt['job_id']} "
                    f"cmd_exit={receipt['command_exit_code']} exit={exit_code} "
                    f"duration={receipt['duration_ms']:.1f}ms "
                    f"invariants={len(receipt['invariants']) - len(failed_invs)}/{len(receipt['invariants'])} "
                    f"({sig_note})"
                )
                for inv in failed_invs:
                    print(
                        f"  FAIL {inv['invariant']} [{inv.get('target', '')}]: {inv.get('reason', '')}"
                    )
            return exit_code

        if args.command == "verify":
            res = verify_receipt_file(args.target, expected_pubkey=args.pubkey)
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                label = "VALID" if res["valid"] else "INVALID"
                print(
                    f"ProofCron Verify [{label}] {res['path']}: "
                    f"{res['valid_receipts']}/{res['total_receipts']} valid "
                    f"(signed={res['signed_receipts']}, errors={len(res['errors'])})"
                )
                for err in res["errors"]:
                    print(f"  line {err['line_no']}: {err['error']}")
            return int(res["exit_code"])

        if args.command == "status":
            st = summarize_ledger_status(
                args.ledger,
                max_age_seconds=args.max_age_seconds,
                job_id=args.job_id,
            )
            if args.json:
                print(json.dumps(st, indent=2, ensure_ascii=False))
            else:
                stale_label = "STALE" if st["stale"] else "HEALTHY"
                print(
                    f"ProofCron Status [{stale_label}] {st['path']}\n"
                    f"  Total receipts       : {st['total_receipts']} "
                    f"(verified={st['verified_count']}, silent_failures={st['silent_failure_count']}, "
                    f"cmd_failed={st['command_failed_count']})\n"
                    f"  Current streak       : passes={st['consecutive_passes']}, "
                    f"failures={st['consecutive_failures']}\n"
                    f"  Last verified        : {st['last_verified_at']} "
                    f"(age_s={st['age_since_last_verified_seconds']})"
                )
            return int(st["exit_code"])

        if args.command == "mcp":
            return serve_mcp_stdio(args.ledger)

    except Exception as exc:
        print(f"proofcron error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
