"""Artifact snapshots, RFC 6901 JSON Pointer evaluation, and Output Invariant checks."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

CHUNK_SIZE = 65536
DEFAULT_ALLOW_FUTURE_SECONDS = 60.0

SUPPORTED_JSON_OPS = frozenset(
    {"eq", "ne", "gt", "gte", "lt", "lte", "exists", "nonempty"}
)

INVARIANT_SPEC_KEYS = (
    "expect_exit_code",
    "timeout_seconds",
    "min_duration_ms",
    "max_duration_ms",
    "min_stdout_bytes",
    "stdout_regex",
    "forbid_stdout_regex",
    "stdout_not_contains",
    "file_not_contains",
    "json_object",
    "json_freshness_seconds",
    "require_file_exists",
    "require_file_nonempty",
    "require_file_changed",
    "json_assertions",
    "max_silence_seconds",
    "watch_paths",
)


def extract_invariant_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Return a canonical, secret-free subset of declarative invariant rules for commitment."""
    out: dict[str, Any] = {}
    for key in INVARIANT_SPEC_KEYS:
        if key in spec and spec[key] is not None:
            out[key] = spec[key]
    return out


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return (h.hexdigest(), total)


def snapshot_artifact(path: str | Path) -> dict[str, Any]:
    """Capture a deterministic pre-run or post-run SHA-256 + byte-size snapshot of a file or directory."""
    p = Path(path).expanduser().resolve()
    if not p.exists():
        return {
            "path": str(p),
            "exists": False,
            "kind": "missing",
            "size_bytes": 0,
            "sha256": None,
        }
    if p.is_file():
        digest, size = _sha256_file(p)
        return {
            "path": str(p),
            "exists": True,
            "kind": "file",
            "size_bytes": size,
            "sha256": digest,
        }
    if p.is_dir():
        manifest = hashlib.sha256()
        total_size = 0
        file_count = 0
        for child in sorted(p.rglob("*")):
            if child.is_file():
                rel = child.relative_to(p).as_posix()
                f_sha, f_size = _sha256_file(child)
                manifest.update(f"{rel}\0{f_size}\0{f_sha}\n".encode("utf-8"))
                total_size += f_size
                file_count += 1
        return {
            "path": str(p),
            "exists": True,
            "kind": "directory",
            "file_count": file_count,
            "size_bytes": total_size,
            "sha256": manifest.hexdigest(),
        }
    return {
        "path": str(p),
        "exists": True,
        "kind": "other",
        "size_bytes": 0,
        "sha256": None,
    }


def resolve_path(raw_path: str | Path, workdir: Path) -> Path:
    p = Path(raw_path).expanduser()
    if p.is_absolute():
        return p.resolve()
    return (workdir / p).resolve()


def _normalize_json_object_targets(raw: Any) -> list[str]:
    if raw is None or raw is False:
        return []
    if raw is True:
        return ["stdout"]
    if isinstance(raw, str):
        s = raw.strip()
        return [s] if s else []
    if isinstance(raw, list):
        out: list[str] = []
        for item in raw:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
        return out
    return []


def _normalize_json_freshness_rules(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _normalize_str_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw] if raw else []
    if isinstance(raw, list):
        return [str(x) for x in raw if isinstance(x, str) and x]
    return []


def _normalize_file_not_contains(raw: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if raw is None:
        return pairs
    if isinstance(raw, dict):
        if "path" in raw:
            raw = [raw]
        else:
            for path_key, needles in raw.items():
                if not isinstance(path_key, str) or not path_key.strip():
                    continue
                for needle in _normalize_str_list(needles):
                    pairs.append((path_key.strip(), needle))
            return pairs
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            raw_path = item.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                continue
            needles: list[str] = []
            for key in ("substring", "text", "contains"):
                val = item.get(key)
                if isinstance(val, str) and val:
                    needles.append(val)
            for key in ("substrings", "patterns"):
                needles.extend(_normalize_str_list(item.get(key)))
            for needle in needles:
                pairs.append((raw_path.strip(), needle))
    return pairs


def collect_watched_paths(spec: dict[str, Any], workdir: Path) -> list[Path]:
    """Gather all deduplicated artifact paths referenced by invariants or watch_paths."""
    ordered: list[Path] = []
    seen: set[Path] = set()

    def add(raw: str | Path) -> None:
        if isinstance(raw, str) and raw.strip().lower() == "stdout":
            return
        rp = resolve_path(raw, workdir)
        if rp not in seen:
            seen.add(rp)
            ordered.append(rp)

    for key in (
        "watch_paths",
        "require_file_changed",
        "require_file_nonempty",
        "require_file_exists",
    ):
        items = spec.get(key) or []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, str) and item.strip():
                    add(item.strip())

    for ja in spec.get("json_assertions") or []:
        if isinstance(ja, dict) and isinstance(ja.get("path"), str) and ja["path"].strip():
            add(ja["path"].strip())

    for target in _normalize_json_object_targets(spec.get("json_object")):
        add(target)

    for rule in _normalize_json_freshness_rules(spec.get("json_freshness_seconds")):
        raw_p = rule.get("path")
        if isinstance(raw_p, str) and raw_p.strip():
            add(raw_p.strip())

    for raw_p, _ in _normalize_file_not_contains(spec.get("file_not_contains")):
        add(raw_p)

    return ordered


def resolve_json_pointer(doc: Any, pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSON Pointer against parsed JSON data."""
    if pointer == "":
        return (True, doc)
    if not pointer.startswith("/"):
        raise ValueError(f"Invalid RFC 6901 JSON Pointer (must be '' or start with '/'): {pointer!r}")

    cur = doc
    for raw_tok in pointer[1:].split("/"):
        tok = raw_tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if tok not in cur:
                return (False, None)
            cur = cur[tok]
        elif isinstance(cur, list):
            if not tok.isdigit() or (len(tok) > 1 and tok.startswith("0")):
                return (False, None)
            idx = int(tok)
            if idx < 0 or idx >= len(cur):
                return (False, None)
            cur = cur[idx]
        else:
            return (False, None)
    return (True, cur)


def _is_nonempty_json_value(val: Any) -> bool:
    if val is None or val is False:
        return False
    if isinstance(val, (str, list, dict)):
        return len(val) > 0
    return True


def _eval_json_op(found: bool, actual: Any, op: str, expected: Any) -> tuple[bool, str]:
    if op not in SUPPORTED_JSON_OPS:
        return (False, f"unsupported_operator:{op}")

    if op == "exists":
        want_exists = True if expected is None else bool(expected)
        ok = found is want_exists
        return (ok, "ok" if ok else f"pointer_exists={found} (expected {want_exists})")

    if not found:
        return (False, "pointer_not_found")

    if op == "nonempty":
        ok = _is_nonempty_json_value(actual)
        return (ok, "ok" if ok else f"value_empty:{actual!r}")

    if op == "eq":
        ok = actual == expected and type(actual) is not bool or (
            isinstance(expected, bool) and actual is expected
        )
        if not isinstance(expected, bool) and not isinstance(actual, bool):
            ok = actual == expected
        return (ok, "ok" if ok else f"expected == {expected!r}, got {actual!r}")

    if op == "ne":
        if isinstance(expected, bool) or isinstance(actual, bool):
            ok = actual is not expected
        else:
            ok = actual != expected
        return (ok, "ok" if ok else f"expected != {expected!r}, got {actual!r}")

    # Numeric / ordered comparisons
    if isinstance(actual, bool) or isinstance(expected, bool):
        return (False, f"cannot_order_boolean:{actual!r}")
    if not isinstance(actual, (int, float)) or not isinstance(expected, (int, float)):
        return (False, f"non_numeric_operand:actual={actual!r},expected={expected!r}")

    if op == "gt":
        ok = actual > expected
    elif op == "gte":
        ok = actual >= expected
    elif op == "lt":
        ok = actual < expected
    elif op == "lte":
        ok = actual <= expected
    else:
        ok = False
    return (ok, "ok" if ok else f"expected {op} {expected!r}, got {actual!r}")


def _parse_timestamp_value(value: Any) -> tuple[bool, float | None, str]:
    """Parse an ISO-8601 UTC timestamp string or numeric Unix epoch seconds into float epoch."""
    if isinstance(value, bool):
        return (False, None, "invalid_timestamp_type:bool")
    if isinstance(value, (int, float)):
        fval = float(value)
        if not math.isfinite(fval) or fval < 0:
            return (False, None, f"invalid_unix_epoch:{value!r}")
        return (True, fval, "unix_epoch")
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return (False, None, "empty_timestamp_string")
        iso = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        try:
            parsed = dt.datetime.fromisoformat(iso)
        except ValueError:
            return (False, None, f"invalid_iso8601_timestamp:{s[:60]!r}")
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return (True, parsed.timestamp(), "iso8601")
    return (False, None, f"invalid_timestamp_type:{type(value).__name__}")


def _load_json_target(
    raw_target: str,
    workdir: Path,
    parsed_cache: dict[str, tuple[bool, Any, str | None]],
    stdout_text: str | None = None,
) -> tuple[str, bool, Any, str | None]:
    if raw_target.strip().lower() == "stdout":
        key = "__stdout__"
        if key not in parsed_cache:
            if stdout_text is None:
                parsed_cache[key] = (False, None, "stdout_unavailable")
            elif not stdout_text.strip():
                parsed_cache[key] = (False, None, "empty_stdout")
            else:
                try:
                    parsed_cache[key] = (True, json.loads(stdout_text), None)
                except Exception as exc:
                    parsed_cache[key] = (False, None, f"invalid_json:{exc}")
        ok, doc, err = parsed_cache[key]
        return ("stdout", ok, doc, err)

    rp = str(resolve_path(raw_target, workdir))
    if rp not in parsed_cache:
        fp = Path(rp)
        if not fp.is_file():
            parsed_cache[rp] = (False, None, "file_missing")
        else:
            try:
                parsed_cache[rp] = (
                    True,
                    json.loads(fp.read_text(encoding="utf-8")),
                    None,
                )
            except Exception as exc:
                parsed_cache[rp] = (False, None, f"invalid_json:{exc}")
    ok, doc, err = parsed_cache[rp]
    return (rp, ok, doc, err)


def evaluate_file_and_json_invariants(
    spec: dict[str, Any],
    workdir: Path,
    post_snapshots: dict[str, dict[str, Any]],
    pre_snapshots: dict[str, dict[str, Any]] | None = None,
    last_verified_age_seconds: float | None = None,
    prior_receipts_exist: bool = False,
    stdout_text: str | None = None,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Evaluate file existence/nonempty/changed, JSON object/assertions/freshness, sentinels, and silence window."""
    results: list[dict[str, Any]] = []
    eval_now = dt.datetime.now(dt.timezone.utc).timestamp() if now_ts is None else float(now_ts)

    # 1. require_file_changed (only when pre_snapshots are supplied)
    if pre_snapshots is not None:
        for raw_p in spec.get("require_file_changed") or []:
            rp = str(resolve_path(raw_p, workdir))
            pre = pre_snapshots.get(rp) or {"exists": False, "sha256": None}
            post = post_snapshots.get(rp) or snapshot_artifact(rp)
            changed = bool(
                post["exists"]
                and post["sha256"] is not None
                and (not pre["exists"] or pre["sha256"] != post["sha256"])
            )
            reason = (
                "created"
                if changed and not pre["exists"]
                else "sha256_changed"
                if changed
                else "missing_after_run"
                if not post["exists"]
                else "unchanged_sha256"
            )
            results.append(
                {
                    "invariant": "require_file_changed",
                    "target": rp,
                    "verdict": "pass" if changed else "fail",
                    "before_sha256": pre.get("sha256"),
                    "after_sha256": post.get("sha256"),
                    "size_bytes": post.get("size_bytes", 0),
                    "reason": reason,
                }
            )

    # 2. require_file_exists
    for raw_p in spec.get("require_file_exists") or []:
        rp = str(resolve_path(raw_p, workdir))
        post = post_snapshots.get(rp) or snapshot_artifact(rp)
        ok = bool(post["exists"])
        results.append(
            {
                "invariant": "require_file_exists",
                "target": rp,
                "verdict": "pass" if ok else "fail",
                "size_bytes": post.get("size_bytes", 0),
                "sha256": post.get("sha256"),
                "reason": "exists" if ok else "file_missing",
            }
        )

    # 3. require_file_nonempty
    for raw_p in spec.get("require_file_nonempty") or []:
        rp = str(resolve_path(raw_p, workdir))
        post = post_snapshots.get(rp) or snapshot_artifact(rp)
        ok = bool(post["exists"] and int(post.get("size_bytes", 0)) > 0)
        reason = (
            "nonempty"
            if ok
            else "file_missing"
            if not post["exists"]
            else "zero_bytes"
        )
        results.append(
            {
                "invariant": "require_file_nonempty",
                "target": rp,
                "verdict": "pass" if ok else "fail",
                "size_bytes": post.get("size_bytes", 0),
                "sha256": post.get("sha256"),
                "reason": reason,
            }
        )

    parsed_cache: dict[str, tuple[bool, Any, str | None]] = {}

    # 4. json_object (target file or stdout must parse as a JSON object / dict)
    for raw_target in _normalize_json_object_targets(spec.get("json_object")):
        target_label, loaded_ok, doc, load_err = _load_json_target(
            raw_target, workdir, parsed_cache, stdout_text=stdout_text
        )
        if not loaded_ok:
            results.append(
                {
                    "invariant": "json_object",
                    "target": target_label,
                    "verdict": "fail",
                    "actual_type": None,
                    "reason": load_err,
                }
            )
            continue
        is_obj = isinstance(doc, dict)
        actual_type = type(doc).__name__
        results.append(
            {
                "invariant": "json_object",
                "target": target_label,
                "verdict": "pass" if is_obj else "fail",
                "actual_type": actual_type,
                "reason": "json_object" if is_obj else f"expected_json_object_got_{actual_type}",
            }
        )

    # 5. json_assertions
    for assertion in spec.get("json_assertions") or []:
        raw_p = assertion["path"]
        pointer = str(assertion.get("pointer", ""))
        op = str(assertion.get("op", "eq"))
        expected = assertion.get("value")
        target_label, loaded_ok, doc, load_err = _load_json_target(
            raw_p, workdir, parsed_cache, stdout_text=stdout_text
        )
        if not loaded_ok:
            results.append(
                {
                    "invariant": "json_assertion",
                    "target": f"{target_label}#{pointer}",
                    "op": op,
                    "expected": expected,
                    "actual": None,
                    "verdict": "fail",
                    "reason": load_err,
                }
            )
            continue

        try:
            found, actual_val = resolve_json_pointer(doc, pointer)
            ok, detail = _eval_json_op(found, actual_val, op, expected)
        except ValueError as exc:
            actual_val = None
            ok = False
            detail = str(exc)

        results.append(
            {
                "invariant": "json_assertion",
                "target": f"{target_label}#{pointer}",
                "op": op,
                "expected": expected,
                "actual": actual_val if ok or detail != "pointer_not_found" else None,
                "verdict": "pass" if ok else "fail",
                "reason": detail,
            }
        )

    # 6. json_freshness_seconds
    for rule in _normalize_json_freshness_rules(spec.get("json_freshness_seconds")):
        raw_p = str(rule.get("path", ""))
        pointer = str(rule.get("pointer", rule.get("json_path", "")))
        raw_max_age = rule.get("max_age_seconds", rule.get("max_age", rule.get("seconds")))
        allow_future = float(rule.get("allow_future_seconds", DEFAULT_ALLOW_FUTURE_SECONDS))

        if raw_max_age is None or isinstance(raw_max_age, bool):
            results.append(
                {
                    "invariant": "json_freshness_seconds",
                    "target": f"{raw_p}#{pointer}",
                    "max_age_seconds": None,
                    "actual_age_seconds": None,
                    "verdict": "fail",
                    "reason": "missing_max_age_seconds",
                }
            )
            continue
        max_age = float(raw_max_age)

        target_label, loaded_ok, doc, load_err = _load_json_target(
            raw_p, workdir, parsed_cache, stdout_text=stdout_text
        )
        if not loaded_ok:
            results.append(
                {
                    "invariant": "json_freshness_seconds",
                    "target": f"{target_label}#{pointer}",
                    "max_age_seconds": max_age,
                    "actual_age_seconds": None,
                    "verdict": "fail",
                    "reason": load_err,
                }
            )
            continue

        try:
            found, actual_val = resolve_json_pointer(doc, pointer)
        except ValueError as exc:
            results.append(
                {
                    "invariant": "json_freshness_seconds",
                    "target": f"{target_label}#{pointer}",
                    "max_age_seconds": max_age,
                    "actual_age_seconds": None,
                    "verdict": "fail",
                    "reason": str(exc),
                }
            )
            continue

        if not found:
            results.append(
                {
                    "invariant": "json_freshness_seconds",
                    "target": f"{target_label}#{pointer}",
                    "max_age_seconds": max_age,
                    "actual_age_seconds": None,
                    "verdict": "fail",
                    "reason": "pointer_not_found",
                }
            )
            continue

        ts_ok, parsed_ts, ts_detail = _parse_timestamp_value(actual_val)
        if not ts_ok or parsed_ts is None:
            results.append(
                {
                    "invariant": "json_freshness_seconds",
                    "target": f"{target_label}#{pointer}",
                    "max_age_seconds": max_age,
                    "actual_value": actual_val,
                    "actual_age_seconds": None,
                    "verdict": "fail",
                    "reason": ts_detail,
                }
            )
            continue

        age_sec = eval_now - parsed_ts
        if age_sec < -allow_future:
            ok = False
            reason = f"timestamp_in_future({-age_sec:.2f}s > skew {allow_future:.2f}s)"
        elif age_sec > max_age:
            ok = False
            reason = f"stale_timestamp({age_sec:.2f}s > {max_age:.2f}s)"
        else:
            ok = True
            reason = f"fresh({age_sec:.2f}s <= {max_age:.2f}s)"

        results.append(
            {
                "invariant": "json_freshness_seconds",
                "target": f"{target_label}#{pointer}",
                "max_age_seconds": max_age,
                "actual_value": actual_val,
                "actual_age_seconds": round(age_sec, 3),
                "verdict": "pass" if ok else "fail",
                "reason": reason,
            }
        )

    # 7. file_not_contains
    text_cache: dict[str, tuple[bool, str, str | None]] = {}
    for raw_p, needle in _normalize_file_not_contains(spec.get("file_not_contains")):
        rp = str(resolve_path(raw_p, workdir))
        if rp not in text_cache:
            fp = Path(rp)
            if not fp.is_file():
                text_cache[rp] = (False, "", "file_missing")
            else:
                try:
                    text_cache[rp] = (
                        True,
                        fp.read_text(encoding="utf-8", errors="replace"),
                        None,
                    )
                except Exception as exc:
                    text_cache[rp] = (False, "", f"read_error:{exc}")

        ok_read, content, read_err = text_cache[rp]
        if not ok_read:
            results.append(
                {
                    "invariant": "file_not_contains",
                    "target": rp,
                    "forbidden": needle,
                    "verdict": "fail",
                    "reason": read_err,
                }
            )
            continue

        found_bad = needle in content
        results.append(
            {
                "invariant": "file_not_contains",
                "target": rp,
                "forbidden": needle,
                "verdict": "fail" if found_bad else "pass",
                "reason": (
                    f"forbidden_substring_found:{needle[:60]!r}" if found_bad else "absent"
                ),
            }
        )

    # 8. max_silence_seconds
    max_silence = spec.get("max_silence_seconds")
    if max_silence is not None:
        limit_sec = float(max_silence)
        if not prior_receipts_exist and last_verified_age_seconds is None:
            ok = True
            reason = "initial_run_no_prior_receipt"
        elif last_verified_age_seconds is None:
            ok = False
            reason = "no_prior_verified_receipt_in_ledger"
        elif last_verified_age_seconds <= limit_sec:
            ok = True
            reason = f"within_silence_sla({last_verified_age_seconds:.2f}s <= {limit_sec:.2f}s)"
        else:
            ok = False
            reason = f"silence_sla_breached({last_verified_age_seconds:.2f}s > {limit_sec:.2f}s)"

        results.append(
            {
                "invariant": "max_silence_seconds",
                "target": "ledger",
                "expected_max_seconds": limit_sec,
                "actual_silence_seconds": (
                    round(last_verified_age_seconds, 3)
                    if last_verified_age_seconds is not None
                    else None
                ),
                "verdict": "pass" if ok else "fail",
                "reason": reason,
            }
        )

    return results


def evaluate_stdout_not_contains(
    spec: dict[str, Any], stdout_text: str
) -> list[dict[str, Any]]:
    """Evaluate literal forbidden substrings against stdout."""
    verdicts: list[dict[str, Any]] = []
    for needle in _normalize_str_list(spec.get("stdout_not_contains")):
        found_bad = needle in stdout_text
        verdicts.append(
            {
                "invariant": "stdout_not_contains",
                "target": "stdout",
                "forbidden": needle,
                "verdict": "fail" if found_bad else "pass",
                "reason": (
                    f"forbidden_substring_found:{needle[:60]!r}" if found_bad else "absent"
                ),
            }
        )
    return verdicts


def evaluate_execution_invariants(
    spec: dict[str, Any],
    exit_code: int | None,
    timed_out: bool,
    duration_ms: float,
    stdout_text: str,
    stdout_bytes: int,
) -> tuple[bool, list[dict[str, Any]]]:
    """Evaluate command exit code, duration bounds, and stdout invariants.

    Returns (command_exit_ok, execution_invariant_verdicts).
    """
    verdicts: list[dict[str, Any]] = []

    expected_ec = spec.get("expect_exit_code", 0)
    if isinstance(expected_ec, list):
        allowed_codes = [int(x) for x in expected_ec]
    else:
        allowed_codes = [int(expected_ec)]

    command_ok = (not timed_out) and (exit_code in allowed_codes)
    verdicts.append(
        {
            "invariant": "expect_exit_code",
            "target": "command",
            "expected": allowed_codes[0] if len(allowed_codes) == 1 else allowed_codes,
            "actual": "timeout" if timed_out else exit_code,
            "verdict": "pass" if command_ok else "fail",
            "reason": (
                "matched"
                if command_ok
                else "command_timed_out"
                if timed_out
                else f"unexpected_exit_code:{exit_code}"
            ),
        }
    )

    if spec.get("min_duration_ms") is not None:
        min_ms = float(spec["min_duration_ms"])
        ok = duration_ms >= min_ms
        verdicts.append(
            {
                "invariant": "min_duration_ms",
                "target": "command",
                "expected_min_ms": min_ms,
                "actual_ms": round(duration_ms, 3),
                "verdict": "pass" if ok else "fail",
                "reason": "ok" if ok else f"finished_too_fast({duration_ms:.2f}ms < {min_ms:.2f}ms)",
            }
        )

    if spec.get("max_duration_ms") is not None:
        max_ms = float(spec["max_duration_ms"])
        ok = (not timed_out) and duration_ms <= max_ms
        verdicts.append(
            {
                "invariant": "max_duration_ms",
                "target": "command",
                "expected_max_ms": max_ms,
                "actual_ms": round(duration_ms, 3),
                "verdict": "pass" if ok else "fail",
                "reason": "ok" if ok else f"exceeded_max_duration({duration_ms:.2f}ms > {max_ms:.2f}ms)",
            }
        )

    if spec.get("min_stdout_bytes") is not None:
        min_b = int(spec["min_stdout_bytes"])
        ok = stdout_bytes >= min_b
        verdicts.append(
            {
                "invariant": "min_stdout_bytes",
                "target": "stdout",
                "expected_min_bytes": min_b,
                "actual_bytes": stdout_bytes,
                "verdict": "pass" if ok else "fail",
                "reason": "ok" if ok else f"stdout_too_short({stdout_bytes} < {min_b})",
            }
        )

    if spec.get("stdout_regex") is not None:
        pat = str(spec["stdout_regex"])
        ok = bool(re.search(pat, stdout_text, re.MULTILINE))
        verdicts.append(
            {
                "invariant": "stdout_regex",
                "target": "stdout",
                "pattern": pat,
                "verdict": "pass" if ok else "fail",
                "reason": "matched" if ok else "pattern_not_found",
            }
        )

    if spec.get("forbid_stdout_regex") is not None:
        pat = str(spec["forbid_stdout_regex"])
        m = re.search(pat, stdout_text, re.MULTILINE)
        ok = m is None
        verdicts.append(
            {
                "invariant": "forbid_stdout_regex",
                "target": "stdout",
                "pattern": pat,
                "verdict": "pass" if ok else "fail",
                "reason": "absent" if ok else f"forbidden_match:{m.group(0)[:60]!r}",
            }
        )

    verdicts.extend(evaluate_stdout_not_contains(spec, stdout_text))

    return (command_ok, verdicts)
