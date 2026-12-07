"""Zero-dependency MCP stdio server (JSON-RPC 2.0) for ProofCron."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .receipt import summarize_ledger_status, verify_receipt_file
from .runner import check_invariants_readonly, load_job_spec

DEFAULT_PROTOCOL_VERSION = "2024-11-05"


def get_mcp_tools_schema() -> list[dict[str, Any]]:
    return [
        {
            "name": "proofcron_verify_ledger",
            "description": (
                "Offline verify ProofCron execution receipts or JSONL ledgers "
                "(schema, canonical SHA-256 pre-run commit_hash & prev_receipt_hash chain links, "
                "artifact pre/post commitments, and BIP-340 Schnorr signatures; backward-compatible "
                "with v0.1.0 receipts)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to receipt .json or .jsonl ledger (defaults to server --ledger).",
                    },
                    "pubkey": {
                        "type": "string",
                        "description": "Optional 64-hex x-only BIP-340 public key to enforce.",
                    },
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "proofcron_status",
            "description": (
                "Summarize consecutive passes/failures, silent-failure count, last verified "
                "timestamp, and staleness breach from a ProofCron receipt ledger."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ledger_path": {
                        "type": "string",
                        "description": "Path to receipts.jsonl (defaults to server --ledger).",
                    },
                    "max_age_seconds": {
                        "type": "number",
                        "description": "Maximum allowed age since last verified run before marking stale.",
                    },
                    "job_id": {
                        "type": "string",
                        "description": "Optional job_id filter.",
                    },
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "proofcron_check_invariants",
            "description": (
                "Safely evaluate declarative file, JSON object, RFC 6901 JSON Pointer, "
                "timestamp freshness, error-sentinel, and ledger silence output invariants "
                "(require_file_exists, require_file_nonempty, json_object, json_assertions, "
                "json_freshness_seconds, file_not_contains, stdout_not_contains, "
                "max_silence_seconds) in read-only mode without executing shell commands."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_path": {
                        "type": "string",
                        "description": "Path to a job_spec.json file.",
                    },
                    "spec": {
                        "type": "object",
                        "description": "Inline invariant specification object.",
                        "properties": {
                            "require_file_exists": {
                                "type": "array",
                                "items": {"type": "string"},
                            },
                            "require_file_nonempty": {
                                "type": "array",
                                "items": {"type": "string"},
                            },
                            "json_object": {
                                "description": "File paths or 'stdout' that must parse as a JSON object.",
                                "oneOf": [
                                    {"type": "boolean"},
                                    {"type": "string"},
                                    {"type": "array", "items": {"type": "string"}},
                                ],
                            },
                            "json_assertions": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "path": {"type": "string"},
                                        "pointer": {"type": "string"},
                                        "op": {"type": "string"},
                                        "value": {},
                                    },
                                    "required": ["path"],
                                },
                            },
                            "json_freshness_seconds": {
                                "type": "array",
                                "description": (
                                    "Verify an ISO-8601 UTC timestamp or Unix epoch at a JSON Pointer "
                                    "is within max_age_seconds of evaluation time."
                                ),
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "path": {"type": "string"},
                                        "pointer": {"type": "string"},
                                        "max_age_seconds": {"type": "number"},
                                        "allow_future_seconds": {"type": "number"},
                                    },
                                    "required": ["path", "max_age_seconds"],
                                },
                            },
                            "file_not_contains": {
                                "description": "Error sentinel substrings forbidden in output files.",
                                "oneOf": [
                                    {"type": "object"},
                                    {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "path": {"type": "string"},
                                                "substring": {"type": "string"},
                                                "substrings": {
                                                    "type": "array",
                                                    "items": {"type": "string"},
                                                },
                                            },
                                            "required": ["path"],
                                        },
                                    },
                                ],
                            },
                            "stdout_not_contains": {
                                "description": "Error sentinel substrings forbidden in captured stdout.",
                                "oneOf": [
                                    {"type": "string"},
                                    {"type": "array", "items": {"type": "string"}},
                                ],
                            },
                            "max_silence_seconds": {"type": "number"},
                        },
                        "additionalProperties": True,
                    },
                    "workdir": {
                        "type": "string",
                        "description": "Optional base directory for resolving relative artifact paths.",
                    },
                    "ledger_path": {
                        "type": "string",
                        "description": "Optional receipt ledger path for max_silence_seconds checks.",
                    },
                    "stdout": {
                        "type": "string",
                        "description": "Optional captured stdout string for read-only stdout invariants (json_object, json_freshness_seconds, stdout_not_contains).",
                    },
                },
                "additionalProperties": False,
            },
        },
    ]


def _dispatch_tool_call(
    name: str, arguments: dict[str, Any], default_ledger: Path | None
) -> dict[str, Any]:
    if name == "proofcron_verify_ledger":
        raw_path = arguments.get("path") or (str(default_ledger) if default_ledger else None)
        if not raw_path:
            raise ValueError("Provide 'path' or start server with --ledger")
        res = verify_receipt_file(raw_path, expected_pubkey=arguments.get("pubkey"))
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "structuredContent": res,
            "isError": False,
        }

    if name == "proofcron_status":
        raw_ledger = arguments.get("ledger_path") or (
            str(default_ledger) if default_ledger else None
        )
        if not raw_ledger:
            raise ValueError("Provide 'ledger_path' or start server with --ledger")
        max_age = arguments.get("max_age_seconds")
        res = summarize_ledger_status(
            raw_ledger,
            max_age_seconds=float(max_age) if max_age is not None else None,
            job_id=arguments.get("job_id"),
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "structuredContent": res,
            "isError": False,
        }

    if name == "proofcron_check_invariants":
        spec_path = arguments.get("spec_path")
        inline_spec = arguments.get("spec")
        if spec_path:
            loaded_spec, spec_dir = load_job_spec(spec_path)
            wd = arguments.get("workdir") or (str(spec_dir) if spec_dir else None)
        elif isinstance(inline_spec, dict):
            loaded_spec = inline_spec
            wd = arguments.get("workdir")
        else:
            raise ValueError("Provide either 'spec_path' or 'spec'")

        ledger_arg = arguments.get("ledger_path") or (
            str(default_ledger) if default_ledger else None
        )
        stdout_arg = arguments.get("stdout")
        res = check_invariants_readonly(
            loaded_spec,
            workdir=wd,
            ledger_path=ledger_arg,
            stdout=str(stdout_arg) if stdout_arg is not None else None,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "structuredContent": res,
            "isError": False,
        }

    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_message(
    msg: dict[str, Any], default_ledger: Path | None
) -> dict[str, Any] | None:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) else None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
        }

    if "id" not in msg:
        return None

    req_id = msg["id"]
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        proto = (
            params.get("protocolVersion")
            if isinstance(params, dict) and isinstance(params.get("protocolVersion"), str)
            else DEFAULT_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "proofcron", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": get_mcp_tools_schema()},
        }

    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing tool 'name' in params"},
            }
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool 'arguments' must be an object"},
            }
        try:
            res = _dispatch_tool_call(params["name"], tool_args, default_ledger)
            return {"jsonrpc": "2.0", "id": req_id, "result": res}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    while True:
        line = stream.readline()
        if not line:
            return (None, "eof")
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return (json.loads(body.decode("utf-8")), "content-length")

        return (json.loads(stripped.decode("utf-8")), "line")


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header)
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_mcp_stdio(ledger_path: str | Path | None = None) -> int:
    default_ledger = Path(ledger_path).expanduser().resolve() if ledger_path else None
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        try:
            msg, framing = _read_message(in_stream)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(out_stream, err, "line")
            continue

        if msg is None:
            return 0

        resp = handle_jsonrpc_message(msg, default_ledger)
        if resp is not None:
            _write_message(out_stream, resp, framing)
