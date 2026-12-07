#!/usr/bin/env python3
"""Build a deterministic zero-dependency .mcpb bundle and server.json for ProofCron."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_PKG = ROOT / "src" / "proofcron"
DIST_DIR = ROOT / "dist"

FIXED_ZIP_DT = (2026, 12, 7, 0, 0, 0)
VERSION = "0.2.0"
BUNDLE_NAME = f"proofcron-{VERSION}.mcpb"
GITHUB_REPO = "mariahlamb34-lab/proofcron"
GITHUB_REPO_ID = "1486351282"
MCP_SERVER_NAME = "sh.surge.neonlive/proofcron"

ENTRYPOINT_SOURCE = """#!/usr/bin/env python3
\"\"\"MCPB stdio entrypoint for ProofCron.\"\"\"

from __future__ import annotations

import os
import sys

LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")
if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)

from proofcron.mcp_server import serve_mcp_stdio  # noqa: E402


def main() -> int:
    ledger_override = os.environ.get("PROOFCRON_LEDGER") or None
    if len(sys.argv) >= 3 and sys.argv[1] == "--ledger":
        ledger_override = sys.argv[2]
    return serve_mcp_stdio(ledger_override)


if __name__ == "__main__":
    raise SystemExit(main())
"""


def build_manifest() -> dict:
    return {
        "manifest_version": "0.3",
        "name": "proofcron",
        "display_name": "ProofCron — Output-Invariant Cron & BIP-340 Witness",
        "version": VERSION,
        "description": (
            "Zero-dependency output-invariant cron wrapper & "
            "BIP-340 signed execution receipt ledger."
        ),
        "author": {
            "name": "neonlive",
            "url": "https://neonlive.surge.sh/",
        },
        "repository": {
            "type": "git",
            "url": f"https://github.com/{GITHUB_REPO}.git",
        },
        "homepage": f"https://github.com/{GITHUB_REPO}",
        "documentation": f"https://github.com/{GITHUB_REPO}#readme",
        "support": f"https://github.com/{GITHUB_REPO}/issues",
        "license": "MIT",
        "keywords": [
            "mcp",
            "cron",
            "bip340",
            "nostr",
            "invariants",
            "observability",
            "ai-agents",
        ],
        "server": {
            "type": "python",
            "entry_point": "server/main.py",
            "mcp_config": {
                "command": "python3",
                "args": ["${__dirname}/server/main.py"],
                "env": {
                    "PYTHONPATH": "${__dirname}/server/lib",
                },
                "platform_overrides": {
                    "win32": {
                        "command": "python",
                        "args": ["${__dirname}/server/main.py"],
                        "env": {
                            "PYTHONPATH": "${__dirname}/server/lib",
                        },
                    }
                },
            },
        },
        "tools": [
            {
                "name": "proofcron_verify_ledger",
                "description": (
                    "Offline verify ProofCron execution receipts or JSONL ledgers "
                    "(schema, canonical SHA-256 pre-run commit_hash & prev_receipt_hash chain links, "
                    "artifact pre/post commitments, and BIP-340 Schnorr signatures; backward-compatible "
                    "with v0.1.0 receipts)."
                ),
            },
            {
                "name": "proofcron_status",
                "description": (
                    "Summarize consecutive passes/failures, silent-failure count, last verified "
                    "timestamp, and staleness breach from a ProofCron receipt ledger."
                ),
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
            },
        ],
        "tools_generated": False,
        "compatibility": {
            "platforms": ["darwin", "win32", "linux"],
            "runtimes": {
                "python": ">=3.10",
            },
        },
    }


def _add_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix
    zi.external_attr = (0o100000 | mode) << 16
    zf.writestr(zi, data)


def main() -> int:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    bundle_path = DIST_DIR / BUNDLE_NAME

    entries: list[tuple[str, bytes, int]] = []
    manifest_bytes = (json.dumps(build_manifest(), indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    entries.append(("manifest.json", manifest_bytes, 0o644))
    entries.append(("server/main.py", ENTRYPOINT_SOURCE.encode("utf-8"), 0o755))
    entries.append(("LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644))
    entries.append(("README.md", (ROOT / "README.md").read_bytes(), 0o644))

    for py_file in sorted(SRC_PKG.glob("*.py")):
        arc = f"server/lib/proofcron/{py_file.name}"
        entries.append((arc, py_file.read_bytes(), 0o644))

    entries.sort(key=lambda item: item[0])

    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, raw_bytes, mode in entries:
            _add_zip_bytes(zf, arcname, raw_bytes, mode=mode)

    sha256_hex = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    (DIST_DIR / "SHA256SUMS.txt").write_text(
        f"{sha256_hex}  {BUNDLE_NAME}\n", encoding="utf-8"
    )

    server_json = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": MCP_SERVER_NAME,
        "title": "ProofCron — Output-Invariant Cron & BIP-340 Witness",
        "description": (
            "Zero-dependency output-invariant cron wrapper & "
            "BIP-340 signed execution receipt ledger"
        ),
        "version": VERSION,
        "websiteUrl": f"https://github.com/{GITHUB_REPO}",
        "repository": {
            "url": f"https://github.com/{GITHUB_REPO}",
            "source": "github",
            "id": GITHUB_REPO_ID,
        },
        "packages": [
            {
                "registryType": "mcpb",
                "identifier": (
                    f"https://github.com/{GITHUB_REPO}/releases/download/v{VERSION}/{BUNDLE_NAME}"
                ),
                "version": VERSION,
                "fileSha256": sha256_hex,
                "transport": {
                    "type": "stdio",
                },
            }
        ],
    }
    (ROOT / "server.json").write_text(
        json.dumps(server_json, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "bundle": str(bundle_path),
                "size_bytes": bundle_path.stat().st_size,
                "sha256": sha256_hex,
                "server_json": str(ROOT / "server.json"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
