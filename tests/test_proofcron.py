"""Comprehensive unit & integration tests for ProofCron."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from proofcron.cli import main as cli_main
from proofcron.crypto import (
    generate_keypair,
    load_keyfile,
    pubkey_from_privkey,
    schnorr_sign,
    schnorr_verify,
)
from proofcron.invariants import resolve_json_pointer, snapshot_artifact
from proofcron.receipt import summarize_ledger_status, verify_receipt_file


class ProofCronTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_bip340_official_vectors_and_tamper_rejection(self) -> None:
        # Official BIP-340 Test Vector 0 (even-Y pubkey)
        sk0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
        pk0 = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
        aux0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
        msg0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
        sig0_expected = bytes.fromhex(
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
            "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
        )
        self.assertEqual(pubkey_from_privkey(sk0), pk0)
        sig0 = schnorr_sign(msg0, sk0, aux0)
        self.assertEqual(sig0, sig0_expected)
        self.assertTrue(schnorr_verify(msg0, pk0, sig0))

        # Official BIP-340 Test Vector 1 (tests odd-Y secret negation & non-zero aux_rand)
        sk1 = bytes.fromhex("B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF")
        pk1 = bytes.fromhex("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659")
        aux1 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000001")
        msg1 = bytes.fromhex("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")
        sig1_expected = bytes.fromhex(
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
            "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"
        )
        self.assertEqual(pubkey_from_privkey(sk1), pk1)
        sig1 = schnorr_sign(msg1, sk1, aux1)
        self.assertEqual(sig1, sig1_expected)
        self.assertTrue(schnorr_verify(msg1, pk1, sig1))

        # Bit-flip tamper must fail verification
        bad_sig = bytearray(sig0)
        bad_sig[-1] ^= 0x01
        self.assertFalse(schnorr_verify(msg0, pk0, bytes(bad_sig)))
        bad_msg = bytearray(msg0)
        bad_msg[0] ^= 0x80
        self.assertFalse(schnorr_verify(bytes(bad_msg), pk0, sig0))

    def test_keygen_permissions_and_secret_hygiene(self) -> None:
        key_file = self.tmp_path / "signer.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["keygen", "--out", str(key_file), "--json"])
        self.assertEqual(rc, 0)

        stdout_data = json.loads(buf.getvalue())
        self.assertIn("pubkey", stdout_data)
        self.assertNotIn("seckey", buf.getvalue())
        self.assertNotIn("privkey", buf.getvalue())

        mode = stat.S_IMODE(os.stat(key_file).st_mode)
        self.assertEqual(mode, 0o600)

        sk, pk = load_keyfile(key_file)
        self.assertEqual(pk.hex(), stdout_data["pubkey"])
        self.assertEqual(len(sk), 32)

    def test_verified_run_and_offline_verification(self) -> None:
        key_file = self.tmp_path / "key.json"
        cli_main(["keygen", "--out", str(key_file), "--json"])
        _, pk = load_keyfile(key_file)

        out_json = self.tmp_path / "report.json"
        ledger = self.tmp_path / "receipts.jsonl"
        worker_script = self.tmp_path / "job.py"
        worker_script.write_text(
            "import json, pathlib\n"
            f"p = pathlib.Path({str(out_json)!r})\n"
            "p.write_text(json.dumps({'status': 'ok', 'items_count': 42, 'metrics': {'a/b': [99]}}))\n"
            "print('JOB_COMPLETED items=42')\n",
            encoding="utf-8",
        )

        spec = {
            "job_id": "hourly_sync",
            "workdir": str(self.tmp_path),
            "command": [sys.executable, str(worker_script)],
            "expect_exit_code": 0,
            "min_stdout_bytes": 10,
            "stdout_regex": r"JOB_COMPLETED items=\d+",
            "forbid_stdout_regex": r"FATAL|PANIC",
            "require_file_changed": ["report.json"],
            "require_file_nonempty": ["report.json"],
            "json_assertions": [
                {"path": "report.json", "pointer": "/status", "op": "eq", "value": "ok"},
                {"path": "report.json", "pointer": "/items_count", "op": "gt", "value": 0},
                {"path": "report.json", "pointer": "/metrics/a~1b/0", "op": "eq", "value": 99},
                {"path": "report.json", "pointer": "/metrics", "op": "nonempty"},
            ],
            "max_silence_seconds": 3600,
        }
        spec_file = self.tmp_path / "spec.json"
        spec_file.write_text(json.dumps(spec), encoding="utf-8")

        rc = cli_main(
            [
                "run",
                "--spec",
                str(spec_file),
                "--out-ledger",
                str(ledger),
                "--key",
                str(key_file),
            ]
        )
        self.assertEqual(rc, 0)

        ver = verify_receipt_file(ledger, expected_pubkey=pk.hex())
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["exit_code"], 0)
        self.assertEqual(ver["signed_receipts"], 1)

        rc_ver_cli = cli_main(["verify", str(ledger), "--pubkey", pk.hex()])
        self.assertEqual(rc_ver_cli, 0)

    def test_silent_failure_caught_exits_3(self) -> None:
        stale_file = self.tmp_path / "output.json"
        stale_file.write_text(json.dumps({"status": "ok", "items_count": 5}), encoding="utf-8")
        ledger = self.tmp_path / "receipts.jsonl"

        # Case 1: Command exits 0 without updating stale_file -> require_file_changed fails -> exit 3
        spec_stale = {
            "job_id": "silent_noop",
            "workdir": str(self.tmp_path),
            "command": [sys.executable, "-c", "print('ok but did nothing')"],
            "require_file_changed": ["output.json"],
        }
        spec_path = self.tmp_path / "spec_stale.json"
        spec_path.write_text(json.dumps(spec_stale), encoding="utf-8")

        rc1 = cli_main(["run", "--spec", str(spec_path), "--out-ledger", str(ledger)])
        self.assertEqual(rc1, 3)

        # Case 2: Command updates file & exits 0, but emits items_count=0 violating json_assertions -> exit 3
        spec_empty_items = {
            "job_id": "zero_items_bug",
            "workdir": str(self.tmp_path),
            "command": [
                sys.executable,
                "-c",
                f"import pathlib; pathlib.Path({str(stale_file)!r}).write_text('{{\"status\":\"ok\",\"items_count\":0}}')",
            ],
            "require_file_changed": ["output.json"],
            "json_assertions": [
                {"path": "output.json", "pointer": "/items_count", "op": "gt", "value": 0}
            ],
        }
        spec_path2 = self.tmp_path / "spec_zero.json"
        spec_path2.write_text(json.dumps(spec_empty_items), encoding="utf-8")

        rc2 = cli_main(["run", "--spec", str(spec_path2), "--out-ledger", str(ledger)])
        self.assertEqual(rc2, 3)

        # Case 3: Suspiciously instant 1ms job when min_duration_ms=5000 -> exit 3
        rc3 = cli_main(
            [
                "run",
                "--job-id",
                "too_fast",
                "--min-duration-ms",
                "5000",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "pass",
            ]
        )
        self.assertEqual(rc3, 3)

        st = summarize_ledger_status(ledger)
        self.assertEqual(st["silent_failure_count"], 3)
        self.assertEqual(st["verified_count"], 0)
        self.assertEqual(st["consecutive_failures"], 3)

    def test_command_failure_and_timeout_codes(self) -> None:
        ledger = self.tmp_path / "cmd_fail.jsonl"
        rc_fail = cli_main(
            [
                "run",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "import sys; sys.exit(7)",
            ]
        )
        self.assertEqual(rc_fail, 7)

        rc_timeout = cli_main(
            [
                "run",
                "--timeout",
                "0.1",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(2.0)",
            ]
        )
        self.assertEqual(rc_timeout, 124)

        st = summarize_ledger_status(ledger)
        self.assertEqual(st["command_failed_count"], 2)

    def test_tamper_detection_and_wrong_pubkey_exits_2(self) -> None:
        key_file = self.tmp_path / "k.json"
        cli_main(["keygen", "--out", str(key_file)])
        _, other_pk = generate_keypair()

        ledger = self.tmp_path / "signed.jsonl"
        rc = cli_main(
            [
                "run",
                "--key",
                str(key_file),
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "print('hello')",
            ]
        )
        self.assertEqual(rc, 0)

        # Wrong expected pubkey -> exit 2
        self.assertEqual(cli_main(["verify", str(ledger), "--pubkey", other_pk.hex()]), 2)

        # Mutate payload field in receipt -> msg_sha256 mismatch -> exit 2
        rec = json.loads(ledger.read_text(encoding="utf-8").strip())
        tampered = dict(rec)
        tampered["duration_ms"] = 999999.0
        tampered_path = self.tmp_path / "tampered.json"
        tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        self.assertEqual(cli_main(["verify", str(tampered_path)]), 2)

    def test_status_staleness_and_max_silence_sla(self) -> None:
        ledger = self.tmp_path / "sla.jsonl"
        rc1 = cli_main(
            [
                "run",
                "--job-id",
                "heartbeat",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "print('ok')",
            ]
        )
        self.assertEqual(rc1, 0)

        # Fresh ledger passes max-age check
        self.assertEqual(
            cli_main(["status", str(ledger), "--max-age-seconds", "300"]), 0
        )

        # Backdate the receipt timestamp by 7200s to simulate a 2-hour cron outage (with valid hash)
        rec = json.loads(ledger.read_text(encoding="utf-8").strip())
        old_iso = "2026-12-01T00:00:00.000Z"
        rec["finished_at"] = old_iso
        rec["timestamp"] = old_iso
        ledger.write_text(json.dumps(rec) + "\n", encoding="utf-8")

        # Status check with max-age 3600s must flag STALE and exit 2
        self.assertEqual(
            cli_main(["status", str(ledger), "--max-age-seconds", "3600"]), 2
        )

        # Subsequent run with --max-silence-seconds 60 detects the 6-day silence gap -> exit 3
        rc_gap = cli_main(
            [
                "run",
                "--job-id",
                "heartbeat",
                "--max-silence-seconds",
                "60",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "print('late run')",
            ]
        )
        self.assertEqual(rc_gap, 3)

    def test_mcp_stdio_newline_and_content_length(self) -> None:
        key_file = self.tmp_path / "mcp_key.json"
        cli_main(["keygen", "--out", str(key_file)])
        _, pk = load_keyfile(key_file)

        artifact = self.tmp_path / "state.json"
        artifact.write_text(json.dumps({"ok": True, "count": 7}), encoding="utf-8")
        ledger = self.tmp_path / "mcp_receipts.jsonl"
        cli_main(
            [
                "run",
                "--key",
                str(key_file),
                "--out-ledger",
                str(ledger),
                "--require-file-nonempty",
                str(artifact),
                "--",
                sys.executable,
                "-c",
                "print('done')",
            ]
        )

        # 1. Test newline-delimited JSON-RPC 2.0 sequence
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18"},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "proofcron_verify_ledger",
                    "arguments": {"pubkey": pk.hex()},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "proofcron_status",
                    "arguments": {"max_age_seconds": 600},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "proofcron_check_invariants",
                    "arguments": {
                        "workdir": str(self.tmp_path),
                        "spec": {
                            "require_file_nonempty": ["state.json"],
                            "json_assertions": [
                                {"path": "state.json", "pointer": "/count", "op": "gte", "value": 5}
                            ],
                        },
                    },
                },
            },
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "proofcron.cli", "mcp", "--ledger", str(ledger)],
            input="\n".join(json.dumps(r) for r in reqs) + "\n",
            text=True,
            capture_output=True,
            timeout=15,
            check=True,
        )
        lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)
        by_id = {obj["id"]: obj for obj in (json.loads(ln) for ln in lines)}

        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "proofcron")
        self.assertEqual(
            [t["name"] for t in by_id[2]["result"]["tools"]],
            ["proofcron_verify_ledger", "proofcron_status", "proofcron_check_invariants"],
        )
        self.assertTrue(by_id[3]["result"]["structuredContent"]["valid"])
        self.assertFalse(by_id[4]["result"]["structuredContent"]["stale"])
        self.assertTrue(by_id[5]["result"]["structuredContent"]["ok"])

        # 2. Test Content-Length framing
        cl_req = json.dumps({"jsonrpc": "2.0", "id": 77, "method": "ping"}).encode("utf-8")
        framed = f"Content-Length: {len(cl_req)}\r\n\r\n".encode("ascii") + cl_req
        proc_cl = subprocess.run(
            [sys.executable, "-m", "proofcron.cli", "mcp"],
            input=framed,
            capture_output=True,
            timeout=15,
            check=True,
        )
        self.assertTrue(proc_cl.stdout.startswith(b"Content-Length:"))

    def test_directory_snapshot_json_pointer_and_pep517_build(self) -> None:
        sub_dir = self.tmp_path / "artifacts"
        sub_dir.mkdir()
        (sub_dir / "a.txt").write_text("alpha", encoding="utf-8")
        snap1 = snapshot_artifact(sub_dir)
        (sub_dir / "b.txt").write_text("beta", encoding="utf-8")
        snap2 = snapshot_artifact(sub_dir)
        self.assertNotEqual(snap1["sha256"], snap2["sha256"])
        self.assertEqual(snap2["file_count"], 2)

        found, val = resolve_json_pointer({"x~y": {"z/w": [10, 20]}}, "/x~0y/z~1w/1")
        self.assertTrue(found)
        self.assertEqual(val, 20)

        import _pep517

        whl = _pep517.build_wheel(str(self.tmp_path))
        sdist = _pep517.build_sdist(str(self.tmp_path))
        self.assertTrue((self.tmp_path / whl).is_file())
        self.assertTrue((self.tmp_path / sdist).is_file())


if __name__ == "__main__":
    unittest.main()
