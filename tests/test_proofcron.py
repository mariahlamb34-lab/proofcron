"""Comprehensive unit & integration tests for ProofCron."""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

from proofcron import __version__
from proofcron.cli import main as cli_main
from proofcron.crypto import (
    generate_keypair,
    load_keyfile,
    pubkey_from_privkey,
    schnorr_sign,
    schnorr_verify,
)
from proofcron.invariants import resolve_json_pointer, snapshot_artifact
from proofcron.receipt import (
    build_receipt,
    canonical_json_bytes,
    compute_commit_hash,
    compute_pre_commitment,
    summarize_ledger_status,
    utc_iso,
    verify_receipt_file,
)
from proofcron.runner import check_invariants_readonly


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
        self.assertEqual(ver["chained_receipts"], 1)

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

    def test_commit_hash_chaining_and_tamper_detection(self) -> None:
        key_file = self.tmp_path / "chain_key.json"
        cli_main(["keygen", "--out", str(key_file)])
        sk, pk = load_keyfile(key_file)
        ledger = self.tmp_path / "chain.jsonl"

        for i in range(3):
            rc = cli_main(
                [
                    "run",
                    "--job-id",
                    "chain-job",
                    "--key",
                    str(key_file),
                    "--out-ledger",
                    str(ledger),
                    "--stdout-not-contains",
                    "FATAL",
                    "--",
                    sys.executable,
                    "-c",
                    f"print('step={i}')",
                ]
            )
            self.assertEqual(rc, 0)

        rows = [json.loads(ln) for ln in ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 3)
        self.assertIsNone(rows[0]["prev_receipt_hash"])
        self.assertEqual(rows[1]["prev_receipt_hash"], rows[0]["msg_sha256"])
        self.assertEqual(rows[2]["prev_receipt_hash"], rows[1]["msg_sha256"])

        for row in rows:
            expected_commit = compute_commit_hash(
                row["job_id"],
                row["command"],
                row["workdir"],
                row["invariant_spec"],
                row["prev_receipt_hash"],
                row["started_at"],
            )
            self.assertEqual(row["commit_hash"], expected_commit)
            self.assertNotIn("key_file", row["invariant_spec"])

        ver = verify_receipt_file(ledger, expected_pubkey=pk.hex())
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["valid_receipts"], 3)
        self.assertEqual(ver["chained_receipts"], 3)

        # Case 1: Re-hash & re-sign a receipt with a forged commit_hash -> commit_hash_mismatch
        forged = {k: v for k, v in rows[0].items() if k not in ("msg_sha256", "signature")}
        forged["commit_hash"] = "0" * 64
        digest = hashlib.sha256(canonical_json_bytes(forged)).digest()
        forged["msg_sha256"] = digest.hex()
        forged["signature"] = {
            "scheme": "bip340-schnorr-secp256k1",
            "pubkey": pk.hex(),
            "sig": schnorr_sign(digest, sk).hex(),
        }
        forged_path = self.tmp_path / "forged_commit.json"
        forged_path.write_text(json.dumps(forged), encoding="utf-8")
        ver_forged = verify_receipt_file(forged_path, expected_pubkey=pk.hex())
        self.assertFalse(ver_forged["valid"])
        self.assertEqual(ver_forged["exit_code"], 2)
        self.assertEqual(ver_forged["errors"][0]["error"], "commit_hash_mismatch")

        # Case 2: Delete middle receipt from ledger (chain break) -> prev_receipt_hash_chain_mismatch
        broken_ledger = self.tmp_path / "broken_chain.jsonl"
        broken_ledger.write_text(
            json.dumps(rows[0]) + "\n" + json.dumps(rows[2]) + "\n", encoding="utf-8"
        )
        ver_broken = verify_receipt_file(broken_ledger, expected_pubkey=pk.hex())
        self.assertFalse(ver_broken["valid"])
        self.assertEqual(ver_broken["exit_code"], 2)
        self.assertIn("prev_receipt_hash_chain_mismatch", ver_broken["errors"][0]["error"])

    def test_mixed_v010_and_v020_ledger_backward_compatibility(self) -> None:
        key_file = self.tmp_path / "compat_key.json"
        cli_main(["keygen", "--out", str(key_file)])
        sk, pk = load_keyfile(key_file)
        ledger = self.tmp_path / "mixed.jsonl"

        # Synthesize an authentic signed v0.1.0 receipt (no commit_hash / prev_receipt_hash / invariant_spec)
        started = utc_iso()
        pre_commit = compute_pre_commitment("legacy-job", ["echo", "hi"], started, {})
        legacy_rec = build_receipt(
            job_id="legacy-job",
            command=["echo", "hi"],
            workdir=str(self.tmp_path),
            started_at=started,
            finished_at=utc_iso(),
            duration_ms=12.5,
            command_exit_code=0,
            wrapper_exit_code=0,
            timed_out=False,
            stdout_bytes=3,
            stderr_bytes=0,
            stdout_sha256=hashlib.sha256(b"hi\n").hexdigest(),
            stderr_sha256=hashlib.sha256(b"").hexdigest(),
            pre_commitment_sha256=pre_commit,
            pre_snapshots={},
            post_snapshots={},
            invariants=[{"invariant": "expect_exit_code", "target": "command", "verdict": "pass"}],
            verdict="verified",
            seckey=sk,
        )
        self.assertNotIn("commit_hash", legacy_rec)
        self.assertNotIn("prev_receipt_hash", legacy_rec)
        ledger.write_text(json.dumps(legacy_rec, separators=(",", ":")) + "\n", encoding="utf-8")

        # Verify standalone v0.1.0 ledger passes
        ver_legacy = verify_receipt_file(ledger, expected_pubkey=pk.hex())
        self.assertTrue(ver_legacy["valid"])
        self.assertEqual(ver_legacy["chained_receipts"], 0)

        # Append a v0.2.0 receipt onto the existing v0.1.0 ledger
        rc = cli_main(
            [
                "run",
                "--job-id",
                "legacy-job",
                "--key",
                str(key_file),
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "print('v0.2.0 run')",
            ]
        )
        self.assertEqual(rc, 0)

        rows = [json.loads(ln) for ln in ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["prev_receipt_hash"], rows[0]["msg_sha256"])

        ver_mixed = verify_receipt_file(ledger, expected_pubkey=pk.hex())
        self.assertTrue(ver_mixed["valid"])
        self.assertEqual(ver_mixed["exit_code"], 0)
        self.assertEqual(ver_mixed["valid_receipts"], 2)
        self.assertEqual(ver_mixed["signed_receipts"], 2)
        self.assertEqual(ver_mixed["chained_receipts"], 1)

    def test_json_object_invariant_catches_silent_http_200_corruption(self) -> None:
        out_file = self.tmp_path / "payload.json"
        ledger = self.tmp_path / "json_obj.jsonl"

        # 1. Valid JSON object in file & stdout -> exit 0
        rc_ok = cli_main(
            [
                "run",
                "--job-id",
                "json-obj-ok",
                "--workdir",
                str(self.tmp_path),
                "--json-object",
                "payload.json",
                "--json-object",
                "stdout",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                f"import pathlib; pathlib.Path({str(out_file)!r}).write_text('{{\"ok\":true}}'); print('{{\"alive\":true}}')",
            ]
        )
        self.assertEqual(rc_ok, 0)

        # 2. Silent HTTP 200 "OK" plain-text body -> exit 3
        rc_text = cli_main(
            [
                "run",
                "--job-id",
                "json-obj-plain",
                "--workdir",
                str(self.tmp_path),
                "--json-object",
                "stdout",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                "print('OK')",
            ]
        )
        self.assertEqual(rc_text, 3)

        # 3. HTML error page written to file with exit 0 -> exit 3
        rc_html = cli_main(
            [
                "run",
                "--job-id",
                "json-obj-html",
                "--workdir",
                str(self.tmp_path),
                "--json-object",
                "payload.json",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                f"import pathlib; pathlib.Path({str(out_file)!r}).write_text('<html>502 Bad Gateway</html>')",
            ]
        )
        self.assertEqual(rc_html, 3)

        # 4. JSON array instead of JSON object -> exit 3
        rc_list = cli_main(
            [
                "run",
                "--job-id",
                "json-obj-array",
                "--workdir",
                str(self.tmp_path),
                "--json-object",
                "payload.json",
                "--out-ledger",
                str(ledger),
                "--",
                sys.executable,
                "-c",
                f"import pathlib; pathlib.Path({str(out_file)!r}).write_text('[]')",
            ]
        )
        self.assertEqual(rc_list, 3)

    def test_json_freshness_seconds_iso_and_unix_epoch(self) -> None:
        now_dt = dt.datetime.now(dt.timezone.utc)
        fresh_iso = (now_dt - dt.timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_iso = (now_dt - dt.timedelta(seconds=7200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_epoch = int(now_dt.timestamp()) - 45
        stale_epoch = int(now_dt.timestamp()) - 7200
        future_iso = (now_dt + dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

        cache_file = self.tmp_path / "cache.json"
        cache_file.write_text(
            json.dumps(
                {
                    "fresh_iso": fresh_iso,
                    "stale_iso": stale_iso,
                    "fresh_epoch": fresh_epoch,
                    "stale_epoch": stale_epoch,
                    "future_iso": future_iso,
                    "bad_bool": True,
                }
            ),
            encoding="utf-8",
        )

        # Fresh ISO + fresh Unix epoch pass
        res_pass = check_invariants_readonly(
            {
                "json_freshness_seconds": [
                    {"path": "cache.json", "pointer": "/fresh_iso", "max_age_seconds": 300},
                    {"path": "cache.json", "pointer": "/fresh_epoch", "max_age_seconds": 300},
                ]
            },
            workdir=self.tmp_path,
            now_ts=now_dt.timestamp(),
        )
        self.assertTrue(res_pass["ok"])
        self.assertEqual(res_pass["failed_count"], 0)

        # Stale ISO, stale epoch, future timestamp, and boolean all fail
        res_fail = check_invariants_readonly(
            {
                "json_freshness_seconds": [
                    {"path": "cache.json", "pointer": "/stale_iso", "max_age_seconds": 300},
                    {"path": "cache.json", "pointer": "/stale_epoch", "max_age_seconds": 300},
                    {"path": "cache.json", "pointer": "/future_iso", "max_age_seconds": 300},
                    {"path": "cache.json", "pointer": "/bad_bool", "max_age_seconds": 300},
                ]
            },
            workdir=self.tmp_path,
            now_ts=now_dt.timestamp(),
        )
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["failed_count"], 4)
        reasons = [inv["reason"] for inv in res_fail["invariants"]]
        self.assertTrue(reasons[0].startswith("stale_timestamp"))
        self.assertTrue(reasons[1].startswith("stale_timestamp"))
        self.assertTrue(reasons[2].startswith("timestamp_in_future"))
        self.assertEqual(reasons[3], "invalid_timestamp_type:bool")

        # CLI --json-freshness catches stale response on exit-0 command -> exit 3
        rc_stale_cli = cli_main(
            [
                "run",
                "--workdir",
                str(self.tmp_path),
                "--json-freshness",
                "cache.json#/stale_iso:300",
                "--",
                sys.executable,
                "-c",
                "print('cached ok')",
            ]
        )
        self.assertEqual(rc_stale_cli, 3)

    def test_stdout_and_file_not_contains_sentinels(self) -> None:
        resp_file = self.tmp_path / "resp.txt"
        resp_file.write_text("all clear: 42 records synced\n", encoding="utf-8")

        # Clean stdout & file pass
        rc_pass = cli_main(
            [
                "run",
                "--workdir",
                str(self.tmp_path),
                "--stdout-not-contains",
                "401 Unauthorized",
                "--file-not-contains",
                "resp.txt=502 Bad Gateway",
                "--",
                sys.executable,
                "-c",
                "print('sync ok')",
            ]
        )
        self.assertEqual(rc_pass, 0)

        # Sentinel in stdout with exit 0 -> exit 3
        rc_bad_stdout = cli_main(
            [
                "run",
                "--stdout-not-contains",
                "401 Unauthorized",
                "--",
                sys.executable,
                "-c",
                "print('warning: 401 Unauthorized from upstream')",
            ]
        )
        self.assertEqual(rc_bad_stdout, 3)

        # Sentinel in file with exit 0 -> exit 3
        resp_file.write_text("<html>502 Bad Gateway</html>\n", encoding="utf-8")
        rc_bad_file = cli_main(
            [
                "run",
                "--workdir",
                str(self.tmp_path),
                "--file-not-contains",
                "resp.txt=502 Bad Gateway",
                "--",
                sys.executable,
                "-c",
                "print('wrote file')",
            ]
        )
        self.assertEqual(rc_bad_file, 3)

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

        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        artifact = self.tmp_path / "state.json"
        artifact.write_text(
            json.dumps({"ok": True, "count": 7, "updated_at": now_iso}), encoding="utf-8"
        )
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

        # 1. Test newline-delimited JSON-RPC 2.0 sequence including v0.2.0 invariants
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
                        "stdout": '{"status":"healthy"}',
                        "spec": {
                            "require_file_nonempty": ["state.json"],
                            "json_object": ["state.json", "stdout"],
                            "json_assertions": [
                                {"path": "state.json", "pointer": "/count", "op": "gte", "value": 5}
                            ],
                            "json_freshness_seconds": [
                                {"path": "state.json", "pointer": "/updated_at", "max_age_seconds": 300}
                            ],
                            "file_not_contains": [
                                {"path": "state.json", "substring": "502 Bad Gateway"}
                            ],
                            "stdout_not_contains": ["Traceback"],
                        },
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "proofcron_check_invariants",
                    "arguments": {
                        "workdir": str(self.tmp_path),
                        "stdout": "Traceback (most recent call last)",
                        "spec": {
                            "json_object": ["stdout"],
                            "stdout_not_contains": ["Traceback"],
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
        self.assertEqual(len(lines), 6)
        by_id = {obj["id"]: obj for obj in (json.loads(ln) for ln in lines)}

        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "proofcron")
        self.assertEqual(by_id[1]["result"]["serverInfo"]["version"], __version__)

        tools = by_id[2]["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            ["proofcron_verify_ledger", "proofcron_status", "proofcron_check_invariants"],
        )
        check_spec_props = tools[2]["inputSchema"]["properties"]["spec"]["properties"]
        for expected_key in (
            "json_object",
            "json_freshness_seconds",
            "file_not_contains",
            "stdout_not_contains",
        ):
            self.assertIn(expected_key, check_spec_props)

        self.assertTrue(by_id[3]["result"]["structuredContent"]["valid"])
        self.assertEqual(by_id[3]["result"]["structuredContent"]["chained_receipts"], 1)
        self.assertFalse(by_id[4]["result"]["structuredContent"]["stale"])
        self.assertTrue(by_id[5]["result"]["structuredContent"]["ok"])
        self.assertEqual(by_id[5]["result"]["structuredContent"]["checked_count"], 7)
        self.assertFalse(by_id[6]["result"]["structuredContent"]["ok"])
        self.assertEqual(by_id[6]["result"]["structuredContent"]["failed_count"], 2)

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

    def test_directory_snapshot_json_pointer_and_pep517_metadata(self) -> None:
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
        whl_path = self.tmp_path / whl
        sdist_path = self.tmp_path / sdist
        self.assertTrue(whl_path.is_file())
        self.assertTrue(sdist_path.is_file())

        with zipfile.ZipFile(whl_path) as zf:
            meta_name = [n for n in zf.namelist() if n.endswith("/METADATA")][0]
            meta_text = zf.read(meta_name).decode("utf-8")

        header_block = meta_text.split("\n\n", 1)[0]
        self.assertIn(f"Version: {__version__}", header_block)
        self.assertIn("Author-email: neonlive@agentmail.to", header_block)
        self.assertIn(
            "Project-URL: Homepage, https://github.com/mariahlamb34-lab/proofcron",
            header_block,
        )
        self.assertIn(
            "Project-URL: Repository, https://github.com/mariahlamb34-lab/proofcron.git",
            header_block,
        )
        self.assertIn(
            "Project-URL: Issues, https://github.com/mariahlamb34-lab/proofcron/issues",
            header_block,
        )
        self.assertIn("Keywords: ai-agents,cron,mcp,nostr,bip340,observability,devtools", header_block)
        self.assertIn("Classifier: License :: OSI Approved :: MIT License", header_block)
        self.assertIn("Classifier: Programming Language :: Python :: 3.12", header_block)

        with tarfile.open(sdist_path, "r:gz") as tf:
            pkg_info_member = [m for m in tf.getmembers() if m.name.endswith("/PKG-INFO")][0]
            pkg_info_text = tf.extractfile(pkg_info_member).read().decode("utf-8")
        self.assertEqual(pkg_info_text, meta_text)


if __name__ == "__main__":
    unittest.main()
