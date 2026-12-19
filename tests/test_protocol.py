"""Black-box integration and unit tests for Step 7 - VeriVote Protocol & CLI."""

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

import libgs15
from verivote import protocol as vp

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "verivote", *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _read_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: pathlib.Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


class TestVeriVoteProtocolUnit(unittest.TestCase):
    def test_canonical_json_and_board_hashes(self):
        obj = {"b": 2, "a": "café", "nested": {"z": 9, "x": 1}}
        raw = vp.canonical_json(obj)
        self.assertEqual(raw, '{"a":"café","b":2,"nested":{"x":1,"z":9}}'.encode("utf-8"))

        h0 = vp.board_genesis_hash("election-test")
        self.assertEqual(h0, libgs15.hash_gs(b"BEGIN||election-test").hex())

        sig = [11, 22]
        tip = vp.compute_board_hash(h0, {"a": 2, "b": 4, "num": 0, "sig": sig, "voter": "V1"})
        expected = libgs15.hash_gs(
            bytes.fromhex(h0)
            + vp.canonical_json({"a": 2, "b": 4, "num": 0, "sig": sig, "voter": "V1"})
        ).hex()
        self.assertEqual(tip, expected)

    def test_evaluate_board_exclusion_reasons_and_retention(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            self.assertEqual(_run_cli("keygen", "--voters", "3", "--out", str(work), "--demo").returncode, 0)
            self.assertEqual(
                _run_cli("setup", "--question", "Eval test?", "--out", str(work), "--demo").returncode, 0
            )
            election = _read_json(work / "election.json")
            voters = _read_json(work / "voters.json")
            voter_files = sorted(work.glob("voter_*.json"))
            v1 = _read_json(voter_files[0])
            v2 = _read_json(voter_files[1])
            v3 = _read_json(voter_files[2])

            p, q, g, h = election["p"], election["q"], election["g"], election["h"]
            eid = election["id"]

            def make_entry(voter_obj: dict, num: int, a: int, b: int, sig=None) -> dict:
                if sig is None:
                    payload = vp.canonical_json(
                        {"a": a, "b": b, "election": eid, "num": num, "voter": voter_obj["voter_id"]}
                    )
                    sig = list(libgs15.dsa_sign(p, q, g, voter_obj["x"], payload))
                return {"a": a, "b": b, "num": num, "prev_hash": "00" * 16, "sig": sig, "voter": voter_obj["voter_id"]}

            c1 = libgs15.elgamal_encrypt(p, q, g, h, 1)
            c2 = libgs15.elgamal_encrypt(p, q, g, h, 0)
            c3 = libgs15.elgamal_encrypt(p, q, g, h, 1)

            # Find an element in [2, p-1] NOT in the q-order subgroup
            bad_elem = next(val for val in range(2, p) if not libgs15.is_in_subgroup(val, p, q))

            entries = [
                make_entry(v1, 0, c1[0], c1[1]),                                  # superseded later
                {"a": c1[0], "b": c1[1], "num": 1, "prev_hash": "00" * 16, "sig": [1, 1], "voter": "UNREGISTERED"},
                make_entry(v2, 2, c3[0], c3[1], sig=[1, 1]),                      # invalid signature
                make_entry(v3, 3, bad_elem, c3[1]),                               # out-of-subgroup ciphertext
                make_entry(v1, 4, c2[0], c2[1]),                                  # final valid ballot for v1
            ]

            eval_res = vp.evaluate_board(election, voters, entries)
            exclusions = eval_res["exclusions"]
            reasons_by_num = {item["num"]: item["reason"] for item in exclusions}
            self.assertEqual(reasons_by_num[0], "superseded_by_newer_valid_ballot")
            self.assertEqual(reasons_by_num[1], "unregistered_voter")
            self.assertEqual(reasons_by_num[2], "invalid_signature")
            self.assertEqual(reasons_by_num[3], "ciphertext_out_of_subgroup")
            self.assertEqual([item["num"] for item in exclusions], sorted(item["num"] for item in exclusions))
            self.assertEqual(eval_res["counted_voters"], [v1["voter_id"]])


class TestVeriVoteCLI(unittest.TestCase):
    def test_demo_end_to_end_cycle_with_antiduplicate_and_archive_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)

            res_kg = _run_cli("keygen", "--voters", "4", "--out", str(work), "--demo")
            self.assertEqual(res_kg.returncode, 0, res_kg.stderr)
            voter_files = sorted(work.glob("voter_*.json"))
            self.assertEqual(len(voter_files), 4)

            res_setup = _run_cli("setup", "--question", "Approve VeriVote-GS15?", "--out", str(work), "--demo")
            self.assertEqual(res_setup.returncode, 0, res_setup.stderr)

            election = _read_json(work / "election.json")
            self.assertEqual(election["mode"], "demo")
            self.assertEqual(election["p"].bit_length(), 128)
            self.assertEqual(election["q"].bit_length(), 127)
            self.assertGreater(election["n_archive"], 1 << 192)

            board_path = work / "board.jsonl"
            # Voter 0 votes YES (1), then supersedes with NO (0); Voters 1 & 2 vote YES (1); Voter 3 abstains
            votes_to_cast = [
                (voter_files[0], "YES"),
                (voter_files[1], "1"),
                (voter_files[0], "NO"),
                (voter_files[2], "YES"),
            ]
            for vf, choice in votes_to_cast:
                res_v = _run_cli(
                    "vote",
                    "--election", str(work / "election.json"),
                    "--voter-key", str(vf),
                    "--choice", choice,
                    "--board", str(board_path),
                )
                self.assertEqual(res_v.returncode, 0, res_v.stderr)

            res_tally = _run_cli(
                "tally",
                "--election", str(work / "election.json"),
                "--voters", str(work / "voters.json"),
                "--board", str(board_path),
                "--tally-key", str(work / "tally_key.json"),
                "--authority-key", str(work / "authority_key.json"),
                "--out", str(work / "result.json"),
            )
            self.assertEqual(res_tally.returncode, 0, res_tally.stderr)

            result = _read_json(work / "result.json")
            self.assertEqual(result["T"], 2)
            self.assertEqual(result["total_ballots_on_board"], 4)
            self.assertEqual(result["valid_ballots_counted"], 3)
            self.assertEqual(len(result["counted_voters"]), 3)
            self.assertEqual(len(result["exclusions"]), 1)
            self.assertEqual(result["exclusions"][0]["num"], 0)
            self.assertEqual(result["exclusions"][0]["reason"], "superseded_by_newer_valid_ballot")

            self.assertTrue(
                libgs15.zkp_verify_decryption(
                    election["p"],
                    election["q"],
                    election["g"],
                    election["h"],
                    result["A"],
                    result["B"],
                    result["T"],
                    result["zkp"],
                )
            )

            res_arch = _run_cli(
                "archive",
                "--election", str(work / "election.json"),
                "--voters", str(work / "voters.json"),
                "--board", str(board_path),
                "--result", str(work / "result.json"),
                "--authority-key", str(work / "authority_key.json"),
                "--out-dir", str(work),
            )
            self.assertEqual(res_arch.returncode, 0, res_arch.stderr)

            archive_meta = _read_json(work / "archive.json")
            archive_bytes = (work / "archive.bin").read_bytes()
            self.assertEqual(archive_meta["size"], len(archive_bytes))
            self.assertEqual(archive_meta["archive_hash"], libgs15.hash_gs(archive_bytes).hex())

            res_audit = _run_cli(
                "audit",
                "--election", str(work / "election.json"),
                "--voters", str(work / "voters.json"),
                "--board", str(board_path),
                "--result", str(work / "result.json"),
                "--archive", str(work / "archive.json"),
                "--archive-bin", str(work / "archive.bin"),
                "--archive-key", str(work / "archive_key.json"),
                "--out", str(work / "gsaudit"),
            )
            self.assertEqual(res_audit.returncode, 0, res_audit.stderr)
            report = _read_json(work / "gsaudit")
            self.assertEqual(report["overall"], "OK")
            self.assertEqual(report["summary"]["T"], 2)
            self.assertEqual(report["summary"]["total_ballots"], 4)
            self.assertEqual(report["summary"]["valid_ballots"], 3)
            self.assertTrue(all(chk["status"] == "OK" for chk in report["checks"]))

            # Wrong archive_key.json must fail archive_integrity cleanly without crashing
            wrong_n, wrong_p, wrong_q = libgs15.rabin_keygen(256)
            wrong_key_path = work / "wrong_archive_key.json"
            _write_json(wrong_key_path, {"n": wrong_n, "p": wrong_p, "q": wrong_q})
            res_bad_arch = _run_cli(
                "audit",
                "--election", str(work / "election.json"),
                "--voters", str(work / "voters.json"),
                "--board", str(board_path),
                "--result", str(work / "result.json"),
                "--archive", str(work / "archive.json"),
                "--archive-bin", str(work / "archive.bin"),
                "--archive-key", str(wrong_key_path),
                "--out", str(work / "gsaudit_wrong_key"),
            )
            self.assertNotEqual(res_bad_arch.returncode, 0)
            self.assertNotIn("Traceback", res_bad_arch.stderr)
            bad_report = _read_json(work / "gsaudit_wrong_key")
            self.assertEqual(bad_report["overall"], "FAIL")
            failed_names = {c["name"] for c in bad_report["checks"] if c["status"] == "FAIL"}
            self.assertIn("archive_integrity", failed_names)

    def test_production_1024bit_smoke_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            self.assertEqual(
                _run_cli("keygen", "--voters", "3", "--out", str(work), "--production").returncode, 0
            )
            self.assertEqual(
                _run_cli("setup", "--question", "Production smoke?", "--out", str(work), "--production").returncode,
                0,
            )

            election = _read_json(work / "election.json")
            self.assertEqual(election["mode"], "production")
            self.assertEqual(election["p"].bit_length(), 1024)
            self.assertEqual(election["q"].bit_length(), 1023)
            self.assertIn(election["n_archive"].bit_length(), (1023, 1024))

            voter_files = sorted(work.glob("voter_*.json"))
            board_path = work / "board.jsonl"
            for vf, choice in zip(voter_files, ("1", "0", "1")):
                res_v = _run_cli(
                    "vote",
                    "--election", str(work / "election.json"),
                    "--voter-key", str(vf),
                    "--choice", choice,
                    "--board", str(board_path),
                )
                self.assertEqual(res_v.returncode, 0, res_v.stderr)

            self.assertEqual(
                _run_cli(
                    "tally",
                    "--election", str(work / "election.json"),
                    "--voters", str(work / "voters.json"),
                    "--board", str(board_path),
                    "--tally-key", str(work / "tally_key.json"),
                    "--authority-key", str(work / "authority_key.json"),
                    "--out", str(work / "result.json"),
                ).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(
                    "archive",
                    "--election", str(work / "election.json"),
                    "--voters", str(work / "voters.json"),
                    "--board", str(board_path),
                    "--result", str(work / "result.json"),
                    "--authority-key", str(work / "authority_key.json"),
                    "--out-dir", str(work),
                ).returncode,
                0,
            )
            res_audit = _run_cli(
                "audit",
                "--election", str(work / "election.json"),
                "--voters", str(work / "voters.json"),
                "--board", str(board_path),
                "--result", str(work / "result.json"),
                "--archive", str(work / "archive.json"),
                "--archive-bin", str(work / "archive.bin"),
                "--archive-key", str(work / "archive_key.json"),
                "--out", str(work / "gsaudit"),
            )
            self.assertEqual(res_audit.returncode, 0, res_audit.stderr)
            report = _read_json(work / "gsaudit")
            self.assertEqual(report["overall"], "OK")
            self.assertEqual(report["summary"]["T"], 2)

    def test_simulate_with_injected_errors_and_timings(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            res = _run_cli(
                "simulate", "--voters", "25", "--error-rate", "0.20", "--out-dir", str(work), "--demo"
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out_lower = res.stdout.lower()
            for token in ("keygen", "setup", "vote", "tally", "archive", "audit", "ballots/s"):
                self.assertIn(token, out_lower)

            result = _read_json(work / "result.json")
            self.assertGreaterEqual(len(result["exclusions"]), 1)
            self.assertLessEqual(result["valid_ballots_counted"], 25)

            report = _read_json(work / "gsaudit")
            self.assertEqual(report["overall"], "OK")

    def test_hardening_against_malformed_and_tampered_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp) / "clean"
            base.mkdir()
            self.assertEqual(_run_cli("keygen", "--voters", "3", "--out", str(base), "--demo").returncode, 0)
            self.assertEqual(_run_cli("setup", "--question", "Hardening?", "--out", str(base), "--demo").returncode, 0)

            voter_files = sorted(base.glob("voter_*.json"))
            for vf, ch in zip(voter_files, ("1", "0", "1")):
                self.assertEqual(
                    _run_cli(
                        "vote",
                        "--election", str(base / "election.json"),
                        "--voter-key", str(vf),
                        "--choice", ch,
                        "--board", str(base / "board.jsonl"),
                    ).returncode,
                    0,
                )
            self.assertEqual(
                _run_cli(
                    "tally",
                    "--election", str(base / "election.json"),
                    "--voters", str(base / "voters.json"),
                    "--board", str(base / "board.jsonl"),
                    "--tally-key", str(base / "tally_key.json"),
                    "--authority-key", str(base / "authority_key.json"),
                    "--out", str(base / "result.json"),
                ).returncode,
                0,
            )
            self.assertEqual(
                _run_cli(
                    "archive",
                    "--election", str(base / "election.json"),
                    "--voters", str(base / "voters.json"),
                    "--board", str(base / "board.jsonl"),
                    "--result", str(base / "result.json"),
                    "--authority-key", str(base / "authority_key.json"),
                    "--out-dir", str(base),
                ).returncode,
                0,
            )

            def run_tampered_audit(name: str, mutator) -> dict:
                case_dir = pathlib.Path(tmp) / name
                shutil.copytree(base, case_dir)
                mutator(case_dir)
                res = _run_cli(
                    "audit",
                    "--election", str(case_dir / "election.json"),
                    "--voters", str(case_dir / "voters.json"),
                    "--board", str(case_dir / "board.jsonl"),
                    "--result", str(case_dir / "result.json"),
                    "--archive", str(case_dir / "archive.json"),
                    "--archive-bin", str(case_dir / "archive.bin"),
                    "--archive-key", str(case_dir / "archive_key.json"),
                    "--out", str(case_dir / "gsaudit"),
                )
                self.assertNotEqual(res.returncode, 0, f"{name} should fail audit")
                self.assertNotIn("Traceback", res.stderr, f"Uncaught traceback in {name}: {res.stderr}")
                self.assertTrue((case_dir / "gsaudit").exists(), f"gsaudit missing for {name}")
                report = _read_json(case_dir / "gsaudit")
                self.assertEqual(report["overall"], "FAIL", name)
                return report

            def failed_checks(report: dict) -> set[str]:
                return {c["name"] for c in report["checks"] if c["status"] == "FAIL"}

            # 1. Truncated JSON files
            rep = run_tampered_audit(
                "trunc_election",
                lambda d: (d / "election.json").write_text('{"id": "broken', encoding="utf-8"),
            )
            self.assertIn("election_signature", failed_checks(rep))

            rep = run_tampered_audit(
                "trunc_result",
                lambda d: (d / "result.json").write_text('{"T": 2', encoding="utf-8"),
            )
            self.assertTrue(failed_checks(rep))

            rep = run_tampered_audit(
                "trunc_archive",
                lambda d: (d / "archive.json").write_text('{"size": ', encoding="utf-8"),
            )
            self.assertIn("archive_integrity", failed_checks(rep))

            rep = run_tampered_audit(
                "trunc_board",
                lambda d: (d / "board.jsonl").write_text(
                    (d / "board.jsonl").read_text(encoding="utf-8").splitlines()[0] + "\n{broken-json\n",
                    encoding="utf-8",
                ),
            )
            self.assertIn("board_hash_chain", failed_checks(rep))

            # 2. Corrupted hex in prev_hash & archive_hash / nonce
            def corrupt_prev_hash(d: pathlib.Path) -> None:
                lines = (d / "board.jsonl").read_text(encoding="utf-8").splitlines()
                row = json.loads(lines[0])
                row["prev_hash"] = "ZZZZ" * 8
                lines[0] = json.dumps(row)
                (d / "board.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

            rep = run_tampered_audit("bad_hex_prev_hash", corrupt_prev_hash)
            self.assertIn("board_hash_chain", failed_checks(rep))

            def corrupt_archive_hex(d: pathlib.Path) -> None:
                arc = _read_json(d / "archive.json")
                arc["nonce"] = "not-valid-hex!"
                _write_json(d / "archive.json", arc)

            rep = run_tampered_audit("bad_hex_archive", corrupt_archive_hex)
            self.assertIn("archive_integrity", failed_checks(rep))

            # 3. Out-of-subgroup ciphertext injected on board.jsonl
            def inject_bad_ciphertext(d: pathlib.Path) -> None:
                elec = _read_json(d / "election.json")
                p, q = elec["p"], elec["q"]
                bad_val = next(v for v in range(2, p) if not libgs15.is_in_subgroup(v, p, q))
                lines = (d / "board.jsonl").read_text(encoding="utf-8").splitlines()
                row = json.loads(lines[1])
                row["a"] = bad_val
                lines[1] = json.dumps(row)
                (d / "board.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

            rep = run_tampered_audit("bad_ciphertext", inject_bad_ciphertext)
            self.assertIn("board_hash_chain", failed_checks(rep))

            # 4. Tampered result.json (T changed)
            def tamper_result_t(d: pathlib.Path) -> None:
                res_obj = _read_json(d / "result.json")
                res_obj["T"] = res_obj["T"] + 1
                _write_json(d / "result.json", res_obj)

            rep = run_tampered_audit("tamper_result_t", tamper_result_t)
            self.assertIn("zkp_decryption_proof", failed_checks(rep))
            self.assertIn("result_signature", failed_checks(rep))

            # 5. Tampered archive.bin
            def tamper_archive_bin(d: pathlib.Path) -> None:
                raw = bytearray((d / "archive.bin").read_bytes())
                raw[0] ^= 0xFF
                (d / "archive.bin").write_bytes(bytes(raw))

            rep = run_tampered_audit("tamper_archive_bin", tamper_archive_bin)
            self.assertIn("archive_integrity", failed_checks(rep))

            # 6. Tampered voters.json
            def tamper_voters(d: pathlib.Path) -> None:
                v_obj = _read_json(d / "voters.json")
                v_obj["voters"][0]["voter_id"] = "MALLORY"
                _write_json(d / "voters.json", v_obj)

            rep = run_tampered_audit("tamper_voters", tamper_voters)
            self.assertIn("voter_registry", failed_checks(rep))

            # 7. CLI error handling on invalid vote choice / missing file
            bad_vote = _run_cli(
                "vote",
                "--election", str(base / "election.json"),
                "--voter-key", str(voter_files[0]),
                "--choice", "MAYBE",
                "--board", str(base / "board.jsonl"),
            )
            self.assertNotEqual(bad_vote.returncode, 0)
            self.assertNotIn("Traceback", bad_vote.stderr)

            missing_file = _run_cli(
                "audit",
                "--election", str(base / "nonexistent_election.json"),
                "--voters", str(base / "voters.json"),
                "--board", str(base / "board.jsonl"),
                "--result", str(base / "result.json"),
                "--archive", str(base / "archive.json"),
                "--archive-bin", str(base / "archive.bin"),
                "--out", str(base / "gsaudit_missing"),
            )
            self.assertNotEqual(missing_file.returncode, 0)
            self.assertNotIn("Traceback", missing_file.stderr)


if __name__ == "__main__":
    unittest.main()
