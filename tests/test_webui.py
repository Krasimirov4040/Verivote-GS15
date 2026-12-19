"""Black-box HTTP API & UI tests for Step 9 - Local Web Dashboard (verivote webui)."""

import json
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from verivote.webui import create_server

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestVeriVoteWebUI(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.workdir = pathlib.Path(self.tmpdir.name)
        self.server = create_server(host="127.0.0.1", port=0, workdir=self.workdir)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
        self.tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, str, str]:
        req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        with urllib.request.urlopen(req, timeout=15) as resp:
            ctype = resp.headers.get("Content-Type", "")
            body = resp.read().decode("utf-8")
            return resp.status, ctype, body

    def _post_json(self, path: str, payload: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body

    def test_index_html_views_and_zero_external_cdns(self):
        status, ctype, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        for view_name in (
            "Election Studio",
            "Hash-Chain Inspector",
            "Attack Playground",
            "Crypto / Code Peek",
        ):
            self.assertIn(view_name, html)

        self.assertIsNone(re.search(r'<script[^>]+src=["\']https?://', html, re.IGNORECASE))
        self.assertIsNone(re.search(r'<link[^>]+href=["\']https?://', html, re.IGNORECASE))

    def test_full_election_workflow_and_tamper_restore_cycle(self):
        # Initial empty state
        status, state_raw = self._get("/api/state")[0], self._get("/api/state")[2]
        self.assertEqual(status, 200)
        state = json.loads(state_raw)
        for key in ("election", "voters", "board", "result", "archive", "audit", "timings"):
            self.assertIn(key, state)

        # Setup 4-voter demo election
        st_setup, _ = self._post_json(
            "/api/setup",
            {"question": "Approve WebUI test?", "num_voters": 4, "mode": "demo"},
        )
        self.assertEqual(st_setup, 200)

        state = json.loads(self._get("/api/state")[2])
        voter_ids = [v["voter_id"] for v in state["voters"]["voters"]]
        self.assertEqual(len(voter_ids), 4)

        # Cast votes: voter 0 votes 1 then supersedes with 0; voters 1 & 2 vote 1 -> T == 2
        for vid, choice in (
            (voter_ids[0], 1),
            (voter_ids[1], 1),
            (voter_ids[0], 0),
            (voter_ids[2], 1),
        ):
            st_vote, _ = self._post_json("/api/vote", {"voter_id": vid, "choice": choice})
            self.assertEqual(st_vote, 200)

        # Tally + ZKP
        st_tally, tally_resp = self._post_json("/api/tally")
        self.assertEqual(st_tally, 200)
        res_obj = tally_resp.get("result", tally_resp)
        self.assertEqual(res_obj["T"], 2)
        self.assertEqual(res_obj["valid_ballots_counted"], 3)

        # Archive
        st_arch, _ = self._post_json("/api/archive")
        self.assertEqual(st_arch, 200)

        # Baseline Audit -> OK
        st_audit, audit_resp = self._post_json("/api/audit")
        self.assertEqual(st_audit, 200)
        audit_obj = audit_resp.get("audit", audit_resp)
        self.assertEqual(audit_obj["overall"], "OK")

        # Tamper 1: modify -> Audit FAIL
        st_t1, _ = self._post_json("/api/board/tamper", {"action": "modify"})
        self.assertEqual(st_t1, 200)
        _, audit_t1 = self._post_json("/api/audit")
        self.assertEqual(audit_t1.get("audit", audit_t1)["overall"], "FAIL")

        # Tamper 2 while already tampered: delete -> must NOT overwrite clean snapshot
        st_t2, _ = self._post_json("/api/board/tamper", {"action": "delete"})
        self.assertEqual(st_t2, 200)
        _, audit_t2 = self._post_json("/api/audit")
        self.assertEqual(audit_t2.get("audit", audit_t2)["overall"], "FAIL")

        # Restore -> Audit must return to OK
        st_restore, _ = self._post_json("/api/board/tamper", {"action": "restore"})
        self.assertEqual(st_restore, 200)
        _, audit_restored = self._post_json("/api/audit")
        self.assertEqual(audit_restored.get("audit", audit_restored)["overall"], "OK")

        # Reorder -> Audit FAIL, then restore -> Audit OK
        self.assertEqual(self._post_json("/api/board/tamper", {"action": "reorder"})[0], 200)
        _, audit_reorder = self._post_json("/api/audit")
        self.assertEqual(audit_reorder.get("audit", audit_reorder)["overall"], "FAIL")
        self.assertEqual(self._post_json("/api/board/tamper", {"action": "restore"})[0], 200)
        _, audit_restored2 = self._post_json("/api/audit")
        self.assertEqual(audit_restored2.get("audit", audit_restored2)["overall"], "OK")

    def test_attack_playground_and_error_handling(self):
        st1, res1 = self._post_json("/api/attack/1")
        self.assertEqual(st1, 200)
        self.assertTrue(res1["verified"])
        self.assertEqual(res1["recovered_x"], 3)

        st3, res3 = self._post_json("/api/attack/3")
        self.assertEqual(st3, 200)
        self.assertTrue(res3["verified"])
        self.assertEqual(res3["recovered_seed"], res3["true_seed"])

        st4, res4 = self._post_json("/api/attack/4")
        self.assertEqual(st4, 200)
        self.assertTrue(res4["verified"])
        self.assertEqual(res4["baseline_overall"], "OK")

        with self.assertRaises(urllib.error.HTTPError) as ctx99:
            self._post_json("/api/attack/99")
        self.assertIn(ctx99.exception.code, (400, 404))

        with self.assertRaises(urllib.error.HTTPError) as ctx404:
            self._get("/api/nonexistent")
        self.assertEqual(ctx404.exception.code, 404)

    def test_cli_webui_help(self):
        res = subprocess.run(
            [sys.executable, "-m", "verivote", "webui", "--help"],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--host", res.stdout)
        self.assertIn("--port", res.stdout)
        self.assertIn("--workdir", res.stdout)


if __name__ == "__main__":
    unittest.main()
