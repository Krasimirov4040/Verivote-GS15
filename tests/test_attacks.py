"""Black-box tests for Step 8 - Security Lab Attacks 1 to 4."""

import json
import pathlib
import tempfile
import unittest

import libgs15
from attacks.attack1_dsa_nonce import run_attack1
from attacks.attack2_birthday import run_attack2
from attacks.attack3_weak_drbg import run_attack3
from attacks.attack4_board_tamper import run_attack4


class TestAttacks(unittest.TestCase):
    def test_attack1_dsa_nonce_reuse(self):
        # Default Section 8 Test 6 parameters: p=23, q=11, g=2, x=3, k=5
        res_default = run_attack1()
        self.assertTrue(res_default["verified"])
        self.assertEqual(res_default["recovered_k"], 5)
        self.assertEqual(res_default["recovered_x"], 3)
        self.assertEqual(pow(2, res_default["recovered_x"], 23), 8)

        # Custom 128-bit domain parameters
        drbg = libgs15.DrbgGS(nonce=b"attack1-128bit", modulus_bits=128)
        p, q, g = libgs15.elgamal_generate_params(bits=128, drbg=drbg)
        x, y = libgs15.dsa_keygen(p, q, g, drbg=drbg)
        k = 424242 % (q - 1) + 1
        res_128 = run_attack1(p=p, q=q, g=g, x=x, e1=1234567, e2=7654321, k=k)
        self.assertTrue(res_128["verified"])
        self.assertEqual(res_128["recovered_k"], k)
        self.assertEqual(res_128["recovered_x"], x)
        self.assertEqual(pow(g, res_128["recovered_x"], p), y)

        # Mitigation check: deterministic dsa_sign produces distinct (r, s) for distinct messages
        sig1 = libgs15.dsa_sign(p, q, g, x, b"message-one")
        sig2 = libgs15.dsa_sign(p, q, g, x, b"message-two")
        self.assertNotEqual(sig1[0], sig2[0])
        self.assertNotEqual(sig1, sig2)

    def test_attack2_birthday_32bit(self):
        # Run ONCE (expected ~65,536 hashes, ~15-30s in Python 3.15)
        res = run_attack2(bits=32)
        self.assertEqual(res["bits"], 32)
        self.assertTrue(res["verified"])
        self.assertNotEqual(res["msg1"], res["msg2"])
        self.assertEqual(len(res["prefix_hex"]), 8)
        self.assertEqual(res["theoretical_sqrt"], 65536.0)
        self.assertGreater(res["attempts"], 0)
        self.assertAlmostEqual(res["ratio_to_sqrt"], res["attempts"] / 65536.0, places=3)
        self.assertGreaterEqual(res["elapsed_seconds"], 0.0)

        d1 = libgs15.hash_gs(res["msg1"].encode("utf-8"))
        d2 = libgs15.hash_gs(res["msg2"].encode("utf-8"))
        self.assertEqual(d1[:4].hex(), res["prefix_hex"])
        self.assertEqual(d2[:4].hex(), res["prefix_hex"])
        self.assertNotEqual(d1, d2)

    def test_attack3_weak_drbg_20bit(self):
        res = run_attack3(seed_bits=20)
        self.assertEqual(res["seed_bits"], 20)
        self.assertEqual(res["space_size"], 1 << 20)
        self.assertEqual(res["recovered_seed"], res["true_seed"])
        self.assertGreater(res["true_seed"], 1)
        self.assertLess(res["true_seed"], 1 << 20)
        self.assertGreaterEqual(res["attempts"], 1)
        self.assertGreater(res["attempts_per_second"], 0.0)
        self.assertTrue(res["forged_ballot_verified"])
        self.assertGreater(res["estimated_128bit_years"], 0.0)
        self.assertTrue(res["verified"])

    def test_attack4_board_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = run_attack4(work_dir=pathlib.Path(tmp))
            self.assertEqual(res["baseline_overall"], "OK")
            self.assertTrue(res["verified"])

            modes = res["modes"]
            for mode in ("modify", "delete", "reorder"):
                self.assertIn(mode, modes)
                mode_info = modes[mode]
                serialized = json.dumps(mode_info)
                self.assertIn("board_hash_chain", serialized)
                self.assertIn("FAIL", serialized)


if __name__ == "__main__":
    unittest.main()
