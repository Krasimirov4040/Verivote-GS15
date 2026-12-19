"""Unit tests for Block 5 - ElGamal-GS, BSGS, and Chaum-Pedersen ZKP."""

import unittest
import libgs15


class TestBlock5ElGamal(unittest.TestCase):
    def test_is_in_subgroup(self):
        p, q = 23, 11
        # Quadratic residues mod 23 form the unique subgroup of order 11
        expected_subgroup = {pow(k, 2, p) for k in range(1, p)}
        self.assertEqual(len(expected_subgroup), q)
        for val in range(1, p):
            self.assertEqual(libgs15.is_in_subgroup(val, p, q), val in expected_subgroup)

        for bad_val in (0, -1, p, p + 1, True, False):
            self.assertFalse(libgs15.is_in_subgroup(bad_val, p, q))

    def test_section8_tests4_homomorphic_tally(self):
        p, q, g, x, h = 23, 11, 2, 3, 8
        c1 = libgs15.elgamal_encrypt(p, q, g, h, 1, r=4)
        c2 = libgs15.elgamal_encrypt(p, q, g, h, 1, r=5)
        self.assertEqual(c1, (16, 4))
        self.assertEqual(c2, (9, 9))

        A, B = libgs15.elgamal_add(p, [c1, c2], q=q)
        self.assertEqual((A, B), (6, 13))

        raw = libgs15.elgamal_decrypt_raw(p, x, (A, B))
        self.assertEqual(raw, 4)
        self.assertEqual(raw, pow(g, 2, p))

        tally = libgs15.elgamal_decrypt_tally(p, q, g, x, (A, B), max_bound=10)
        self.assertEqual(tally, 2)

    def test_section8_tests5_bsgs(self):
        # 2^5 = 32 == 9 (mod 23), max_bound=10 -> m = ceil(sqrt(11)) = 4
        self.assertEqual(libgs15.bsgs(2, 9, 23, max_bound=10), 5)
        self.assertEqual(libgs15.bsgs(2, 1, 23, max_bound=10), 0)
        self.assertEqual(libgs15.bsgs(2, 1, 23, max_bound=0), 0)

        # Exact max_bound boundary: 2^10 = 1024 == 12 (mod 23)
        self.assertEqual(libgs15.bsgs(2, 12, 23, max_bound=10), 10)
        with self.assertRaises(ValueError):
            libgs15.bsgs(2, 12, 23, max_bound=9)

        # Non-subgroup target (5 is not in <2> mod 23)
        with self.assertRaises(ValueError):
            libgs15.bsgs(2, 5, 23, max_bound=22)

    def test_elgamal_add_rejects_out_of_subgroup_ciphertexts(self):
        p, q = 23, 11
        valid = (16, 4)
        # 5 has order 22 mod 23, not in order-11 subgroup
        with self.assertRaises(ValueError):
            libgs15.elgamal_add(p, [valid, (5, 4)], q=q)
        with self.assertRaises(ValueError):
            libgs15.elgamal_add(p, [valid, (16, 5)], q=q)
        with self.assertRaises(ValueError):
            libgs15.elgamal_add(p, [(0, 4)], q=q)
        with self.assertRaises(ValueError):
            libgs15.elgamal_add(p, [(4, p)], q=q)

    def test_tally_zero_edge_cases_and_zkp(self):
        p, q, g, x, h = 23, 11, 2, 3, 8

        # Case A: Empty ballot list -> (A, B) = (1, 1), T = 0
        A0, B0 = libgs15.elgamal_add(p, [], q=q)
        self.assertEqual((A0, B0), (1, 1))
        self.assertEqual(libgs15.elgamal_decrypt_tally(p, q, g, x, (A0, B0), max_bound=5), 0)
        proof0 = libgs15.zkp_prove_decryption(p, q, g, x, h, A0, B0, 0, w=5)
        self.assertTrue(libgs15.zkp_verify_decryption(p, q, g, h, A0, B0, 0, proof0))

        # Case B: Non-zero randomizers encrypting v = 0 -> A != 1, B != 1, T = 0
        c1 = libgs15.elgamal_encrypt(p, q, g, h, 0, r=3)
        c2 = libgs15.elgamal_encrypt(p, q, g, h, 0, r=4)
        A, B = libgs15.elgamal_add(p, [c1, c2], q=q)
        self.assertNotEqual(A, 1)
        self.assertEqual(libgs15.elgamal_decrypt_raw(p, x, (A, B)), 1)
        self.assertEqual(libgs15.elgamal_decrypt_tally(p, q, g, x, (A, B), max_bound=5), 0)

        drbg = libgs15.DrbgGS(nonce=b"zkp-zero-tally", p=7, q=11)
        proof = libgs15.zkp_prove_decryption(p, q, g, x, h, A, B, 0, drbg=drbg)
        self.assertTrue(libgs15.zkp_verify_decryption(p, q, g, h, A, B, 0, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, 1, proof))

    def test_zkp_verification_and_tampering(self):
        p, q, g, x, h = 23, 11, 2, 3, 8
        A, B, T = 6, 13, 2

        proof = libgs15.zkp_prove_decryption(p, q, g, x, h, A, B, T, w=7)
        self.assertEqual(set(proof.keys()), {"a1", "a2", "c", "z"})
        self.assertTrue(libgs15.zkp_verify_decryption(p, q, g, h, A, B, T, proof))

        # Proof without explicit 'c' field still verifies via recomputed challenge
        proof_no_c = {k: v for k, v in proof.items() if k != "c"}
        self.assertTrue(libgs15.zkp_verify_decryption(p, q, g, h, A, B, T, proof_no_c))

        # Tampered T, a1, a2, c, z, or wrong public key h
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, T + 1, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, T - 1, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, 4, A, B, T, proof))

        tampered_variants = [
            {**proof, "a1": (proof["a1"] * 2) % p},  # in subgroup, wrong commitment
            {**proof, "a2": (proof["a2"] * 2) % p},  # in subgroup, wrong commitment
            {**proof, "a1": 5},                      # out of subgroup
            {**proof, "a2": 5},                      # out of subgroup
            {**proof, "c": (proof["c"] + 1) % q},
            {**proof, "z": (proof["z"] + 1) % q},
            {**proof, "z": q},
            {**proof, "z": -1},
            {**proof, "z": True},
            {**proof, "c": False},
            {**proof, "a1": True},
            {"a1": proof["a1"], "a2": proof["a2"]},  # missing z
        ]
        for bad_proof in tampered_variants:
            self.assertFalse(
                libgs15.zkp_verify_decryption(p, q, g, h, A, B, T, bad_proof),
                f"Expected False for {bad_proof}",
            )

        # Out-of-subgroup ciphertext or generator rejected by verifier
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, 5, B, T, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, 5, T, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, 1, h, A, B, T, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, -1, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, True, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, T, ["not-a-dict"]))  # type: ignore[arg-type]

        # Prover rejects inconsistent T, wrong secret key x, or invalid w
        with self.assertRaises(ValueError):
            libgs15.zkp_prove_decryption(p, q, g, x, h, A, B, T + 1, w=7)
        with self.assertRaises(ValueError):
            libgs15.zkp_prove_decryption(p, q, g, x + 1, h, A, B, T, w=7)
        for bad_w in (0, q, -1):
            with self.assertRaises(ValueError):
                libgs15.zkp_prove_decryption(p, q, g, x, h, A, B, T, w=bad_w)

    def test_demo_128bit_end_to_end_roundtrip(self):
        drbg = libgs15.DrbgGS(nonce=b"block5-demo-128bit", modulus_bits=128)
        p, q, g = libgs15.elgamal_generate_params(bits=128, drbg=drbg)
        self.assertEqual(p.bit_length(), 128)
        self.assertEqual(p, 2 * q + 1)
        self.assertTrue(libgs15.miller_rabin(p))
        self.assertTrue(libgs15.miller_rabin(q))
        self.assertNotEqual(g, 1)
        self.assertTrue(libgs15.is_in_subgroup(g, p, q))

        x, h = libgs15.elgamal_keygen(p, q, g, drbg=drbg)
        self.assertGreaterEqual(x, 2)
        self.assertLess(x, q)
        self.assertEqual(pow(g, x, p), h)
        self.assertTrue(libgs15.is_in_subgroup(h, p, q))

        # Determinism check for keygen & encrypt with identical DRBG
        d1 = libgs15.DrbgGS(nonce=b"det-elgamal", p=drbg.p, q=drbg.q)
        d2 = libgs15.DrbgGS(nonce=b"det-elgamal", p=drbg.p, q=drbg.q)
        self.assertEqual(libgs15.elgamal_keygen(p, q, g, drbg=d1), libgs15.elgamal_keygen(p, q, g, drbg=d2))
        self.assertEqual(
            libgs15.elgamal_encrypt(p, q, g, h, 1, drbg=d1),
            libgs15.elgamal_encrypt(p, q, g, h, 1, drbg=d2),
        )

        votes = [1, 0, 1, 1, 0, 1, 0, 1]
        ciphertexts = [libgs15.elgamal_encrypt(p, q, g, h, v, drbg=drbg) for v in votes]
        A, B = libgs15.elgamal_add(p, ciphertexts, q=q)

        tally = libgs15.elgamal_decrypt_tally(p, q, g, x, (A, B), max_bound=len(votes))
        self.assertEqual(tally, sum(votes))

        proof = libgs15.zkp_prove_decryption(p, q, g, x, h, A, B, tally, drbg=drbg)
        self.assertTrue(libgs15.zkp_verify_decryption(p, q, g, h, A, B, tally, proof))
        self.assertFalse(libgs15.zkp_verify_decryption(p, q, g, h, A, B, tally + 1, proof))

    def test_validation_and_bool_rejection(self):
        p, q, g, x, h = 23, 11, 2, 3, 8

        # Invalid generator / public key
        with self.assertRaises(ValueError):
            libgs15.elgamal_keygen(p, q, 1)
        with self.assertRaises(ValueError):
            libgs15.elgamal_keygen(p, q, 5)  # not in subgroup

        # Invalid v / r in encrypt
        for bad_v in (-1, q, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.elgamal_encrypt(p, q, g, h, bad_v, r=2)
        for bad_r in (0, q, -1, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.elgamal_encrypt(p, q, g, h, 1, r=bad_r)
        with self.assertRaises(ValueError):
            libgs15.elgamal_encrypt(p, q, g, 5, 1, r=2)  # h not in subgroup

        # Invalid raw decrypt inputs
        with self.assertRaises(ValueError):
            libgs15.elgamal_decrypt_raw(p, x, (0, 4))
        with self.assertRaises(ValueError):
            libgs15.elgamal_decrypt_raw(p, x, (4, p))
        with self.assertRaises((TypeError, ValueError)):
            libgs15.elgamal_decrypt_raw(p, True, (6, 13))

        # Invalid bsgs inputs
        for bad_bound in (-1, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.bsgs(g, 1, p, max_bound=bad_bound)
        for bad_target in (0, p, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.bsgs(g, bad_target, p, max_bound=10)
        for bad_g in (0, p, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.bsgs(bad_g, 1, p, max_bound=10)


if __name__ == "__main__":
    unittest.main()
