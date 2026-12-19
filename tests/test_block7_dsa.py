"""Unit tests for Block 7 - DSA-GS with Deterministic Nonces (including Section 8 Test 6)."""

import unittest
import libgs15


class TestBlock7DSA(unittest.TestCase):
    def test_section8_tests6_sign_verify_and_nonce_reuse_math(self):
        p, q, g, x, y = 23, 11, 2, 3, 8
        e1, k = 7, 5
        r1, s1 = libgs15.dsa_sign_digest_with_nonce(p, q, g, x, e1, k)
        self.assertEqual((r1, s1), (9, 9))
        self.assertTrue(libgs15.dsa_verify_digest(p, q, g, y, e1, (r1, s1)))

        # Second digest signed with the same nonce k = 5 enables Attack 1 recovery
        e2 = 8
        r2, s2 = libgs15.dsa_sign_digest_with_nonce(p, q, g, x, e2, k)
        self.assertEqual((r2, s2), (9, 7))
        self.assertTrue(libgs15.dsa_verify_digest(p, q, g, y, e2, (r2, s2)))

        recovered_k = ((e1 - e2) * libgs15.mod_inverse((s1 - s2) % q, q)) % q
        recovered_x = ((s1 * recovered_k - e1) * libgs15.mod_inverse(r1, q)) % q
        self.assertEqual(recovered_k, k)
        self.assertEqual(recovered_x, x)

    def test_deterministic_signing_and_message_sensitivity(self):
        drbg = libgs15.DrbgGS(nonce=b"dsa-block7-det", modulus_bits=128)
        p, q, g = libgs15.elgamal_generate_params(bits=128, drbg=drbg)
        x, y = libgs15.dsa_keygen(p, q, g, drbg=drbg)
        self.assertEqual(pow(g, x, p), y)
        self.assertTrue(libgs15.is_in_subgroup(y, p, q))

        msg = b"VeriVote-GS15 ballot signature payload"
        sig1 = libgs15.dsa_sign(p, q, g, x, msg)
        sig2 = libgs15.dsa_sign(p, q, g, x, msg)
        sig_ba = libgs15.dsa_sign(p, q, g, x, bytearray(msg))
        self.assertEqual(sig1, sig2)
        self.assertEqual(sig1, sig_ba)
        self.assertTrue(libgs15.dsa_verify(p, q, g, y, msg, sig1))

        # Distinct messages produce distinct signatures and distinct deterministic nonces
        other_msg = b"VeriVote-GS15 ballot signature payloae"
        sig_other = libgs15.dsa_sign(p, q, g, x, other_msg)
        self.assertNotEqual(sig1, sig_other)
        self.assertTrue(libgs15.dsa_verify(p, q, g, y, other_msg, sig_other))

        k1 = libgs15.dsa_deterministic_nonce(q, x, libgs15.hash_gs(msg), counter=0)
        k2 = libgs15.dsa_deterministic_nonce(q, x, libgs15.hash_gs(other_msg), counter=0)
        self.assertGreaterEqual(k1, 1)
        self.assertLess(k1, q)
        self.assertNotEqual(k1, k2)

    def test_verification_failures_and_tampering(self):
        drbg = libgs15.DrbgGS(nonce=b"dsa-block7-tamper", modulus_bits=128)
        p, q, g = libgs15.elgamal_generate_params(bits=128, drbg=drbg)
        x, y = libgs15.dsa_keygen(p, q, g, drbg=drbg)
        _, other_y = libgs15.dsa_keygen(p, q, g, drbg=drbg)

        msg = b"official-election-record"
        r, s = libgs15.dsa_sign(p, q, g, x, msg)

        self.assertFalse(libgs15.dsa_verify(p, q, g, y, b"tampered-record", (r, s)))
        self.assertFalse(libgs15.dsa_verify(p, q, g, y, msg, ((r % (q - 1)) + 1, s)))
        self.assertFalse(libgs15.dsa_verify(p, q, g, y, msg, (r, (s % (q - 1)) + 1)))
        self.assertFalse(libgs15.dsa_verify(p, q, g, other_y, msg, (r, s)))

        # Out-of-range / invalid r, s, y, g, and bools inside sig must return False
        invalid_sigs = [
            (0, s),
            (r, 0),
            (q, s),
            (r, q),
            (-1, s),
            (r, -1),
            (True, s),
            (r, False),
            (r,),
            "not-a-sig",
        ]
        for bad_sig in invalid_sigs:
            self.assertFalse(
                libgs15.dsa_verify(p, q, g, y, msg, bad_sig),  # type: ignore[arg-type]
                f"Expected False for sig={bad_sig!r}",
            )

        # Small-group non-subgroup y / g checks (5 has order 22 mod 23; 1 is trivial)
        self.assertFalse(libgs15.dsa_verify_digest(23, 11, 2, 5, 7, (9, 9)))
        self.assertFalse(libgs15.dsa_verify_digest(23, 11, 2, 1, 7, (9, 9)))
        self.assertFalse(libgs15.dsa_verify_digest(23, 11, 1, 8, 7, (9, 9)))
        self.assertFalse(libgs15.dsa_verify_digest(23, 11, 5, 8, 7, (9, 9)))

    def test_256bit_roundtrip_and_input_validation(self):
        drbg = libgs15.DrbgGS(nonce=b"dsa-256bit-roundtrip", modulus_bits=128)
        p, q, g = libgs15.elgamal_generate_params(bits=256, drbg=drbg)
        x, y = libgs15.dsa_keygen(p, q, g, drbg=drbg)
        msg = b"256-bit DSA-GS roundtrip"
        sig = libgs15.dsa_sign(p, q, g, x, msg)
        self.assertTrue(libgs15.dsa_verify(p, q, g, y, msg, sig))
        self.assertFalse(libgs15.dsa_verify(p, q, g, y, msg + b"!", sig))

        # Input validation
        with self.assertRaises(ValueError):
            libgs15.dsa_keygen(23, 11, 1)
        with self.assertRaises(ValueError):
            libgs15.dsa_keygen(23, 11, 5)
        with self.assertRaises(TypeError):
            libgs15.dsa_sign(p, q, g, x, "not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            libgs15.dsa_verify(p, q, g, y, "not-bytes", sig)  # type: ignore[arg-type]
        for bad_x in (0, q, -1, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.dsa_sign(p, q, g, bad_x, msg)

        # Degenerate s == 0 in low-level dsa_sign_digest_with_nonce:
        # For p=23, q=11, g=2, x=3, k=5 -> r=9, x*r=27 == 5 (mod 11); e=6 gives s=0
        with self.assertRaises(ValueError):
            libgs15.dsa_sign_digest_with_nonce(23, 11, 2, 3, 6, 5)
        for bad_k in (0, 11, -1, True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.dsa_sign_digest_with_nonce(23, 11, 2, 3, 7, bad_k)


if __name__ == "__main__":
    unittest.main()
