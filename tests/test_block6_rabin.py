"""Unit tests for Block 6 - Rabin-GS Key Encapsulation (including Section 8 Test 7)."""

import unittest
import libgs15


class TestBlock6Rabin(unittest.TestCase):
    def test_constants_and_section8_tests7_roots(self):
        self.assertEqual(libgs15.RABIN_PADDING, b"\xB7" * 8)
        self.assertEqual(len(libgs15.RABIN_PADDING), 8)

        # Section 8 Test 7: p = 7, q = 11, m = 20, c = 400 % 77 = 15
        p, q = 7, 11
        n = p * q
        c = pow(20, 2, n)
        self.assertEqual(c, 15)

        roots = libgs15.rabin_roots(c, p, q)
        self.assertEqual(len(roots), 4)
        self.assertEqual(set(roots), {20, 57, 64, 13})
        for r in roots:
            self.assertEqual((r * r) % n, c)

    def test_wrap_unwrap_roundtrip_256_and_1024(self):
        sample_keys = [
            b"\x00" * 16,               # all-zero / leading zeros
            b"\x00\x00\x01" + b"\x42" * 13,
            b"\xFF" * 16,
            bytes(range(16)),
        ]

        for bits in (256, 1024):
            n, p, q = libgs15.rabin_keygen(bits)
            self.assertEqual(n, p * q)
            self.assertNotEqual(p, q)
            self.assertEqual(p % 4, 3)
            self.assertEqual(q % 4, 3)
            self.assertTrue(libgs15.miller_rabin(p))
            self.assertTrue(libgs15.miller_rabin(q))
            self.assertGreater(n, 1 << 192)

            for key in sample_keys:
                c = libgs15.rabin_encrypt_key(key, n)
                self.assertGreaterEqual(c, 0)
                self.assertLess(c, n)
                recovered = libgs15.rabin_decrypt_key(c, p, q)
                self.assertEqual(recovered, key)

            # bytearray key support
            ba_key = bytearray(b"VeriVote-Rabin16")
            c_ba = libgs15.rabin_encrypt_key(ba_key, n)
            self.assertEqual(libgs15.rabin_decrypt_key(c_ba, p, q), bytes(ba_key))

    def test_corrupted_ciphertext_and_wrong_key_rejected(self):
        n1, p1, q1 = libgs15.rabin_keygen(256)
        n2, p2, q2 = libgs15.rabin_keygen(256)
        key = b"0123456789ABCDEF"
        c = libgs15.rabin_encrypt_key(key, n1)

        # Corrupted ciphertext
        with self.assertRaises(ValueError):
            libgs15.rabin_decrypt_key((c + 1) % n1, p1, q1)

        # Wrong private key (p2, q2)
        if c < n2:
            with self.assertRaises(ValueError):
                libgs15.rabin_decrypt_key(c, p2, q2)

        # Arbitrary integer without 0xB7*8 padding fails unwrap
        with self.assertRaises(ValueError):
            libgs15.rabin_decrypt_key(pow(12345, 2, n1), p1, q1)

    def test_input_validation(self):
        n, p, q = libgs15.rabin_keygen(256)

        # rabin_keygen rejects bits < 200 and bool
        for bad_bits in (199, 128, 0, -256):
            with self.assertRaises(ValueError):
                libgs15.rabin_keygen(bad_bits)
        for bool_val in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.rabin_keygen(bool_val)

        # rabin_encrypt_key rejects wrong key types/lengths and too-small n
        for bad_key in ("0" * 16, 12345, None):
            with self.assertRaises(TypeError):
                libgs15.rabin_encrypt_key(bad_key, n)  # type: ignore[arg-type]
        for bad_len_key in (b"", b"short", b"x" * 15, b"x" * 17):
            with self.assertRaises(ValueError):
                libgs15.rabin_encrypt_key(bad_len_key, n)

        small_n = (1 << 192)  # <= 0xB7*8 || key
        with self.assertRaises(ValueError):
            libgs15.rabin_encrypt_key(b"\x00" * 16, small_n)
        for bool_val in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.rabin_encrypt_key(b"\x00" * 16, bool_val)

        # rabin_roots / rabin_decrypt_key validation
        with self.assertRaises(ValueError):
            libgs15.rabin_roots(15, 7, 7)     # p == q
        with self.assertRaises(ValueError):
            libgs15.rabin_roots(15, 13, 11)   # p % 4 == 1
        with self.assertRaises(ValueError):
            libgs15.rabin_roots(15, 7, 13)    # q % 4 == 1
        with self.assertRaises(ValueError):
            libgs15.rabin_roots(-1, 7, 11)
        with self.assertRaises(ValueError):
            libgs15.rabin_roots(77, 7, 11)
        with self.assertRaises(ValueError):
            libgs15.rabin_decrypt_key(-1, p, q)
        with self.assertRaises(ValueError):
            libgs15.rabin_decrypt_key(n, p, q)
        for bool_val in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.rabin_roots(bool_val, 7, 11)
            with self.assertRaises((TypeError, ValueError)):
                libgs15.rabin_decrypt_key(bool_val, p, q)


if __name__ == "__main__":
    unittest.main()
