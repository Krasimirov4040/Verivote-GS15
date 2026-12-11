"""Unit tests for Block 1 - Base Arithmetic (including Section 8 Tests 3)."""

import unittest
import libgs15


class TestBlock1Arithmetic(unittest.TestCase):
    def test_int_bytes_roundtrip(self):
        self.assertEqual(libgs15.int_to_bytes(0), b"\x00")
        self.assertEqual(libgs15.int_to_bytes(0, 4), b"\x00\x00\x00\x00")
        self.assertEqual(libgs15.int_to_bytes(0x010203), b"\x01\x02\x03")
        self.assertEqual(libgs15.bytes_to_int(b"\x01\x02\x03"), 0x010203)

        big = (1 << 512) + 123456789
        encoded = libgs15.int_to_bytes(big)
        self.assertEqual(libgs15.bytes_to_int(encoded), big)

        with self.assertRaises(ValueError):
            libgs15.int_to_bytes(-1)
        with self.assertRaises(ValueError):
            libgs15.int_to_bytes(256, length=1)

    def test_gcd_and_extended_gcd(self):
        self.assertEqual(libgs15.gcd(48, 18), 6)
        self.assertEqual(libgs15.gcd(17, 31), 1)
        self.assertEqual(libgs15.gcd(0, 15), 15)
        self.assertEqual(libgs15.gcd(-48, 18), 6)

        for a, b in [(7, 11), (240, 46), (123456789, 987654321), (-35, 15)]:
            g, u, v = libgs15.extended_gcd(a, b)
            self.assertEqual(g, libgs15.gcd(a, b))
            self.assertEqual(a * u + b * v, g)

        # Control identity from Section 8 Tests 7: 7*(-3) + 11*2 = 1
        g, u, v = libgs15.extended_gcd(7, 11)
        self.assertEqual((g, u, v), (1, -3, 2))

    def test_mod_inverse(self):
        inv = libgs15.mod_inverse(3, 11)
        self.assertEqual(inv, 4)
        self.assertEqual((3 * inv) % 11, 1)

        with self.assertRaises(ValueError):
            libgs15.mod_inverse(6, 9)

    def test_mod_pow_matches_builtin_pow(self):
        cases = [
            (2, 55, 221),       # Section 8 Tests 3
            (2, 1023, 2047),    # Section 8 Tests 3 (strong pseudoprime base 2)
            (3, 1023, 2047),    # Section 8 Tests 3 (fails base 3)
            (2, 0, 23),
            (5, 117, 19),
            (123456789, 987654321, 1000000007),
        ]
        for base, exp, mod in cases:
            self.assertEqual(libgs15.mod_pow(base, exp, mod), pow(base, exp, mod))

        # Negative exponent via modular inverse
        self.assertEqual(libgs15.mod_pow(3, -1, 11), 4)

    def test_section8_tests3_miller_rabin(self):
        # 221 = 13 * 17 is composite in base 2: 221 - 1 = 2^2 * 55
        self.assertEqual(libgs15.mod_pow(2, 55, 221), 128)
        self.assertFalse(libgs15.miller_rabin(221, [2]))

        # 2047 = 23 * 89 is a strong pseudoprime in base 2, but fails in base 3
        self.assertTrue(libgs15.miller_rabin(2047, [2]))
        self.assertFalse(libgs15.miller_rabin(2047, [3]))
        self.assertFalse(libgs15.miller_rabin(2047))

        # Known primes & composites
        for p in [2, 3, 5, 7, 11, 23, 101, 1000000007]:
            self.assertTrue(libgs15.miller_rabin(p), f"{p} should be prime")
        for c in [0, 1, 4, 9, 15, 561, 1105, 1729]:  # includes Carmichael numbers
            self.assertFalse(libgs15.miller_rabin(c), f"{c} should be composite")

    def test_generate_safe_prime(self):
        # Fast 32-bit, 64-bit, and 128-bit safe primes
        for bits in (32, 64, 128):
            p, q = libgs15.generate_safe_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertEqual(p, 2 * q + 1)
            self.assertTrue(libgs15.miller_rabin(q))
            self.assertTrue(libgs15.miller_rabin(p))


if __name__ == "__main__":
    unittest.main()
