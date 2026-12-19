"""Unit tests for Block 4 - KDF-GS & DRBG-GS (Modified Blum-Blum-Shub)."""

import unittest
import libgs15


class TestBlock4KdfGS(unittest.TestCase):
    def test_determinism_and_arbitrary_lengths(self):
        seed = b"VeriVote-GS15-KDF-seed"
        for length in (0, 1, 15, 16, 17, 64):
            out1 = libgs15.kdf_gs(seed, length)
            out2 = libgs15.kdf_gs(seed, length)
            self.assertIsInstance(out1, bytes)
            self.assertEqual(len(out1), length)
            self.assertEqual(out1, out2)

        # bytearray seed must produce identical output to bytes seed
        self.assertEqual(libgs15.kdf_gs(bytearray(seed), 32), libgs15.kdf_gs(seed, 32))

        # MGF1 prefix consistency and underlying hash_gs counter block structure
        full = libgs15.kdf_gs(seed, 64)
        for length in (0, 1, 15, 16, 17):
            self.assertEqual(libgs15.kdf_gs(seed, length), full[:length])

        block0 = libgs15.hash_gs(seed + libgs15.int_to_bytes(0, 4))
        block1 = libgs15.hash_gs(seed + libgs15.int_to_bytes(1, 4))
        self.assertEqual(full[:16], block0)
        self.assertEqual(full[16:32], block1)

    def test_seed_sensitivity(self):
        out_a = libgs15.kdf_gs(b"seed-a", 32)
        out_b = libgs15.kdf_gs(b"seed-b", 32)
        out_empty = libgs15.kdf_gs(b"", 32)
        out_zero = libgs15.kdf_gs(b"\x00", 32)
        self.assertEqual(len({out_a, out_b, out_empty, out_zero}), 4)

    def test_input_validation(self):
        for bad_seed in ("string", 123, None, [1, 2, 3]):
            with self.assertRaises(TypeError):
                libgs15.kdf_gs(bad_seed, 16)  # type: ignore[arg-type]

        for bad_len in (-1, -100, True, False):
            with self.assertRaises(ValueError):
                libgs15.kdf_gs(b"seed", bad_len)

        with self.assertRaises((TypeError, ValueError)):
            libgs15.kdf_gs(b"seed", "16")  # type: ignore[arg-type]


class TestBlock4BlumHelpers(unittest.TestCase):
    def test_generate_blum_prime(self):
        for bits in (4, 8, 16, 32, 64):
            p = libgs15.generate_blum_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertEqual(p % 4, 3)
            self.assertTrue(libgs15.miller_rabin(p))

    def test_generate_blum_prime_validation(self):
        for bad_bits in (3, 1, 0, -4):
            with self.assertRaises(ValueError):
                libgs15.generate_blum_prime(bad_bits)
        for bool_bits in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.generate_blum_prime(bool_bits)

    def test_generate_blum_modulus(self):
        for bits in (16, 33, 64, 256):
            p, q, n = libgs15.generate_blum_modulus(bits)
            self.assertNotEqual(p, q)
            self.assertEqual(p % 4, 3)
            self.assertEqual(q % 4, 3)
            self.assertTrue(libgs15.miller_rabin(p))
            self.assertTrue(libgs15.miller_rabin(q))
            self.assertEqual(n, p * q)
            self.assertEqual(p.bit_length(), bits // 2)
            self.assertEqual(q.bit_length(), bits - (bits // 2))

    def test_generate_blum_modulus_validation(self):
        for bad_bits in (15, 8, 0, -16):
            with self.assertRaises(ValueError):
                libgs15.generate_blum_modulus(bad_bits)
        for bool_bits in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.generate_blum_modulus(bool_bits)


class TestBlock4DrbgGS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p, cls.q, cls.n = libgs15.generate_blum_modulus(128)
        cls.p2, cls.q2, cls.n2 = libgs15.generate_blum_modulus(128)

    def test_constants_and_default_init(self):
        self.assertEqual(libgs15.DrbgGS.RESEED_INTERVAL, 65536)
        drbg = libgs15.DrbgGS(modulus_bits=64)
        self.assertEqual(drbg.output_count, 0)
        self.assertEqual(drbg.bytes_since_reseed, 0)
        self.assertEqual(drbg.reseed_count, 0)
        out = drbg.next_bytes(32)
        self.assertEqual(len(out), 32)
        self.assertEqual(drbg.output_count, 32)
        self.assertEqual(drbg.bytes_since_reseed, 32)

    def test_determinism_for_identical_nonce_and_primes(self):
        nonce = b"deterministic-nonce-gs15"
        d1 = libgs15.DrbgGS(nonce=nonce, p=self.p, q=self.q)
        d2 = libgs15.DrbgGS(nonce=nonce, p=self.p, q=self.q)
        d_n = libgs15.DrbgGS(nonce=nonce, n=self.n)

        self.assertEqual(d1.state, d2.state)
        self.assertEqual(d1.state, d_n.state)
        self.assertEqual(d1.next_bytes(64), d2.next_bytes(64))
        self.assertEqual(d1.random_below(10000), d2.random_below(10000))
        self.assertEqual(d1.random_range(-50, 50), d2.random_range(-50, 50))
        self.assertEqual(d1.state, d2.state)
        self.assertEqual(d1.output_count, d2.output_count)

        # Different nonce or different primes yield different streams
        d_diff_nonce = libgs15.DrbgGS(nonce=b"other-nonce-gs15", p=self.p, q=self.q)
        d_diff_primes = libgs15.DrbgGS(nonce=nonce, p=self.p2, q=self.q2)
        ref = libgs15.DrbgGS(nonce=nonce, p=self.p, q=self.q).next_bytes(32)
        self.assertNotEqual(d_diff_nonce.next_bytes(32), ref)
        self.assertNotEqual(d_diff_primes.next_bytes(32), ref)

    def test_reject_invalid_blum_primes_and_parameters(self):
        invalid_prime_pairs = [
            (13, 11),   # p % 4 == 1
            (11, 13),   # q % 4 == 1
            (15, 11),   # composite p (15 % 4 == 3)
            (11, 21),   # composite q (21 % 4 == 3)
            (11, 11),   # p == q
            (3, 11),    # p <= 3
            (11, 3),    # q <= 3
        ]
        for bad_p, bad_q in invalid_prime_pairs:
            with self.assertRaises(ValueError, msg=f"Should reject p={bad_p}, q={bad_q}"):
                libgs15.DrbgGS(nonce=b"seed", p=bad_p, q=bad_q)

        # Only one of p or q provided
        with self.assertRaises(ValueError):
            libgs15.DrbgGS(nonce=b"seed", p=11)
        with self.assertRaises(ValueError):
            libgs15.DrbgGS(nonce=b"seed", q=11)

        # Invalid n or reseed_interval
        for bad_n in (4, 3, 0, -11):
            with self.assertRaises(ValueError):
                libgs15.DrbgGS(nonce=b"seed", n=bad_n)
        for bad_interval in (0, -1, -100):
            with self.assertRaises(ValueError):
                libgs15.DrbgGS(nonce=b"seed", p=7, q=11, reseed_interval=bad_interval)

        # Invalid nonce type
        with self.assertRaises(TypeError):
            libgs15.DrbgGS(nonce="not-bytes", p=7, q=11)  # type: ignore[arg-type]

        # Explicit bool rejection across integer parameters
        for bval in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                libgs15.DrbgGS(nonce=b"seed", p=bval, q=11)
            with self.assertRaises((TypeError, ValueError)):
                libgs15.DrbgGS(nonce=b"seed", p=11, q=bval)
            with self.assertRaises((TypeError, ValueError)):
                libgs15.DrbgGS(nonce=b"seed", n=bval)
            with self.assertRaises((TypeError, ValueError)):
                libgs15.DrbgGS(nonce=b"seed", modulus_bits=bval)
            with self.assertRaises((TypeError, ValueError)):
                libgs15.DrbgGS(nonce=b"seed", p=7, q=11, reseed_interval=bval)
            with self.assertRaises((TypeError, ValueError)):
                libgs15.DrbgGS(p=7, q=11, initial_state=bval)

        drbg = libgs15.DrbgGS(nonce=b"seed", p=7, q=11)
        for bval in (True, False):
            with self.assertRaises((TypeError, ValueError)):
                drbg.next_bytes(bval)
            with self.assertRaises((TypeError, ValueError)):
                drbg.random_below(bval)
            with self.assertRaises((TypeError, ValueError)):
                drbg.random_range(bval, 5)
            with self.assertRaises((TypeError, ValueError)):
                drbg.random_range(0, bval)

        with self.assertRaises(ValueError):
            drbg.next_bytes(-1)

    def test_trivial_cycle_guard_and_initial_state_validation(self):
        p, q, n = 7, 11, 77
        # 34^2 % 77 == 1 and 43^2 % 77 == 1 (non-trivial roots of 1 mod 77)
        bad_states = [0, 1, n - 1, -1, n, n + 1, 7, 14, 11, 22, 34, 43]
        for s0 in bad_states:
            with self.assertRaises(ValueError, msg=f"initial_state={s0} should be rejected"):
                libgs15.DrbgGS(p=p, q=q, initial_state=s0)

        # Valid initial_state accepted
        drbg_ok = libgs15.DrbgGS(p=p, q=q, initial_state=2)
        self.assertEqual(drbg_ok.state, 2)
        self.assertEqual(len(drbg_ok.next_bytes(8)), 8)

        # Find nonces whose hash_gs(nonce) % 77 lands on 0, 1, n-1, gcd!=1, and s^2%n==1
        found: dict[str, bytes] = {}
        for i in range(5000):
            cand = f"bad-seed-{i}".encode("ascii")
            s = libgs15.bytes_to_int(libgs15.hash_gs(cand)) % n
            if s == 0 and "zero" not in found:
                found["zero"] = cand
            elif s == 1 and "one" not in found:
                found["one"] = cand
            elif s == n - 1 and "n_minus_1" not in found:
                found["n_minus_1"] = cand
            elif s != 0 and libgs15.gcd(s, n) != 1 and "non_coprime" not in found:
                found["non_coprime"] = cand
            elif s not in (1, n - 1) and (s * s) % n == 1 and "sqrt_one" not in found:
                found["sqrt_one"] = cand
            if len(found) == 5:
                break

        self.assertEqual(len(found), 5, f"Only found categories: {list(found)}")

        for label, bad_nonce in found.items():
            drbg = libgs15.DrbgGS(nonce=bad_nonce, p=p, q=q)
            self.assertGreater(drbg.state, 1, label)
            self.assertLess(drbg.state, n - 1, label)
            self.assertNotEqual((drbg.state * drbg.state) % n, 1, label)
            self.assertEqual(libgs15.gcd(drbg.state, n), 1, label)
            out = drbg.next_bytes(16)
            self.assertEqual(len(out), 16, label)

    def test_custom_reseed_interval_and_entropy_fn(self):
        calls: list[int] = []

        def fake_entropy(num_bytes: int) -> bytes:
            calls.append(num_bytes)
            idx = len(calls)
            return bytes([(idx * 37 + j) & 0xFF for j in range(num_bytes)])

        drbg = libgs15.DrbgGS(
            nonce=None,
            p=self.p,
            q=self.q,
            reseed_interval=16,
            entropy_fn=fake_entropy,
        )
        # Initial nonce consumed once
        self.assertEqual(calls, [32])
        self.assertEqual(drbg.reseed_count, 0)
        self.assertEqual(drbg.bytes_since_reseed, 0)
        self.assertEqual(drbg.output_count, 0)

        # Up to reseed_interval bytes without triggering automatic reseed
        drbg.next_bytes(16)
        self.assertEqual(drbg.reseed_count, 0)
        self.assertEqual(drbg.bytes_since_reseed, 16)
        self.assertEqual(drbg.output_count, 16)
        self.assertEqual(len(calls), 1)

        # 17th byte triggers automatic reseed first
        drbg.next_byte()
        self.assertEqual(drbg.reseed_count, 1)
        self.assertEqual(drbg.bytes_since_reseed, 1)
        self.assertEqual(drbg.output_count, 17)
        self.assertEqual(calls, [32, 32])

        # Manual reseed with explicit extra_entropy
        clone = libgs15.DrbgGS(
            nonce=b"clone-test",
            p=self.p,
            q=self.q,
            reseed_interval=100,
            entropy_fn=fake_entropy,
        )
        clone_unreseeded = libgs15.DrbgGS(
            nonce=b"clone-test",
            p=self.p,
            q=self.q,
            reseed_interval=100,
            entropy_fn=fake_entropy,
        )
        clone.next_bytes(10)
        clone_unreseeded.next_bytes(10)
        clone.reseed(extra_entropy=b"manual-extra-entropy")
        self.assertEqual(clone.reseed_count, 1)
        self.assertEqual(clone.bytes_since_reseed, 0)
        self.assertEqual(clone.output_count, 10)
        self.assertNotEqual(clone.next_bytes(16), clone_unreseeded.next_bytes(16))

    def test_auto_reseed_at_65536_boundary(self):
        entropy_calls = 0

        def fake_entropy(num_bytes: int) -> bytes:
            nonlocal entropy_calls
            entropy_calls += 1
            return b"\x5A" * num_bytes

        drbg = libgs15.DrbgGS(
            nonce=b"reseed-65536-boundary",
            p=self.p,
            q=self.q,
            entropy_fn=fake_entropy,
        )
        self.assertEqual(drbg.reseed_interval, 65536)

        chunk = drbg.next_bytes(65536)
        self.assertEqual(len(chunk), 65536)
        self.assertEqual(drbg.reseed_count, 0)
        self.assertEqual(drbg.bytes_since_reseed, 65536)
        self.assertEqual(drbg.output_count, 65536)
        self.assertEqual(entropy_calls, 0)

        # 65537th byte must trigger automatic reseed
        _ = drbg.next_byte()
        self.assertEqual(drbg.reseed_count, 1)
        self.assertEqual(drbg.bytes_since_reseed, 1)
        self.assertEqual(drbg.output_count, 65537)
        self.assertEqual(entropy_calls, 1)

    def test_random_below_and_random_range(self):
        drbg = libgs15.DrbgGS(nonce=b"bounds-and-uniformity", p=self.p, q=self.q)

        # upper == 1 must always return 0
        for _ in range(10):
            self.assertEqual(drbg.random_below(1), 0)

        for upper in (2, 7, 255, 256, 257, 1000, (1 << 64) + 7):
            for _ in range(25):
                val = drbg.random_below(upper)
                self.assertGreaterEqual(val, 0)
                self.assertLess(val, upper)

        for bad_upper in (0, -1, -100):
            with self.assertRaises(ValueError):
                drbg.random_below(bad_upper)

        # random_range bounds and degenerate low == high
        for _ in range(10):
            self.assertEqual(drbg.random_range(42, 42), 42)
        for _ in range(50):
            val = drbg.random_range(-3, 4)
            self.assertGreaterEqual(val, -3)
            self.assertLessEqual(val, 4)

        with self.assertRaises(ValueError):
            drbg.random_range(10, 9)

        # Basic uniformity sanity check over 1000 deterministic draws in [0, 3]
        counts = [0, 0, 0, 0]
        for _ in range(1000):
            counts[drbg.random_below(4)] += 1
        self.assertEqual(sum(counts), 1000)
        for c in counts:
            self.assertGreater(c, 150, f"Unexpectedly low bucket count: {counts}")
            self.assertLess(c, 350, f"Unexpectedly high bucket count: {counts}")


if __name__ == "__main__":
    unittest.main()
