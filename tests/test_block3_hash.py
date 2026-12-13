"""Unit tests for Block 3 - HASH-GS-128 (determinism, padding, avalanche)."""

import unittest
import libgs15


class TestBlock3Hash(unittest.TestCase):
    def test_iv_length(self):
        self.assertEqual(len(libgs15.HASH_GS_IV), 16)
        self.assertEqual(libgs15.HASH_GS_IV, b"GS15-Hash-128-v1")

    def test_md_padding_lengths(self):
        # Empty (0 bytes) -> 16 bytes
        self.assertEqual(len(libgs15._md_pad(b"")), 16)
        # 7 bytes + 0x80 + 8-byte len = 16 bytes
        self.assertEqual(len(libgs15._md_pad(b"A" * 7)), 16)
        # 8 bytes -> needs a second block (32 bytes)
        self.assertEqual(len(libgs15._md_pad(b"A" * 8)), 32)
        # 16 bytes (already aligned) -> must add a full 16-byte padding block (32 bytes)
        self.assertEqual(len(libgs15._md_pad(b"A" * 16)), 32)
        # Last 8 bytes store original bit length
        padded = libgs15._md_pad(b"ABC")
        self.assertEqual(padded[3], 0x80)
        self.assertEqual(libgs15.bytes_to_int(padded[-8:]), 24)

    def test_determinism_and_output_size(self):
        for msg in [b"", b"hello", b"VeriVote-GS15", b"X" * 16, b"Y" * 100]:
            h1 = libgs15.hash_gs(msg)
            h2 = libgs15.hash_gs(msg)
            self.assertEqual(len(h1), 16)
            self.assertEqual(h1, h2)

        # Distinct messages produce distinct digests
        self.assertNotEqual(libgs15.hash_gs(b""), libgs15.hash_gs(b"\x00"))
        self.assertNotEqual(libgs15.hash_gs(b"YES"), libgs15.hash_gs(b"NO"))

    def test_avalanche_effect(self):
        # Flipping 1 bit of the input should flip ~50% (~64 of 128) of output bits
        base_msg = bytearray(b"VeriVote-GS15 avalanche test message!")
        base_digest = libgs15.hash_gs(bytes(base_msg))

        trials = 40
        total_flipped = 0
        for i in range(trials):
            modified = bytearray(base_msg)
            byte_idx = i % len(modified)
            bit_idx = (i // len(modified)) % 8
            modified[byte_idx] ^= (1 << bit_idx)
            mod_digest = libgs15.hash_gs(bytes(modified))
            flipped = sum(bin(a ^ b).count("1") for a, b in zip(base_digest, mod_digest))
            total_flipped += flipped

        avg_flipped = total_flipped / trials
        # Expected ~64 bits (50%). Allow reasonable statistical range [52, 76].
        self.assertGreater(avg_flipped, 52.0, f"Weak avalanche: avg {avg_flipped:.1f}/128 bits")
        self.assertLess(avg_flipped, 76.0, f"Biased avalanche: avg {avg_flipped:.1f}/128 bits")

    def test_type_validation(self):
        with self.assertRaises(TypeError):
            libgs15.hash_gs("string instead of bytes")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
