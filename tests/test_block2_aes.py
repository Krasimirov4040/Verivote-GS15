"""Unit tests for Block 2 - AES-GS-128 & CTR Mode (Section 8 Tests 1 & 2)."""

import unittest
import libgs15


class TestBlock2AES(unittest.TestCase):
    def test_section8_tests1_gf_arithmetic(self):
        # In GF(2^8) / 0x11D:
        # 2 * 0x80 = 0x1D, 3 * 0x80 = 0x9D, 2 * 0x53 = 0xA6, inv(2) = 0x8E
        self.assertEqual(libgs15.gf_mul(2, 0x80), 0x1D)
        self.assertEqual(libgs15.gf_mul(3, 0x80), 0x9D)
        self.assertEqual(libgs15.gf_mul(2, 0x53), 0xA6)
        self.assertEqual(libgs15.gf_inv(2), 0x8E)
        self.assertEqual(libgs15.gf_mul(2, 0x8E), 1)

        # Every non-zero element must satisfy x * x^-1 == 1
        self.assertEqual(libgs15.gf_inv(0), 0)
        for x in range(1, 256):
            self.assertEqual(libgs15.gf_mul(x, libgs15.gf_inv(x)), 1)

    def test_section8_tests2_sbox_and_rcon(self):
        # Normative S-box control values from Section 5.2 & Section 8 Tests 2
        self.assertEqual(libgs15.AES_SBOX[0], 0x5A)
        self.assertEqual(libgs15.AES_SBOX[1], 0x58)
        self.assertEqual(libgs15.AES_SBOX[2], 0x47)

        # S-box must be a bijection (permutation of 0..255)
        self.assertEqual(len(libgs15.AES_SBOX), 256)
        self.assertEqual(set(libgs15.AES_SBOX), set(range(256)))

        # All 10 Rcon values in GF(2^8) / 0x11D (note 0x1D and 0x3A at rounds 9 & 10)
        expected_rcon = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1D, 0x3A)
        self.assertEqual(libgs15.AES_RCON, expected_rcon)

    def test_block_encryption_deterministic_and_sensitive(self):
        key = bytes(range(16))
        block = b"VeriVote-GS15!!!"
        c1 = libgs15.aes_gs_encrypt_block(key, block)
        c2 = libgs15.aes_gs_encrypt_block(key, block)
        self.assertEqual(len(c1), 16)
        self.assertEqual(c1, c2)
        self.assertNotEqual(c1, block)

        # Flipping 1 bit in plaintext drastically changes ciphertext
        block_flipped = bytes([block[0] ^ 1]) + block[1:]
        c3 = libgs15.aes_gs_encrypt_block(key, block_flipped)
        diff_bits = sum(bin(a ^ b).count("1") for a, b in zip(c1, c3))
        self.assertGreater(diff_bits, 30)

        # Flipping 1 bit in key drastically changes ciphertext
        key_flipped = bytes([key[0] ^ 1]) + key[1:]
        c4 = libgs15.aes_gs_encrypt_block(key_flipped, block)
        diff_bits_key = sum(bin(a ^ b).count("1") for a, b in zip(c1, c4))
        self.assertGreater(diff_bits_key, 30)

    def test_ctr_mode_roundtrip_arbitrary_lengths(self):
        key = b"0123456789ABCDEF"
        nonce = b"NONCE123"

        for msg in [b"", b"A", b"Short message", b"0123456789abcdef", b"X" * 100]:
            ct = libgs15.aes_gs_ctr(key, nonce, msg)
            self.assertEqual(len(ct), len(msg))
            if msg:
                self.assertNotEqual(ct, msg)
            pt = libgs15.aes_gs_ctr(key, nonce, ct)
            self.assertEqual(pt, msg)

        # Different nonce produces different ciphertext
        msg = b"Same message, different nonce"
        ct1 = libgs15.aes_gs_ctr(key, b"NONCE001", msg)
        ct2 = libgs15.aes_gs_ctr(key, b"NONCE002", msg)
        self.assertNotEqual(ct1, ct2)

    def test_input_validation(self):
        with self.assertRaises(ValueError):
            libgs15.aes_gs_encrypt_block(b"short", b"0" * 16)
        with self.assertRaises(ValueError):
            libgs15.aes_gs_encrypt_block(b"0" * 16, b"short")
        with self.assertRaises(ValueError):
            libgs15.aes_gs_ctr(b"0" * 16, b"short", b"data")


if __name__ == "__main__":
    unittest.main()
