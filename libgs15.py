"""
libgs15.py - Core Cryptographic Library for VeriVote-GS15.

Implements all cryptographic primitives from scratch without any external
cryptographic libraries (no hashlib, hmac, secrets, ssl, Crypto, etc.).

Currently implemented:
- Block 1: Base Arithmetic (byte conversion, GCD, Extended GCD, modular inverse,
  fast modular exponentiation, Miller-Rabin primality test, safe primes).
- Block 2: AES-GS-128 (modified AES over GF(2^8)/0x11D, custom S-box, modified
  ShiftRows, Key Schedule, and CTR stream mode).
- Block 3: HASH-GS-128 (Matyas-Meyer-Oseas hash over AES-GS-128 with MD padding).
- Block 4: KDF-GS & DRBG-GS (MGF1 key derivation over HASH-GS-128, Blum prime/modulus
  helpers, and Modified Blum-Blum-Shub DRBG with automatic reseeding).
"""

import os
import random
from typing import Callable, Iterable, Optional


# =============================================================================
# BLOCK 1 - BASE ARITHMETIC
# =============================================================================

# Hardcoded prime bases used by miller_rabin(n) when no explicit bases are given.
# The first 25 primes give a negligible error probability (< 4^-25) and are
# 100% deterministic for all numbers up to 64 bits and well beyond in practice.
_DEFAULT_MR_BASES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37,
    41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
)

# Small odd primes used as a fast pre-filter when generating large safe primes.
_SMALL_PRIMES = tuple(
    p for p in range(3, 1000, 2)
    if all(p % d != 0 for d in range(3, int(p ** 0.5) + 1, 2))
)


def int_to_bytes(n: int, length: Optional[int] = None) -> bytes:
    """Convert a non-negative integer to big-endian bytes.

    If `length` is omitted, uses the minimum number of bytes needed (at least 1).
    Raises ValueError if `n` is negative or does not fit in `length` bytes.
    """
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        raise ValueError("n must be a non-negative integer")
    min_len = max(1, (n.bit_length() + 7) // 8)
    if length is None:
        length = min_len
    elif length < min_len:
        raise ValueError(f"Integer {n} does not fit in {length} bytes")
    return n.to_bytes(length, byteorder="big")


def bytes_to_int(data: bytes) -> int:
    """Convert big-endian bytes (or bytearray) to a non-negative integer."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")
    return int.from_bytes(data, byteorder="big")


def gcd(a: int, b: int) -> int:
    """Compute the greatest common divisor of a and b (Euclidean algorithm)."""
    a, b = abs(a), abs(b)
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean algorithm (Bezout's identity, iterative).

    Returns (g, u, v) such that a * u + b * v == g and g == gcd(a, b) >= 0.
    """
    old_r, r = a, b
    old_u, u = 1, 0
    old_v, v = 0, 1

    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_u, u = u, old_u - q * u
        old_v, v = v, old_v - q * v

    if old_r < 0:
        old_r, old_u, old_v = -old_r, -old_u, -old_v

    return old_r, old_u, old_v


def mod_inverse(a: int, n: int) -> int:
    """Compute the modular inverse of a modulo n (returns x in [0, n-1]).

    Raises ValueError if n <= 1 or if a is not invertible modulo n.
    """
    if n <= 1:
        raise ValueError("Modulus n must be > 1")
    g, u, _ = extended_gcd(a % n, n)
    if g != 1:
        raise ValueError(f"{a} has no modular inverse modulo {n} (gcd={g})")
    return u % n


def mod_pow(base: int, exp: int, mod: int) -> int:
    """Fast modular exponentiation (binary square-and-multiply) from scratch.

    Computes (base ** exp) % mod in O(log(exp)) modular multiplications.
    Supports negative exponents when base is invertible modulo mod.
    """
    if mod <= 0:
        raise ValueError("Modulus must be positive")
    if mod == 1:
        return 0
    if exp < 0:
        base = mod_inverse(base, mod)
        exp = -exp

    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def miller_rabin(n: int, bases: Optional[Iterable[int]] = None) -> bool:
    """Miller-Rabin probabilistic primality test.

    - If `bases` is provided, tests `n` strictly against those bases (useful for
      studying strong pseudoprimes such as 2047 in base 2 vs base 3).
    - If `bases` is None, filters small prime divisors and tests against the
      hardcoded list `_DEFAULT_MR_BASES`.

    Note: Uses Python's built-in `pow(a, d, n)` inside the loop for speed on
    1024-bit candidates, as allowed by Section 3 after implementing and testing
    our own `mod_pow`.
    """
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    if bases is None:
        for p in _DEFAULT_MR_BASES:
            if n == p:
                return True
            if n % p == 0:
                return False
        test_bases: Iterable[int] = _DEFAULT_MR_BASES
    else:
        test_bases = bases

    # Write n - 1 = 2^s * d with d odd
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for a in test_bases:
        a = a % n
        if a <= 1 or a == n - 1:
            continue

        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue

        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_safe_prime(bits: int) -> tuple[int, int]:
    """Generate a safe prime pair (p, q) such that p = 2*q + 1, both prime,
    and p has exact bit length `bits`.

    Uses Python's `random` module strictly for prime candidate generation,
    as explicitly permitted by Section 3 of the specification.
    """
    if bits < 5:
        raise ValueError("bits must be at least 5 (smallest 5-bit safe prime is 23)")

    q_bits = bits - 1
    low_mask = 1 << (q_bits - 1)

    while True:
        # Pick random odd candidate q with exact length (bits - 1)
        q = random.getrandbits(q_bits) | low_mask | 1

        # For q > 3, p = 2q + 1 is divisible by 3 unless q == 2 (mod 3).
        # Adjusting q so q == 5 (mod 6) guarantees 2 and 3 divide neither q nor p.
        rem = q % 6
        if rem == 1:
            q += 4
        elif rem == 3:
            q += 2
        if q.bit_length() != q_bits:
            continue

        p = 2 * q + 1
        if p.bit_length() != bits:
            continue

        # Fast trial-division filter on both q and p before Miller-Rabin
        if any((q != sp and q % sp == 0) or (p != sp and p % sp == 0) for sp in _SMALL_PRIMES):
            continue

        # Quick base-2 screen before running full Miller-Rabin
        if not miller_rabin(q, [2]):
            continue
        if not miller_rabin(p, [2]):
            continue

        if miller_rabin(q) and miller_rabin(p):
            return p, q


# =============================================================================
# BLOCK 2 - AES-GS-128 (MODIFIED AES BLOCK CIPHER + CTR MODE)
# =============================================================================

# Irreducible polynomial for GF(2^8): x^8 + x^4 + x^3 + x^2 + 1 = 0x11D
_GF_POLY = 0x11D


def _rotl8(byte_val: int, shift: int) -> int:
    """Rotate an 8-bit integer left by `shift` bits."""
    shift %= 8
    return ((byte_val << shift) | (byte_val >> (8 - shift))) & 0xFF


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11D)."""
    res = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        if b & 1:
            res ^= a
        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= (_GF_POLY & 0xFF)  # 0x1D
        b >>= 1
    return res


def gf_pow(a: int, exp: int) -> int:
    """Exponentiate a byte in GF(2^8)/0x11D."""
    res = 1
    base = a & 0xFF
    while exp > 0:
        if exp & 1:
            res = gf_mul(res, base)
        base = gf_mul(base, base)
        exp >>= 1
    return res


def gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8)/0x11D, with 0^-1 := 0.

    By Fermat's Little Theorem in GF(2^8), a^254 == a^-1 for all non-zero a.
    """
    a &= 0xFF
    if a == 0:
        return 0
    return gf_pow(a, 254)


# Custom S-box: S(x) = rotl8(x^-1, 1) ^ 0x5A
AES_SBOX = tuple(_rotl8(gf_inv(x), 1) ^ 0x5A for x in range(256))

# Round constants Rcon[0..9] = x^0, x^1, ..., x^9 in GF(2^8)/0x11D
_rcon_list = [1]
for _ in range(9):
    _rcon_list.append(gf_mul(_rcon_list[-1], 2))
AES_RCON = tuple(_rcon_list)


def _bytes_to_state(block: bytes) -> list[list[int]]:
    """Fill a 4x4 byte matrix column-by-column: byte i -> row i%4, col i//4."""
    return [[block[row + 4 * col] for col in range(4)] for row in range(4)]


def _state_to_bytes(state: list[list[int]]) -> bytes:
    """Flatten a 4x4 byte matrix column-by-column back into 16 bytes."""
    return bytes(state[row][col] for col in range(4) for row in range(4))


def _add_round_key(state: list[list[int]], round_key: list[list[int]]) -> None:
    """XOR the 4x4 state in-place with a 4x4 round key."""
    for r in range(4):
        for c in range(4):
            state[r][c] ^= round_key[r][c]


def _sub_bytes(state: list[list[int]]) -> None:
    """Replace each byte of the state using AES_SBOX."""
    for r in range(4):
        for c in range(4):
            state[r][c] = AES_SBOX[state[r][c]]


def _shift_rows_gs(state: list[list[int]]) -> None:
    """Modified ShiftRows: rotate row i left by (i + 1) % 4 -> shifts (1, 2, 3, 0)."""
    for r in range(4):
        shift = (r + 1) % 4
        if shift:
            state[r] = state[r][shift:] + state[r][:shift]


def _mix_columns(state: list[list[int]]) -> None:
    """Standard AES MixColumns matrix multiplication in GF(2^8)/0x11D."""
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = gf_mul(2, s0) ^ gf_mul(3, s1) ^ s2 ^ s3
        state[1][c] = s0 ^ gf_mul(2, s1) ^ gf_mul(3, s2) ^ s3
        state[2][c] = s0 ^ s1 ^ gf_mul(2, s2) ^ gf_mul(3, s3)
        state[3][c] = gf_mul(3, s0) ^ s1 ^ s2 ^ gf_mul(2, s3)


def aes_gs_key_schedule(key: bytes) -> list[list[list[int]]]:
    """Expand a 16-byte key into 11 round keys (each as a 4x4 byte matrix)."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 16:
        raise ValueError("AES-GS-128 key must be exactly 16 bytes")

    # 44 4-byte words total (4 words per round key * 11 round keys)
    words: list[list[int]] = [list(key[4 * i:4 * i + 4]) for i in range(4)]

    for i in range(4, 44):
        temp = words[i - 1][:]
        if i % 4 == 0:
            # RotWord -> SubWord -> XOR Rcon
            temp = temp[1:] + temp[:1]
            temp = [AES_SBOX[b] for b in temp]
            temp[0] ^= AES_RCON[(i // 4) - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])

    # Group every 4 words into a 4x4 column-major round key matrix
    round_keys: list[list[list[int]]] = []
    for r in range(11):
        rk = [[words[4 * r + col][row] for col in range(4)] for row in range(4)]
        round_keys.append(rk)
    return round_keys


def aes_gs_encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt a single 16-byte block with AES-GS-128 (10 rounds)."""
    if not isinstance(block, (bytes, bytearray)) or len(block) != 16:
        raise ValueError("AES-GS-128 block must be exactly 16 bytes")

    round_keys = aes_gs_key_schedule(key)
    state = _bytes_to_state(block)

    # Initial whitening
    _add_round_key(state, round_keys[0])

    # 9 full rounds
    for r in range(1, 10):
        _sub_bytes(state)
        _shift_rows_gs(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[r])

    # Final round (no MixColumns)
    _sub_bytes(state)
    _shift_rows_gs(state)
    _add_round_key(state, round_keys[10])

    return _state_to_bytes(state)


def aes_gs_ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt arbitrary-length data using AES-GS-128 in CTR mode.

    Keystream block i = AES_GS_Encrypt(key, nonce_8 || counter_64_big_endian),
    starting with counter = 0.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 16:
        raise ValueError("AES-GS-128 key must be exactly 16 bytes")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 8:
        raise ValueError("AES-GS-CTR nonce must be exactly 8 bytes")
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")

    nonce_bytes = bytes(nonce)
    output = bytearray(len(data))
    counter = 0

    for offset in range(0, len(data), 16):
        ctr_block = nonce_bytes + int_to_bytes(counter, 8)
        keystream = aes_gs_encrypt_block(key, ctr_block)
        chunk = data[offset:offset + 16]
        for j, byte_val in enumerate(chunk):
            output[offset + j] = byte_val ^ keystream[j]
        counter += 1

    return bytes(output)


# =============================================================================
# BLOCK 3 - HASH-GS-128 (MATYAS-MEYER-OSEAS HASH FUNCTION)
# =============================================================================

HASH_GS_IV = b"GS15-Hash-128-v1"  # Fixed 16-byte initial chaining value


def _md_pad(data: bytes) -> bytes:
    """Merkle-Damgard strengthening padding to a multiple of 16 bytes.

    Appends 0x80, then 0x00 bytes, then the original bit length as a 64-bit
    big-endian integer. Already-aligned messages receive a full padding block.
    """
    bit_len = len(data) * 8
    zero_count = (16 - ((len(data) + 1 + 8) % 16)) % 16
    return data + b"\x80" + (b"\x00" * zero_count) + int_to_bytes(bit_len, 8)


def hash_gs(data: bytes) -> bytes:
    """Compute the 16-byte (128-bit) HASH-GS-128 digest of `data`.

    Uses the Matyas-Meyer-Oseas (MMO) compression function built on AES-GS-128:
        H_0 = b"GS15-Hash-128-v1"
        H_i = AES_GS_Encrypt(key=H_{i-1}, block=M_i) XOR M_i
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")

    padded = _md_pad(bytes(data))
    state = HASH_GS_IV

    for offset in range(0, len(padded), 16):
        block = padded[offset:offset + 16]
        encrypted = aes_gs_encrypt_block(state, block)
        state = bytes(a ^ b for a, b in zip(encrypted, block))

    return state


# =============================================================================
# BLOCK 4 - KDF-GS & DRBG-GS (KEY DERIVATION AND BLUM-BLUM-SHUB DRBG)
# =============================================================================

def _require_int(value: object, name: str) -> int:
    """Validate that `value` is an int and explicitly not a bool."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer (not bool)")
    return value


def kdf_gs(seed: bytes, length: int) -> bytes:
    """Derive `length` pseudorandom bytes from `seed` using MGF1 over HASH-GS-128."""
    if not isinstance(seed, (bytes, bytearray)):
        raise TypeError("seed must be bytes or bytearray")
    _require_int(length, "length")
    if length < 0:
        raise ValueError("length must be non-negative")
    if length == 0:
        return b""

    seed_bytes = bytes(seed)
    out = bytearray()
    counter = 0
    while len(out) < length:
        if counter >= (1 << 32):
            raise ValueError("Requested KDF output length exceeds maximum MGF1 range")
        out.extend(hash_gs(seed_bytes + int_to_bytes(counter, 4)))
        counter += 1

    return bytes(out[:length])


def generate_blum_prime(bits: int) -> int:
    """Generate a Blum prime p (p % 4 == 3) with exact bit length `bits`.

    Uses Python's `random` module strictly for prime candidate generation,
    as explicitly permitted by Section 3 of the specification.
    """
    _require_int(bits, "bits")
    if bits < 4:
        raise ValueError("bits must be at least 4 (smallest 4-bit Blum prime is 11)")

    top_bit = 1 << (bits - 1)
    while True:
        # Force MSB (exact bit length) and low 2 bits = 0b11 (odd and == 3 mod 4)
        p = random.getrandbits(bits) | top_bit | 3
        if p.bit_length() != bits:
            continue
        if any(p != sp and p % sp == 0 for sp in _SMALL_PRIMES):
            continue
        if miller_rabin(p):
            return p


def generate_blum_modulus(bits: int = 256) -> tuple[int, int, int]:
    """Generate distinct Blum primes (p, q) and modulus n = p * q of `bits` total bits."""
    _require_int(bits, "bits")
    if bits < 16:
        raise ValueError("bits must be at least 16")

    p_bits = bits // 2
    q_bits = bits - p_bits
    p = generate_blum_prime(p_bits)
    while True:
        q = generate_blum_prime(q_bits)
        if q != p:
            return p, q, p * q


class DrbgGS:
    """Modified Blum-Blum-Shub deterministic random bit generator (DRBG-GS).

    Outputs 1 byte (the least significant 8 bits of state) per squaring step
    and automatically reseeds every `reseed_interval` output bytes (default 2^16).
    """

    RESEED_INTERVAL = 1 << 16  # 65536 output bytes

    def __init__(
        self,
        nonce: Optional[bytes] = None,
        p: Optional[int] = None,
        q: Optional[int] = None,
        n: Optional[int] = None,
        modulus_bits: int = 256,
        reseed_interval: int = 65536,
        initial_state: Optional[int] = None,
        entropy_fn: Optional[Callable[[int], bytes]] = None,
    ) -> None:
        _require_int(reseed_interval, "reseed_interval")
        if reseed_interval < 1:
            raise ValueError("reseed_interval must be at least 1")

        if entropy_fn is not None and not callable(entropy_fn):
            raise TypeError("entropy_fn must be callable")
        self._entropy_fn: Callable[[int], bytes] = entropy_fn or os.urandom

        # Resolve and validate Blum modulus (p, q, n)
        if p is not None or q is not None:
            if p is None or q is None:
                raise ValueError("Both p and q must be provided together")
            _require_int(p, "p")
            _require_int(q, "q")
            if p == q:
                raise ValueError("p and q must be distinct")
            if p <= 3 or q <= 3 or p % 4 != 3 or q % 4 != 3:
                raise ValueError("p and q must be Blum primes (> 3 and == 3 mod 4)")
            if not miller_rabin(p) or not miller_rabin(q):
                raise ValueError("p and q must both be prime")
            computed_n = p * q
            if n is not None:
                _require_int(n, "n")
                if n != computed_n:
                    raise ValueError("Provided n does not equal p * q")
            n = computed_n
        elif n is not None:
            _require_int(n, "n")
            if n <= 4:
                raise ValueError("n must be greater than 4")
        else:
            p, q, n = generate_blum_modulus(modulus_bits)

        self.n: int = n
        self.p: Optional[int] = p
        self.q: Optional[int] = q

        # Initialize internal state while guarding against trivial BBS cycles
        if initial_state is not None:
            _require_int(initial_state, "initial_state")
            if not self._is_valid_state(initial_state, n):
                raise ValueError(
                    "initial_state must satisfy 1 < s < n - 1, "
                    "(s * s) % n != 1, and gcd(s, n) == 1"
                )
            self.state: int = initial_state
        else:
            raw_nonce = self._entropy_fn(32) if nonce is None else nonce
            if not isinstance(raw_nonce, (bytes, bytearray)):
                raise TypeError("nonce must be bytes or bytearray")
            self.state = self._derive_valid_state(bytes(raw_nonce), n)

        self.output_count: int = 0
        self.bytes_since_reseed: int = 0
        self.reseed_count: int = 0
        self.reseed_interval: int = reseed_interval

    @staticmethod
    def _is_valid_state(s: int, n: int) -> bool:
        """Check that `s` is coprime to `n` and outside trivial cycles {0, 1, n-1}."""
        return 1 < s < n - 1 and (s * s) % n != 1 and gcd(s, n) == 1

    @classmethod
    def _derive_valid_state(cls, seed_material: bytes, n: int) -> int:
        """Hash `seed_material` modulo `n`, iterating with a counter if needed."""
        s = bytes_to_int(hash_gs(seed_material)) % n
        if cls._is_valid_state(s, n):
            return s
        for ctr in range(1, 1001):
            s = bytes_to_int(hash_gs(seed_material + int_to_bytes(ctr, 4))) % n
            if cls._is_valid_state(s, n):
                return s
        raise ValueError("Failed to derive a valid Blum state within 1000 attempts")

    def reseed(self, extra_entropy: Optional[bytes] = None) -> None:
        """Mix current state, output count, and fresh entropy into a new valid state."""
        if extra_entropy is not None and not isinstance(extra_entropy, (bytes, bytearray)):
            raise TypeError("extra_entropy must be bytes or bytearray")
        ent = bytes(extra_entropy) if extra_entropy is not None else self._entropy_fn(32)
        if not isinstance(ent, (bytes, bytearray)):
            raise TypeError("entropy_fn must return bytes or bytearray")

        seed_mat = int_to_bytes(self.state) + int_to_bytes(self.output_count, 8) + bytes(ent)
        self.state = self._derive_valid_state(seed_mat, self.n)
        self.bytes_since_reseed = 0
        self.reseed_count += 1

    def next_byte(self) -> int:
        """Advance the BBS state by one squaring and return the low 8 bits."""
        if self.bytes_since_reseed >= self.reseed_interval:
            self.reseed()
        self.state = (self.state * self.state) % self.n
        out = self.state & 0xFF
        self.output_count += 1
        self.bytes_since_reseed += 1
        return out

    def next_bytes(self, length: int) -> bytes:
        """Generate `length` pseudorandom bytes."""
        _require_int(length, "length")
        if length < 0:
            raise ValueError("length must be non-negative")
        return bytes(self.next_byte() for _ in range(length))

    def random_below(self, upper: int) -> int:
        """Sample a uniform integer in [0, upper - 1] using rejection sampling."""
        _require_int(upper, "upper")
        if upper < 1:
            raise ValueError("upper must be at least 1")
        if upper == 1:
            return 0

        bit_len = (upper - 1).bit_length()
        byte_len = (bit_len + 7) // 8
        mask = (1 << bit_len) - 1

        while True:
            val = bytes_to_int(self.next_bytes(byte_len)) & mask
            if val < upper:
                return val

    def random_range(self, low: int, high: int) -> int:
        """Sample a uniform integer in [low, high] inclusive."""
        _require_int(low, "low")
        _require_int(high, "high")
        if low > high:
            raise ValueError("low must be <= high")
        return low + self.random_below(high - low + 1)
