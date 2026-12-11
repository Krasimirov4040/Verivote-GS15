"""
libgs15.py - Core Cryptographic Library for VeriVote-GS15.

Implements all cryptographic primitives from scratch without any external
cryptographic libraries (no hashlib, hmac, secrets, ssl, Crypto, etc.).

Currently implemented:
- Block 1: Base Arithmetic (byte conversion, GCD, Extended GCD, modular inverse,
  fast modular exponentiation, Miller-Rabin primality test, safe primes).
"""

import random
from typing import Iterable, Optional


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
