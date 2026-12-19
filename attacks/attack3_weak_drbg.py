"""Attack 3: Weak-seed DRBG-GS state recovery and voter ballot forgery."""

import json
import random
import time
from typing import Any, Optional

from libgs15 import (
    DrbgGS,
    dsa_keygen,
    dsa_sign,
    dsa_verify,
    elgamal_encrypt,
    elgamal_generate_params,
    elgamal_keygen,
    gcd,
    generate_blum_modulus,
    miller_rabin,
)

SECONDS_PER_YEAR = 365.25 * 24.0 * 3600.0


def _validate_blum_prime(val: int, name: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool):
        raise ValueError(f"{name} must be an integer (not bool)")
    if val <= 3 or val % 4 != 3 or not miller_rabin(val):
        raise ValueError(f"{name} must be a Blum prime (> 3 and == 3 mod 4)")
    return val


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def run_attack3(
    seed_bits: int = 20,
    true_seed: Optional[int] = None,
    p: Optional[int] = None,
    q: Optional[int] = None,
) -> dict[str, Any]:
    """Simulate a 20-bit weak-seed DrbgGS compromise from an 8-byte leaked nonce and forge a ballot."""
    if not isinstance(seed_bits, int) or isinstance(seed_bits, bool) or not (4 <= seed_bits <= 28):
        raise ValueError("seed_bits must be an integer in [4, 28]")

    space_size = 1 << seed_bits

    if (p is None) != (q is None):
        raise ValueError("Provide both p and q, or neither")
    if p is not None and q is not None:
        p = _validate_blum_prime(p, "p")
        q = _validate_blum_prime(q, "q")
        if p == q:
            raise ValueError("p and q must be distinct")
        n = p * q
    else:
        p, q, n = generate_blum_modulus(256)

    if n <= 4:
        raise ValueError("Blum modulus n must be > 4")

    max_candidate = min(space_size - 1, n - 2)
    if max_candidate < 2:
        raise ValueError("seed_bits search space is too small for modulus n")

    if true_seed is not None:
        if not isinstance(true_seed, int) or isinstance(true_seed, bool):
            raise ValueError("true_seed must be an integer (not bool)")
        if not (2 <= true_seed < space_size):
            raise ValueError(f"true_seed must satisfy 2 <= true_seed < {space_size}")
        if not (1 < true_seed < n - 1 and (true_seed * true_seed) % n != 1 and gcd(true_seed, n) == 1):
            raise ValueError("true_seed violates valid Blum state invariant")
    else:
        while True:
            cand = random.randrange(2, max_candidate + 1)
            if (cand * cand) % n != 1 and gcd(cand, n) == 1:
                true_seed = cand
                break

    # Election domain & tally key (independent healthy parameters)
    healthy_drbg = DrbgGS(modulus_bits=128)
    p_elg, q_elg, g_elg = elgamal_generate_params(bits=128, drbg=healthy_drbg)
    _, h = elgamal_keygen(p_elg, q_elg, g_elg, drbg=healthy_drbg)

    # Victim initializes DrbgGS with the weak seed, leaks an 8-byte public nonce (e.g., AES-CTR nonce),
    # and then uses the same DRBG instance to generate its DSA voter signing key.
    victim_drbg = DrbgGS(p=p, q=q, initial_state=true_seed)
    leaked_nonce = victim_drbg.next_bytes(8)
    x_victim, y_victim = dsa_keygen(p_elg, q_elg, g_elg, drbg=victim_drbg)

    b0, b1, b2, b3, b4, b5, b6, b7 = leaked_nonce

    # Attacker brute-forces s in [2, min(2^seed_bits - 1, n - 2)] matching the 8 leaked BBS squarings
    recovered_seed: Optional[int] = None
    attempts = 0
    t_start = time.perf_counter()

    for s in range(2, max_candidate + 1):
        attempts += 1
        s1 = (s * s) % n
        if (s1 & 0xFF) != b0 or s1 == 1:
            continue
        s2 = (s1 * s1) % n
        if (s2 & 0xFF) != b1:
            continue
        s3 = (s2 * s2) % n
        if (s3 & 0xFF) != b2:
            continue
        s4 = (s3 * s3) % n
        if (s4 & 0xFF) != b3:
            continue
        s5 = (s4 * s4) % n
        if (s5 & 0xFF) != b4:
            continue
        s6 = (s5 * s5) % n
        if (s6 & 0xFF) != b5:
            continue
        s7 = (s6 * s6) % n
        if (s7 & 0xFF) != b6:
            continue
        s8 = (s7 * s7) % n
        if (s8 & 0xFF) != b7:
            continue

        if gcd(s, n) == 1:
            recovered_seed = s
            break

    elapsed = time.perf_counter() - t_start
    if recovered_seed is None:
        raise RuntimeError("Failed to recover weak DrbgGS seed within search space")

    # Replay the DRBG from recovered_seed, skip the 8 leaked bytes, and predict x_victim
    attacker_drbg = DrbgGS(n=n, initial_state=recovered_seed)
    replayed_nonce = attacker_drbg.next_bytes(8)
    x_forged, y_forged = dsa_keygen(p_elg, q_elg, g_elg, drbg=attacker_drbg)

    # Forge a valid signed ballot on behalf of the victim
    a_forge, b_forge = elgamal_encrypt(p_elg, q_elg, g_elg, h, 1, drbg=healthy_drbg)
    forged_payload = _canonical_json(
        {
            "a": a_forge,
            "b": b_forge,
            "election": "attack3-forged-election",
            "num": 0,
            "voter": "V_victim",
        }
    )
    forged_sig = dsa_sign(p_elg, q_elg, g_elg, x_forged, forged_payload)
    forged_ballot_verified = dsa_verify(p_elg, q_elg, g_elg, y_victim, forged_payload, forged_sig)

    safe_elapsed = max(elapsed, 1e-9)
    attempts_per_second = attempts / safe_elapsed
    estimated_128bit_years = (1 << 128) / (attempts_per_second * SECONDS_PER_YEAR)

    verified = bool(
        recovered_seed == true_seed
        and replayed_nonce == leaked_nonce
        and x_forged == x_victim
        and y_forged == y_victim
        and pow(g_elg, x_forged, p_elg) == y_victim
        and forged_ballot_verified
    )

    return {
        "seed_bits": seed_bits,
        "space_size": space_size,
        "true_seed": true_seed,
        "recovered_seed": recovered_seed,
        "attempts": attempts,
        "elapsed_seconds": elapsed,
        "attempts_per_second": attempts_per_second,
        "forged_ballot_verified": forged_ballot_verified,
        "estimated_128bit_years": estimated_128bit_years,
        "verified": verified,
    }


if __name__ == "__main__":
    print(json.dumps(run_attack3(), indent=2, sort_keys=True))
