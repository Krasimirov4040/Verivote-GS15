"""Attack 1: DSA-GS nonce reuse key recovery and deterministic nonce defense."""

import json
from typing import Any, Optional

from libgs15 import (
    dsa_deterministic_nonce,
    dsa_sign,
    dsa_sign_digest_with_nonce,
    dsa_verify,
    dsa_verify_digest,
    gcd,
    hash_gs,
    is_in_subgroup,
    mod_inverse,
)


def _require_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer (not bool)")
    return value


def run_attack1(
    p: Optional[int] = None,
    q: Optional[int] = None,
    g: Optional[int] = None,
    x: Optional[int] = None,
    e1: int = 7,
    e2: int = 8,
    k: int = 5,
) -> dict[str, Any]:
    """Demonstrate DSA private key recovery from nonce reuse and verify deterministic signing.

    Defaults to Section 8 Test 6 parameters (p=23, q=11, g=2, x=3) with digests
    e1=7, e2=8 signed under the same nonce k=5.
    """
    params = (p, q, g, x)
    if all(v is None for v in params):
        p, q, g, x = 23, 11, 2, 3
    elif any(v is None for v in params):
        raise ValueError("Provide either all of (p, q, g, x) or none to use defaults")

    p = _require_int(p, "p")
    q = _require_int(q, "q")
    g = _require_int(g, "g")
    x = _require_int(x, "x")
    e1 = _require_int(e1, "e1")
    e2 = _require_int(e2, "e2")
    k = _require_int(k, "k")

    if p <= 2 or q < 3 or not is_in_subgroup(g, p, q) or g == 1:
        raise ValueError("Invalid DSA group parameters (p, q, g)")
    if not (1 <= x < q):
        raise ValueError("Secret key x must satisfy 1 <= x < q")
    if not (1 <= k < q) or gcd(k, q) != 1:
        raise ValueError("Nonce k must satisfy 1 <= k < q and gcd(k, q) == 1")
    if (e1 - e2) % q == 0:
        raise ValueError("e1 and e2 must be distinct modulo q for nonce recovery")

    y = pow(g, x, p)

    # Vulnerable signing: reuse the exact same nonce k across two distinct digests
    r1, s1 = dsa_sign_digest_with_nonce(p, q, g, x, e1, k)
    r2, s2 = dsa_sign_digest_with_nonce(p, q, g, x, e2, k)

    if r1 != r2:
        raise RuntimeError("Expected identical r components when reusing nonce k")
    if (s1 - s2) % q == 0:
        raise ValueError("Signatures have identical s mod q; cannot invert (s1 - s2)")

    sig1_valid = dsa_verify_digest(p, q, g, y, e1, (r1, s1))
    sig2_valid = dsa_verify_digest(p, q, g, y, e2, (r2, s2))

    # Algebraic nonce and secret key recovery:
    # s1 - s2 == k^-1 * (e1 - e2) (mod q) => k == (e1 - e2) * (s1 - s2)^-1 (mod q)
    # s1 * k == e1 + x * r (mod q)      => x == (s1 * k - e1) * r^-1 (mod q)
    recovered_k = ((e1 - e2) * mod_inverse((s1 - s2) % q, q)) % q
    recovered_x = ((s1 * recovered_k - e1) * mod_inverse(r1, q)) % q

    public_key_matches = pow(g, recovered_x, p) == y
    k_matches = recovered_k == k
    x_matches = recovered_x == x

    # Confirm production dsa_sign uses deterministic per-message nonces via KDF-GS
    msg1 = b"VeriVote-GS15-ballot-choice-YES"
    msg2 = b"VeriVote-GS15-ballot-choice-NO"
    det_sig1 = dsa_sign(p, q, g, x, msg1)
    det_sig2 = dsa_sign(p, q, g, x, msg2)
    # Ensure distinct nonces & signatures even on tiny q=11 by advancing msg2 suffix if needed
    suffix = 0
    while det_sig1[0] == det_sig2[0] or det_sig1 == det_sig2:
        suffix += 1
        msg2 = f"VeriVote-GS15-ballot-choice-NO-{suffix}".encode("ascii")
        det_sig2 = dsa_sign(p, q, g, x, msg2)

    det_k1 = dsa_deterministic_nonce(q, x, hash_gs(msg1), counter=0)
    det_k2 = dsa_deterministic_nonce(q, x, hash_gs(msg2), counter=0)
    det_repeat = dsa_sign(p, q, g, x, msg1)

    defense_ok = (
        dsa_verify(p, q, g, y, msg1, det_sig1)
        and dsa_verify(p, q, g, y, msg2, det_sig2)
        and det_sig1 == det_repeat
        and det_sig1 != det_sig2
        and det_sig1[0] != det_sig2[0]
        and det_k1 != det_k2
    )

    verified = bool(
        sig1_valid and sig2_valid and public_key_matches and k_matches and x_matches and defense_ok
    )

    return {
        "p": p,
        "q": q,
        "g": g,
        "y": y,
        "e1": e1,
        "e2": e2,
        "k": k,
        "x": x,
        "sig1": [r1, s1],
        "sig2": [r2, s2],
        "recovered_k": recovered_k,
        "recovered_x": recovered_x,
        "public_key_matches": public_key_matches,
        "deterministic_defense": {
            "msg1": msg1.decode("ascii"),
            "msg2": msg2.decode("ascii"),
            "sig1": list(det_sig1),
            "sig2": list(det_sig2),
            "k1": det_k1,
            "k2": det_k2,
            "distinct_signatures_and_nonces": defense_ok,
        },
        "verified": verified,
    }


if __name__ == "__main__":
    print(json.dumps(run_attack1(), indent=2, sort_keys=True))
