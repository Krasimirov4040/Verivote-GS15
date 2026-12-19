"""Attack 2: Birthday collision search on truncated HASH-GS-128 digests.

Specification Note (PDF Section 7 Typo):
The project PDF Section 7 mentions "320 bits" in prose when describing the
truncated birthday experiment, which is a typo: HASH-GS-128 produces a 128-bit
(16-byte) digest, and the cited birthday bound sqrt(2^32) = 65,536 corresponds
to a 32-bit (4-byte) truncated digest prefix.
"""

import json
import time
from typing import Any

from libgs15 import bytes_to_int, hash_gs

PDF_SECTION7_TYPO_NOTE = (
    "PDF Section 7 mentions '320 bits' in text, which is a typo: HASH-GS-128 outputs "
    "128 bits (16 bytes) and sqrt(2^32) = 65536 corresponds to 32-bit (4-byte) truncation."
)


def run_attack2(
    bits: int = 32,
    prefix: bytes = b"gs15-",
    max_attempts: int = 500000,
) -> dict[str, Any]:
    """Find a birthday collision on the leading `bits` bits of HASH-GS-128."""
    if not isinstance(bits, int) or isinstance(bits, bool) or not (1 <= bits <= 128):
        raise ValueError("bits must be an integer in [1, 128]")
    if not isinstance(prefix, (bytes, bytearray)):
        raise TypeError("prefix must be bytes or bytearray")
    if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 2:
        raise ValueError("max_attempts must be an integer >= 2")

    prefix_bytes = bytes(prefix)
    byte_aligned = bits % 8 == 0
    prefix_len_bytes = bits // 8
    shift = 128 - bits

    seen: dict[Any, tuple[bytes, bytes]] = {}
    t_start = time.perf_counter()

    for idx in range(max_attempts):
        msg = prefix_bytes + str(idx).encode("ascii")
        digest = hash_gs(msg)
        key = digest[:prefix_len_bytes] if byte_aligned else (bytes_to_int(digest) >> shift)

        if key in seen:
            prev_msg, prev_digest = seen[key]
            if prev_msg != msg:
                elapsed = time.perf_counter() - t_start
                attempts = idx + 1
                theoretical_sqrt = float(2 ** (bits / 2))
                ratio_to_sqrt = attempts / theoretical_sqrt

                if byte_aligned:
                    prefix_hex = key.hex()
                    verified = (
                        prev_msg != msg
                        and hash_gs(prev_msg)[:prefix_len_bytes] == hash_gs(msg)[:prefix_len_bytes]
                    )
                else:
                    hex_chars = (bits + 3) // 4
                    prefix_hex = f"{key:0{hex_chars}x}"
                    verified = (
                        prev_msg != msg
                        and (bytes_to_int(hash_gs(prev_msg)) >> shift)
                        == (bytes_to_int(hash_gs(msg)) >> shift)
                    )

                return {
                    "bits": bits,
                    "attempts": attempts,
                    "theoretical_sqrt": theoretical_sqrt,
                    "ratio_to_sqrt": ratio_to_sqrt,
                    "msg1": prev_msg.decode("ascii", errors="replace"),
                    "msg2": msg.decode("ascii", errors="replace"),
                    "prefix_hex": prefix_hex,
                    "digest1_hex": prev_digest.hex(),
                    "digest2_hex": digest.hex(),
                    "elapsed_seconds": elapsed,
                    "note": PDF_SECTION7_TYPO_NOTE,
                    "verified": verified,
                }

        seen[key] = (msg, digest)

    raise RuntimeError(
        f"No {bits}-bit HASH-GS-128 prefix collision found within {max_attempts} attempts"
    )


if __name__ == "__main__":
    print(json.dumps(run_attack2(), indent=2, sort_keys=True))
