# VeriVote-GS15

**VeriVote-GS15** is a verifiable, homomorphic electronic voting platform implemented from scratch in pure Python 3.15 using **zero external or built-in cryptographic libraries**.

Every primitive—from arbitrary-precision modular arithmetic and a modified AES-128 cipher to a Merkle–Damgård hash, Blum–Blum–Shub DRBG, exponential ElGamal with Baby-Step/Giant-Step tallying, Chaum–Pedersen zero-knowledge decryption proofs, Rabin key encapsulation, and deterministic DSA signatures—is implemented in `libgs15.py` and integrated into a 6-phase election protocol (`verivote/`), an interactive local web dashboard (`verivote webui`), and a 4-part security lab (`attacks/`).

---

## Zero-Crypto-Library Rule

- **Strictly forbidden across all `.py` files**: `hashlib`, `hmac`, `secrets`, `ssl`, `Crypto`, `Cryptodome`, `cryptography`, `pycryptodome`, or any external cryptographic/web libraries.
- **Allowed**: Python 3.15 non-cryptographic standard library only (`json`, `argparse`, `unittest`, `http.server`, `urllib`, `time`, `pathlib`, `os.urandom`, `math`, `shutil`, `tempfile`, `threading`, `typing`, and `random` strictly for prime candidate search / simulation fault selection).
- Built-in `pow(a, e, n)` is used for 1024-bit performance only *after* `mod_pow` (square-and-multiply from scratch) is implemented and verified against it in `tests/test_block1_arithmetic.py`.

---

## Project Structure

```text
.
├── libgs15.py                  # Core crypto library (Blocks 1–7 + Chaum-Pedersen ZKP)
├── verivote/
│   ├── __init__.py             # Public protocol exports
│   ├── __main__.py             # Entry point for `python3 -m verivote`
│   ├── protocol.py             # 6-phase protocol, canonical JSON, hardening, 8-check audit
│   ├── cli.py                  # Argparse CLI (keygen, setup, vote, tally, archive, audit, simulate, webui)
│   ├── webui.py                # Local ThreadingHTTPServer + JSON API
│   └── static/
│       └── index.html          # Self-contained 4-view web dashboard (vanilla HTML/CSS/JS)
├── attacks/
│   ├── __init__.py             # Lazy exports for run_attack1..4
│   ├── attack1_dsa_nonce.py    # Attack 1: DSA nonce reuse key recovery + deterministic defense
│   ├── attack2_birthday.py     # Attack 2: 32-bit truncated HASH-GS-128 birthday collision
│   ├── attack3_weak_drbg.py    # Attack 3: 20-bit weak-seed DrbgGS recovery + ballot forgery
│   └── attack4_board_tamper.py # Attack 4: Board tamper diagnostics (modify, delete, reorder)
├── tests/
│   ├── test_block1_arithmetic.py
│   ├── test_block2_aes.py
│   ├── test_block3_hash.py
│   ├── test_block4_drbg_kdf.py
│   ├── test_block5_elgamal.py
│   ├── test_block6_rabin.py
│   ├── test_block7_dsa.py
│   ├── test_protocol.py
│   ├── test_attacks.py
│   └── test_webui.py
├── docs/
│   ├── TECHNICAL_DEEP_DIVE.md  # Primitives, protocol schemas, attacks, Section 8 essay analyses
│   └── DEFENSE_GUIDE_SIMPLE.md # 15-minute live defense runbook & Q&A prep
├── data/                       # Runtime election workspace (ignored by git except .gitkeep)
└── GS15_projet2026.pdf         # Course project specification
```

---

## Quickstart

All commands below should be run from the repository root with **Python 3.15+**.

### 1. Run the Unit & Integration Test Suite

```bash
python3 -m unittest discover -s tests -v
```

Covers all cryptographic control vectors from PDF Section 8 (Tests 1–7), DRBG re-seeding at the 65,536-byte boundary, Chaum–Pedersen ZKP verification/tampering, end-to-end `--demo` and `--production` CLI cycles, malformed input hardening, Security Lab Attacks 1–4, and HTTP API / Web UI checks.

### 2. CLI End-to-End Election (`--demo` and `--production`)

Both modes follow the same 6-phase workflow. `--demo` (default) uses 128-bit ElGamal/DSA and 256-bit Rabin parameters for fast iteration; `--production` uses 1024-bit safe primes and 1024-bit Rabin moduli.

```bash
# 1. Generate domain parameters and separated keys (authority, tally, archive, 4 voters)
python3 -m verivote keygen --voters 4 --out data/run1 --demo

# 2. Setup signed election.json, certified voters.json, and empty board.jsonl
python3 -m verivote setup --question "Approve VeriVote-GS15?" --keys-dir data/run1 --out data/run1 --demo

# 3. Cast ballots (V1 votes YES, then supersedes with NO; V2 and V3 vote YES; V4 abstains)
python3 -m verivote vote --election data/run1/election.json --voter-key data/run1/voter_V1.json --choice YES --board data/run1/board.jsonl
python3 -m verivote vote --election data/run1/election.json --voter-key data/run1/voter_V2.json --choice 1   --board data/run1/board.jsonl
python3 -m verivote vote --election data/run1/election.json --voter-key data/run1/voter_V1.json --choice NO  --board data/run1/board.jsonl
python3 -m verivote vote --election data/run1/election.json --voter-key data/run1/voter_V3.json --choice YES --board data/run1/board.jsonl

# 4. Homomorphic tally + BSGS decryption + Chaum-Pedersen ZKP -> result.json (T = 2)
python3 -m verivote tally --election data/run1/election.json --voters data/run1/voters.json --board data/run1/board.jsonl --tally-key data/run1/tally_key.json --authority-key data/run1/authority_key.json --out data/run1/result.json

# 5. Encrypt election bundle (AES-GS-CTR + Rabin-GS envelope) -> archive.bin + archive.json
python3 -m verivote archive --election data/run1/election.json --voters data/run1/voters.json --board data/run1/board.jsonl --result data/run1/result.json --authority-key data/run1/authority_key.json --out-dir data/run1

# 6. Replay all 8 audit checks (including archive decryption via archive_key.json) -> gsaudit
python3 -m verivote audit --election data/run1/election.json --voters data/run1/voters.json --board data/run1/board.jsonl --result data/run1/result.json --archive data/run1/archive.json --archive-bin data/run1/archive.bin --archive-key data/run1/archive_key.json --out data/run1/gsaudit
```

To run the exact same pipeline with **1024-bit** security parameters, replace `--demo` with `--production` in `keygen` and `setup` (the remaining commands read `p, q, g, n_archive` directly from `election.json`).

### 3. Automated Simulation (`simulate`)

Runs `keygen -> setup -> vote -> tally -> archive -> audit` with injected faults (duplicate votes, invalid DSA signatures, and out-of-subgroup ciphertexts), verifies an isolated board tamper check, and prints per-stage timings:

```bash
python3 -m verivote simulate --voters 20 --error-rate 0.1 --out-dir data/sim --demo
```

### 4. Security Lab Attacks (Attacks 1–4)

Each attack module can be run standalone via `python3 -m`:

```bash
python3 -m attacks.attack1_dsa_nonce    # Recover k and secret key x from DSA nonce reuse
python3 -m attacks.attack2_birthday     # 32-bit truncated HASH-GS-128 collision (~65,536 tries, ~20-30s)
python3 -m attacks.attack3_weak_drbg    # Brute-force 20-bit BBS seed from 8 leaked bytes & forge ballot
python3 -m attacks.attack4_board_tamper # Modify, delete, and reorder board.jsonl & inspect gsaudit failures
```

### 5. Local Web Dashboard (`webui`)

```bash
python3 -m verivote webui --host 127.0.0.1 --port 8000
```

Opens a self-contained local dashboard (`http://127.0.0.1:8000`) with 4 interactive views:
1. **Election Studio** — Setup, cast valid/corrupted/duplicate ballots, tally with Chaum–Pedersen ZKP, archive, and audit.
2. **Hash-Chain Inspector** — Inspect linked `board.jsonl` blocks, trigger 1-click `Modify` / `Delete` / `Reorder` / `Restore`, and observe live 8-check `gsaudit` diagnostics.
3. **Attack Playground** — Execute Attacks 1–4 interactively and inspect JSON metrics.
4. **Crypto / Code Peek** — Inspect raw canonical JSON artifacts and run a live `--demo` vs `--production` keygen benchmark.

---

## Measured Performance: `--demo` vs `--production`

Measured on **Python 3.15.3** (macOS, single-threaded pure-Python crypto):

### Primitive Keygen Benchmark (`elgamal_generate_params`, `elgamal_keygen`, `rabin_keygen`, `dsa_keygen`)

| Operation | `--demo` (128-bit ElGamal/DSA, 256-bit Rabin) | `--production` (1024-bit ElGamal/DSA, 1024-bit Rabin) | Ratio (`prod / demo`) |
| --- | ---: | ---: | ---: |
| `elgamal_generate_params` (safe prime $p = 2q + 1$) | 0.0018 s | 12.1165 s | ~6,731x |
| `elgamal_keygen` | 0.0001 s | 0.0048 s | ~48x |
| `rabin_keygen` | 0.0010 s | 0.0556 s | ~56x |
| `dsa_keygen` | 0.0001 s | 0.0047 s | ~47x |
| **Total keygen benchmark** | **0.0029 s** | **12.1816 s** | **~4,200x** |

*Note*: 1024-bit safe-prime search time varies across runs depending on random candidate density (typically ~5–15 seconds).

### End-to-End Simulation Stage Timings (`run_simulation`)

| Stage | `--demo` (20 voters, 23 ballots) | `--demo` (100 voters, 105 ballots) | `--production` (5 voters, 5 ballots) |
| --- | ---: | ---: | ---: |
| `keygen` | 0.0075 s | 0.0168 s | 14.4573 s |
| `setup` | 0.0831 s | 0.3813 s | 0.3982 s |
| `vote` (throughput) | 0.1201 s (**191.5 ballots/s**) | 0.5514 s (**190.4 ballots/s**) | 0.2839 s (**17.6 ballots/s**) |
| `tally` (BSGS + ZKP) | 0.1823 s | 0.8063 s | 0.5932 s |
| `archive` (AES-CTR + Rabin) | 0.3083 s | 1.3409 s | 0.7171 s |
| `audit` (all 8 checks) | 0.4245 s | 1.8254 s | 0.9835 s |

---

## Further Reading

- [`docs/TECHNICAL_DEEP_DIVE.md`](docs/TECHNICAL_DEEP_DIVE.md) — Detailed specification of Blocks 1–7, Chaum–Pedersen ZKP, VeriVote JSON schemas & hardening, Security Lab Attacks 1–4, and Section 8 cryptographic analyses.
- [`docs/DEFENSE_GUIDE_SIMPLE.md`](docs/DEFENSE_GUIDE_SIMPLE.md) — Step-by-step 15-minute live defense script (CLI & Web UI) and expected Q&A.
