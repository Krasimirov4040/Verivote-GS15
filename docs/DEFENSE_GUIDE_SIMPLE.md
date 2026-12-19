# VeriVote-GS15 — 15-Minute Live Defense Guide

A practical, minute-by-minute script for presenting **VeriVote-GS15** in a 15-minute defense (`setup -> vote -> tally -> audit -> tamper -> attack`), using either the **Web Dashboard (`webui`)** or the **CLI**.

---

## Before You Start (30-Second Checklist)

1. Open a terminal in the project root and confirm Python 3.15 and clean zero-crypto-library tests:
   ```bash
   python3 --version
   python3 -m unittest tests/test_block1_arithmetic.py tests/test_block2_aes.py tests/test_block5_elgamal.py -v
   ```
2. Start the local Web UI (if demoing visually) or keep a terminal ready for CLI commands:
   ```bash
   python3 -m verivote webui --host 127.0.0.1 --port 8000
   ```
   Open `http://127.0.0.1:8000` in your browser.

---

## 15-Minute Demo Script

### Minute 0–2: Architecture & Zero-Crypto-Stdlib Rule
- **What to say**:
  - VeriVote-GS15 implements all 7 cryptographic blocks from scratch in `libgs15.py` with **zero** crypto imports (`hashlib`, `hmac`, `secrets`, `ssl`, `Crypto` are all absent).
  - Keys are separated across roles (`authority_key.json`, `tally_key.json`, `archive_key.json`, `voter_<id>.json`).
  - Two modes: `--demo` (128-bit ElGamal/DSA, 256-bit Rabin, ~3 ms keygen) and `--production` (1024-bit safe prime & Rabin, ~12–15 s keygen).

### Minute 2–5: Setup & Voting (Including Anti-Duplication & Bad Signature)
- **Option A — Web UI (`1. Election Studio`)**:
  1. Keep `demo` mode, `5` voters, click **Run Setup (Keygen + Certify)** -> creates signed `election.json`, certified `voters.json`, and genesis `board.jsonl`.
  2. Cast votes:
     - `V1` -> `YES` (1)
     - `V2` -> `YES` (1)
     - `V1` -> click **Cast Duplicate (Flip Choice)** (votes `NO`, superseding ballot #0)
     - `V3` -> check **Corrupt DSA signature** and click **Cast Ballot** (demonstrates invalid-signature rejection)
     - `V3` -> uncheck **Corrupt DSA signature** and cast `YES` (1)
- **Option B — CLI (equivalent flow in a scratch folder)**:
  ```bash
  python3 -m verivote setup --question "Approve VeriVote-GS15?" --voters 5 --out data/demo_live --demo
  python3 -m verivote vote --election data/demo_live/election.json --voter-key data/demo_live/voter_V1.json --choice YES --board data/demo_live/board.jsonl
  python3 -m verivote vote --election data/demo_live/election.json --voter-key data/demo_live/voter_V2.json --choice YES --board data/demo_live/board.jsonl
  python3 -m verivote vote --election data/demo_live/election.json --voter-key data/demo_live/voter_V1.json --choice NO  --board data/demo_live/board.jsonl
  python3 -m verivote vote --election data/demo_live/election.json --voter-key data/demo_live/voter_V3.json --choice YES --board data/demo_live/board.jsonl
  ```
- **Point out**: No individual ballot is decrypted; `V1`'s first vote remains on the append-only board, while `V1`'s last valid vote (`NO`) is the one that will count.

### Minute 5–8: Homomorphic Tally, Chaum–Pedersen ZKP, Archive & Audit
- **Web UI (`1. Election Studio`)**:
  1. Click **Tally + Chaum-Pedersen ZKP** -> shows `T = 2` (`V2` and `V3`), `Valid Counted = 3`, and the **Exclusions Log** (`superseded_by_newer_valid_ballot` for `V1` #0, `invalid_signature` for `V3` #3).
  2. Click **Archive (AES-CTR + Rabin)** -> encrypts the bundle in `archive.bin` under a 16-byte DRBG key wrapped in `rabin_envelope`.
  3. Click **Run Full Audit** -> all 8 checks in `gsaudit` turn green (`overall: "OK"`).
- **CLI**:
  ```bash
  python3 -m verivote tally --election data/demo_live/election.json --voters data/demo_live/voters.json --board data/demo_live/board.jsonl --tally-key data/demo_live/tally_key.json --authority-key data/demo_live/authority_key.json --out data/demo_live/result.json
  python3 -m verivote archive --election data/demo_live/election.json --voters data/demo_live/voters.json --board data/demo_live/board.jsonl --result data/demo_live/result.json --authority-key data/demo_live/authority_key.json --out-dir data/demo_live
  python3 -m verivote audit --election data/demo_live/election.json --voters data/demo_live/voters.json --board data/demo_live/board.jsonl --result data/demo_live/result.json --archive data/demo_live/archive.json --archive-bin data/demo_live/archive.bin --archive-key data/demo_live/archive_key.json --out data/demo_live/gsaudit
  ```

### Minute 8–10: Live Board Tampering & Audit Diagnostics
- **Web UI (`2. Hash-Chain Inspector`)**:
  1. Set `Target Line #` to `1` and click **Modify (a + 1)** -> blocks from line 2 onward turn red; click **Run Audit (gsaudit)** -> `overall: FAIL` (`board_hash_chain`, `ballot_validation_and_exclusions`, `homomorphic_product`, `archive_integrity`).
  2. Click **Restore Clean Board** and re-run **Run Audit (gsaudit)** -> returns to `OK`.
  3. Optionally click **Delete Line** or **Reorder Adjacent**, re-run Audit to show sequential `num` failure (`board[1].num is 2, expected 1`), then **Restore Clean Board**.

### Minute 10–13: Security Lab Attacks
- **Web UI (`3. Attack Playground`)** or **CLI**:
  - **Attack 1 (`python3 -m attacks.attack1_dsa_nonce`)** — Instant: shows two signatures `(9, 9)` and `(9, 7)` sharing `k = 5`, recovers `k = 5` and secret key `x = 3`, and confirms deterministic `dsa_sign` prevents reuse.
  - **Attack 3 (`python3 -m attacks.attack3_weak_drbg`)** — ~0.03 s: brute-forces a 20-bit BBS seed from an 8-byte leaked nonce, predicts the victim's DSA private key, and forges a valid signed ballot.
  - **Attack 4 (`python3 -m attacks.attack4_board_tamper`)** — < 1 s: programmatically validates `modify`, `delete`, and `reorder` failure causes.
  - *(Note on Attack 2)*: 32-bit truncated `HASH-GS-128` birthday collision takes ~20–30 s (~65k–82k hashes). Mention it or run it if time allows.

### Minute 13–15: `--demo` vs `--production` & Wrap-up
- Switch to **`4. Crypto / Code Peek`** -> click **Run Live Benchmark** (takes ~12 s for 1024-bit safe prime search) or cite `simulate`:
  - `--demo`: ~0.003 s keygen benchmark, ~190 ballots/s.
  - `--production` (1024-bit): ~12–14 s keygen (dominated by safe-prime `p = 2q + 1` search), ~17.6 ballots/s.
- If you created `data/demo_live` via CLI, clean it up afterward (`rm -rf data/demo_live`).

---

## Likely Professor Questions & Crisp Answers

1. **Why do you use a safe prime $p = 2q + 1$ and verify `is_in_subgroup` everywhere?**
   - *Answer*: A safe prime ensures $\mathbb{Z}_p^*$ has order $2q$ with a single large prime-order-$q$ subgroup, defeating **Pohlig–Hellman** factorization attacks. Checking `val^q mod p == 1` via `is_in_subgroup` also blocks **small-subgroup confinement** attacks (e.g., injecting $p - 1$ of order $2$ to leak $x \bmod 2$ or poison the homomorphic product).

2. **How can anyone verify that the scrutineer didn't lie about $T$ without learning the secret key $x_{\text{tally}}$ or individual votes?**
   - *Answer*: Each ballot stays encrypted; `tally` multiplies valid ciphertexts into $(A, B)$ and publishes a **Chaum–Pedersen non-interactive ZKP** (`zkp_prove_decryption`). Anyone can run `zkp_verify_decryption` to confirm $\log_g(h) = \log_A(B \cdot g^{-T})$ in zero knowledge, then verify $T \in [0, \text{valid\_ballots\_counted}]$.

3. **Why does `DSA-GS` derive $k$ deterministically instead of calling `DrbgGS`, and what happens if $k$ is reused?**
   - *Answer*: In DSA, $s \equiv k^{-1}(e + x r) \pmod q$ is linear in $x$ and $k$. If the same $k$ signs two digests $e_1 \ne e_2$, $r$ is identical and subtracting gives $k = (e_1 - e_2)(s_1 - s_2)^{-1} \bmod q$, which immediately exposes $x = (s_1 k - e_1) r^{-1} \bmod q$ (Attack 1). Deriving $k$ via `kdf_gs(x_bytes || H(m) || ctr32)` makes accidental reuse structurally impossible.

4. **Why is `DrbgGS` emitting 8 bits per squaring weaker than standard 1-bit BBS, and how do you mitigate it?**
   - *Answer*: Standard BBS has a tight Quadratic Residuosity proof for **1 bit** (up to $O(\log \log n)$ bits) per squaring; emitting **8 bits** leaks more algebraic information per step and accelerates seed-recovery filtering (Attack 3 checks 64 bits across just 8 squarings). We mitigate state drift/exposure in `DrbgGS` with a valid-state guard ($1 < s < n - 1$, $s^2 \not\equiv 1$, $\gcd(s, n) = 1$), a 256-bit Blum modulus, full 32-byte `os.urandom` seeding, and automatic re-seeding every $2^{16} = 65{,}536$ bytes.
