# VeriVote-GS15 — Technical Deep Dive

This document is the technical reference for **VeriVote-GS15**: the pure-Python cryptographic library (`libgs15.py`), the 6-phase voting protocol and audit hardening (`verivote/protocol.py`), the four security lab attacks (`attacks/`), and the theoretical analyses from GS15 Section 8 (Tests 8a–8e).

---

## 1. Core Cryptographic Library (`libgs15.py`)

All primitives explicitly validate integer parameters against `bool` (`isinstance(val, int) and not isinstance(val, bool)`) in addition to range and subgroup checks.

### Block 1 — Base Arithmetic
- **Byte encoding**: `int_to_bytes(n, length=None)` and `bytes_to_int(data)` using big-endian representation (`0` maps to `b"\x00"` when `length` is omitted).
- **Euclidean arithmetic**: `gcd(a, b)`, iterative `extended_gcd(a, b) -> (g, u, v)` satisfying $au + bv = g \ge 0$, and `mod_inverse(a, n)`.
- **Modular exponentiation**: `mod_pow(base, exp, mod)` implemented from scratch via binary square-and-multiply (supporting negative exponents via `mod_inverse`).
- **Primality & safe primes**:
  - `miller_rabin(n, bases=None)`: Uses `_DEFAULT_MR_BASES` (first 25 primes, $2 \dots 97$) by default, or explicit bases (verified against Section 8 Test 3: `221` composite in base `2` with $2^{55} \bmod 221 = 128$, and `2047 = 23 * 89` strong pseudoprime in base `2` failing base `3`).
  - `generate_safe_prime(bits)`: Draws odd $(bits-1)$-bit candidates $q \equiv 5 \pmod 6$ (ensuring neither $q$ nor $p = 2q + 1$ is divisible by 2 or 3), pre-filters with `_SMALL_PRIMES` ($3 \dots 997$) and base-2 Miller–Rabin, then runs full `miller_rabin` on both $q$ and $p$.

### Block 2 — `AES-GS-128` & CTR Mode
Modified 10-round, 128-bit block cipher filled column-by-column into a $4 \times 4$ state matrix (`row = i % 4`, `col = i // 4`):
- **Field**: $\mathrm{GF}(2^8)$ modulo $x^8 + x^4 + x^3 + x^2 + 1$ (`_GF_POLY = 0x11D`, instead of standard AES `0x11B`). Implemented via `gf_mul`, `gf_pow`, and `gf_inv` ($a^{254}$ with $0^{-1} := 0$).
  - Section 8 Test 1 vectors: `2 * 0x80 = 0x1D`, `3 * 0x80 = 0x9D`, `2 * 0x53 = 0xA6`, `gf_inv(2) = 0x8E`.
- **S-box (`AES_SBOX`)**: $S(x) = \mathrm{rotl}_8(x^{-1}, 1) \oplus \texttt{0x5A}$ (Section 8 Test 2 vectors: `S(0) = 0x5A`, `S(1) = 0x58`, `S(2) = 0x47`).
- **Modified ShiftRows (`_shift_rows_gs`)**: Row $i$ rotates left by $(i + 1) \bmod 4 \implies (1, 2, 3, 0)$ instead of AES's $(0, 1, 2, 3)$.
- **Key Schedule (`aes_gs_key_schedule`)**: Standard 128-bit `RotWord -> SubWord -> XOR Rcon` using `AES_RCON` in $\mathrm{GF}(2^8)/\texttt{0x11D}$:
  `(0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1D, 0x3A)`.
- **Encryption & CTR**: `aes_gs_encrypt_block(key, block)` and `aes_gs_ctr(key, nonce, data)` generating keystream blocks $E_K(\text{nonce}_8 \parallel \text{ctr}_{64})$ starting at `counter = 0`.

### Block 3 — `HASH-GS-128`
- **Compression**: Matyas–Meyer–Oseas (MMO) construction over `AES-GS-128` on 16-byte blocks:
  $$H_0 = \texttt{b"GS15-Hash-128-v1"}, \qquad H_i = E_{H_{i-1}}(M_i) \oplus M_i$$
- **Padding (`_md_pad`)**: Merkle–Damgård strengthening: append `0x80`, zero bytes, and the 64-bit big-endian bit length so the total length is a multiple of 16 bytes (already aligned messages receive a full extra 16-byte padding block).
- **Output (`hash_gs`)**: 16-byte (128-bit) digest with ~50% (~64-bit) avalanche on 1-bit input flips.

### Block 4 — `KDF-GS` & `DRBG-GS`
- **`kdf_gs(seed, length)`**: MGF1-style KDF concatenating `hash_gs(seed || int_to_bytes(counter, 4))` for `counter = 0, 1, ...` and truncating to `length` bytes.
- **Blum Helpers**: `generate_blum_prime(bits)` enforces $p \equiv 3 \pmod 4$; `generate_blum_modulus(bits=256)` splits bits into distinct Blum primes $(p, q)$ and returns $(p, q, n = pq)$.
- **`DrbgGS` (Modified Blum–Blum–Shub)**:
  - **Valid state invariant**: `_is_valid_state(s, n)` enforces $1 < s < n - 1$, $s^2 \bmod n \ne 1$, and $\gcd(s, n) = 1$, preventing trivial fixed points/short cycles $\{0, 1, n - 1\}$ and non-trivial square roots of $1 \pmod n$.
  - **Seeding**: `s = bytes_to_int(hash_gs(nonce)) % n` (with deterministic 4-byte counter fallback if the invariant fails).
  - **Stepping & Reseeding**: `next_byte()` checks `bytes_since_reseed >= reseed_interval` (`RESEED_INTERVAL = 65536`), calls `reseed()` if needed (mixing `state || output_count_64 || extra_entropy`), updates `state = (state * state) % n`, and emits `state & 0xFF`.
  - **Unbiased Sampling**: `random_below(upper)` uses bitmask + rejection sampling (no modulo bias), and `random_range(low, high)` shifts into $[low, high]$.

### Block 5 — `ElGamal-GS`, `BSGS`, & Chaum–Pedersen ZKP (Bonus)
- **Domain (`elgamal_generate_params`)**: Safe prime $p = 2q + 1$; generator $g = h_{\text{cand}}^2 \bmod p$ ($g \ne 1$, $g^q \equiv 1 \pmod p$) so $g$ generates the unique prime-order-$q$ subgroup. Checked everywhere via `is_in_subgroup(val, p, q)`.
- **Exponential ElGamal**:
  - `elgamal_keygen(p, q, g, drbg)`: secret $x \in [2, q - 1]$, public $h = g^x \bmod p$.
  - `elgamal_encrypt(p, q, g, h, v, drbg, r)`: $(a, b) = (g^r \bmod p,\; g^v h^r \bmod p)$.
  - `elgamal_add(p, ciphertexts, q=q)`: component-wise product $(A, B) = (\prod a_i \bmod p, \prod b_i \bmod p)$ encrypting $T = \sum v_i$. When `q` is provided, rejects any ciphertext outside the order-$q$ subgroup.
  - `elgamal_decrypt_raw(p, x, (A, B))`: returns $c = B \cdot A^{-x} \bmod p = g^T \bmod p$.
- **Bounded Discrete Log (`bsgs`)**:
  - Computes $m = \lceil \sqrt{\text{max\_bound} + 1} \rceil$, builds a baby-step table $\{g^j \bmod p : j\}$ for $0 \le j < m$, multiplies by $g^{-m} \bmod p$ across giant steps $0 \le i \le \lfloor \text{max\_bound} / m \rfloor$, and returns $T = i \cdot m + j \le \text{max\_bound}$ (or raises `ValueError`).
  - Verified against Section 8 Test 4 ($p=23, q=11, g=2, x=3 \implies T=2$) and Test 5 (`bsgs(2, 9, 23, 10) == 5` with $m = 4$).
- **Chaum–Pedersen ZKP (`zkp_prove_decryption` / `zkp_verify_decryption`)**:
  - Proves knowledge of $x$ such that $h = g^x \bmod p$ and $B \cdot g^{-T} = A^x \bmod p$ without revealing $x$.
  - Commitment: $a_1 = g^w \bmod p$, $a_2 = A^w \bmod p$ for $w \in [1, q - 1]$.
  - Non-interactive Fiat–Shamir challenge (`_zkp_challenge`): hashes domain tag `b"GS15-CP-ZKP-v1"` followed by length-prefixed encodings of $(p, q, g, h, A, B, T, a_1, a_2)$ via `hash_gs` reduced modulo $q$.
  - Response: $z = (w + c \cdot x) \bmod q$.
  - Verifier checks subgroup membership of $(g, h, A, B, a_1, a_2)$, $0 \le z < q$, recomputes $c$, and verifies:
    $$g^z \equiv a_1 h^c \pmod p \qquad \text{and} \qquad A^z \equiv a_2 (B g^{-T})^c \pmod p.$$

### Block 6 — `Rabin-GS` (Key Encapsulation)
- **Keygen (`rabin_keygen(bits=1024)`)**: Generates Blum modulus $n = pq$ ($p \equiv q \equiv 3 \pmod 4$, requiring `bits >= 200` so $n > 2^{192}$).
- **Wrap (`rabin_encrypt_key(key, n)`)**: Prepends `RABIN_PADDING = b"\xB7" * 8` (64 bits) to the 16-byte AES key ($24 \text{ bytes} = 192 \text{ bits} < n$) and computes $c = M^2 \bmod n$.
- **Unwrap (`rabin_decrypt_key(c, p, q)`)**: Computes $m_p = c^{(p+1)/4} \bmod p$ and $m_q = c^{(q+1)/4} \bmod q$, combines $(\pm m_p, \pm m_q)$ via CRT (`rabin_roots`), and accepts iff a unique root $\le 2^{192}$ starts with `b"\xB7" * 8` when encoded as 24 bytes.

### Block 7 — `DSA-GS` (Deterministic Signatures)
- **Shared domain**: Reuses ElGamal's $(p, q, g)$. Keygen draws $x \in [2, q - 1]$, $y = g^x \bmod p$.
- **Deterministic nonce (`dsa_deterministic_nonce`)**:
  $$k = \left(\mathrm{bytes\_to\_int}(\mathrm{kdf\_gs}(x_{\text{bytes}} \parallel H(m) \parallel \text{ctr}_{32},\; \lceil |q|/8 \rceil)) \bmod (q - 1)\right) + 1$$
  with `counter` incremented if $\gcd(k, q) \ne 1$, $r = 0$, or $s = 0$.
- **Sign & Verify**: `dsa_sign` hashes with `hash_gs`, computes $e = H(m) \bmod q$, and signs `(r, s)` with $r = (g^k \bmod p) \bmod q$ and $s = k^{-1}(e + xr) \bmod q$. `dsa_verify` checks $0 < r, s < q$, subgroup membership of $(g, y)$, and $(g^{ew} y^{rw} \bmod p) \bmod q == r$ where $w = s^{-1} \bmod q$.
- **Lab-only primitive**: `dsa_sign_digest_with_nonce(p, q, g, x, e, k)` is exposed strictly for Section 8 Test 6 and Attack 1.

---

## 2. VeriVote-GS15 Protocol (`verivote/protocol.py`)

### Roles & Separation of Duties
Keys are stored in separate files so no single party holds both ballot-signing/election-authority keys and tally-decryption/archive-decryption secrets:
- **Authority** (`authority_key.json`: `x_authority`, `y_authority`): Signs `election.json`, certifies voter keys in `voters.json`, signs `result.json` and `archive.json`. Does **not** hold `x_tally` or `(p, q)` of archive.
- **Scrutineers** (`tally_key.json`: `x_tally`, `h`): Decrypt aggregated `(A, B)` to $g^T$, solve BSGS, and produce the Chaum–Pedersen ZKP.
- **Archive Custodian** (`archive_key.json`: `n`, `p`, `q`): Holds Rabin private factors to unwrap the AES-GS-CTR archive key.
- **Voters** (`voter_<id>.json`: `election`, `voter_id`, `x`, `y`): Encrypt vote $v \in \{0, 1\}$ with ElGamal-GS and sign the ballot deterministically with DSA-GS.

### Canonical JSON & Artifact Schemas
All signed payloads use `canonical_json(obj)` = UTF-8 `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

| File | Key Fields | Integrity / Authenticity Binding |
| --- | --- | --- |
| `election.json` | `choices` (`["NO","YES"]`), `g`, `h`, `id`, `mode`, `n_archive`, `p`, `q`, `question`, `y_authority`, `sig_authority` | `sig_authority` over `canonical_json` without `sig_authority` |
| `voters.json` | `election`, `voters` (`[{cert_sig, voter_id, y}]`), `sig_authority` | Each `cert_sig` signs `{election, voter_id, y}`; top `sig_authority` signs `{election, voters}` |
| `board.jsonl` | Per line: `{a, b, num, prev_hash, sig, voter}` | `sig` signs `{a, b, election, num, voter}`; `prev_hash` chains from $h_0 = H(\texttt{"BEGIN\|\|"} \parallel \text{id})$ via $h_{i+1} = H(h_i \parallel \text{canonical\_json}(\{a, b, \text{num}, \text{sig}, \text{voter}\}))$ |
| `result.json` | `A`, `B`, `T`, `counted_voters`, `election`, `exclusions`, `h_board`, `total_ballots_on_board`, `valid_ballots_counted`, `zkp` (`{a1,a2,c,z}`), `sig` | `zkp` proves $B g^{-T} = A^{x_{\text{tally}}}$; `sig` signs object without `sig` |
| `archive.bin` / `archive.json` | `archive.json`: `archive_hash`, `election`, `nonce`, `rabin_envelope`, `size`, `sig` | `archive.bin` = `aes_gs_ctr(K, nonce, canonical_json({board_raw, election, result, voters}))`; `K` wrapped via `rabin_encrypt_key(K, n_archive)` |
| `gsaudit` | `checks` (8 entries), `election`, `overall` (`"OK"`/`"FAIL"`), `summary` (`{T, total_ballots, valid_ballots}`) | Written cleanly even when corrupted artifacts cause checks to fail |

### Shared Board Evaluation (`evaluate_board`) & Hardening
Both `tally_election` and `audit_election` call `evaluate_board(election, voters_data, board_entries)`:
1. Rejects ballots with exact exclusion reasons: `"unregistered_voter"`, `"invalid_signature"`, or `"ciphertext_out_of_subgroup"`.
2. Enforces **last-valid-ballot retention**: if a voter submits multiple valid ballots, earlier ones are recorded in `exclusions` (sorted by `num`) with `"superseded_by_newer_valid_ballot"`.
3. `audit_election` runs 8 independent checks (`election_signature`, `voter_registry`, `board_hash_chain`, `ballot_validation_and_exclusions`, `homomorphic_product`, `zkp_decryption_proof`, `result_signature`, `archive_integrity`). Malformed JSON, bad hex, wrong types, out-of-subgroup elements, or wrong-key archive decryption failures are caught per check and written to `gsaudit` as `FAIL` rather than crashing with an uncaught traceback.
4. Both `verivote/protocol.py` (`generate_keys`, `setup_election`, `archive_election`, `run_simulation`) and `verivote/webui.py` reuse a single `DrbgGS` instance per workflow so 100–1000 voter runs do not regenerate Blum moduli per key/ballot.

---

## 3. Security Lab Attacks (`attacks/`)

1. **`attack1_dsa_nonce.py` (`run_attack1`)**:
   - Signs $e_1 = 7$ and $e_2 = 8$ with the same nonce $k = 5$ on Section 8 Test 6 parameters $(p=23, q=11, g=2, x=3)$ using `dsa_sign_digest_with_nonce`, yielding `(9, 9)` and `(9, 7)`.
   - Algebraically recovers $k = (e_1 - e_2)(s_1 - s_2)^{-1} \bmod q = 5$ and $x = (s_1 k - e_1) r^{-1} \bmod q = 3$, then verifies that production `dsa_sign` produces distinct nonces/signatures for distinct messages.
2. **`attack2_birthday.py` (`run_attack2`)**:
   - Searches for a collision on the leading 32 bits (4 bytes) of `hash_gs`.
   - **Specification Typo Note**: The PDF Section 7 text mentions "320 bits", which is a typo—`HASH-GS-128` outputs 128 bits total, and the cited bound $\sqrt{2^{32}} = 65{,}536$ corresponds to **32-bit** (4-byte) truncation. Finding a 32-bit collision takes ~$65{,}536$–$82{,}000$ hashes (~15–30 s in Python 3.15).
3. **`attack3_weak_drbg.py` (`run_attack3`)**:
   - Initializes a victim `DrbgGS` with a weak 20-bit `initial_state` ($2^{20} = 1{,}048{,}576$ candidates), leaks an 8-byte public nonce (e.g., an `AES-GS-CTR` nonce), and generates the victim's DSA voter keypair from the same DRBG.
   - Brute-forces the 20-bit seed in $< 0.1\text{ s}$ (~19M candidate checks/sec), replays the DRBG to predict `x_victim`, and **forges a valid signed ballot** passing `dsa_verify` (contrasted with $\approx 5.6 \times 10^{23}$ years for a full 128-bit seed space).
4. **`attack4_board_tamper.py` (`run_attack4`)**:
   - Builds a valid 5-voter demo election (`baseline_overall == "OK"`) and runs three isolated board tampers:
     - `modify` (alters `a` on line 1): breaks `board_hash_chain` at line 2, alters `ballot_validation_and_exclusions` (line 1 fails signature check), breaks `homomorphic_product`, and mismatches `archive_integrity`.
     - `delete` (removes line 1) & `reorder` (swaps lines 1 and 2): fail `board_hash_chain` (`board[1].num is 2, expected 1`), preventing valid board evaluation (`ballot_validation_and_exclusions`, `homomorphic_product`) and failing `archive_integrity`.

---

## 4. Section 8 Theoretical Analyses (Tests 8a–8e)

### (a) Why Use a Safe Prime $p = 2q + 1$ (Order-$q$ Subgroup)?
In $\mathbb{Z}_p^*$, the multiplicative group order is $p - 1$. If $p - 1$ has many small prime factors $\prod \ell_i^{e_i}$, the **Pohlig–Hellman algorithm** reduces the discrete logarithm problem modulo $p$ to solving discrete logs in each small subgroup of order $\ell_i$ (overall complexity $O(\sum e_i (\log p + \sqrt{\ell_i}))$), completely breaking ElGamal and DSA. Choosing a **safe prime** $p = 2q + 1$ with $q$ prime ensures $\mathbb{Z}_p^*$ has order $2q$, containing a unique cyclic subgroup $G_q$ of large prime order $q$ (generated by $g = h_{\text{cand}}^2 \bmod p$). Furthermore, **subgroup confinement attacks** (sending an element of order $2$ such as $p - 1$, or order $2q$) can leak 1 bit of the secret key ($x \bmod 2$); therefore VeriVote explicitly enforces `is_in_subgroup(val, p, q)` ($\text{val}^q \equiv 1 \pmod p$) on generators, public keys, ciphertexts, and ZKP commitments.

### (b) Why Outputting 8 Bits per Step of BBS Is Weaker than 1 Bit
Standard Blum–Blum–Shub ($s_{i+1} = s_i^2 \bmod n$) is provably cryptographically secure under the **Quadratic Residuosity assumption** only when outputting **1 bit** (specifically, the least significant bit, or up to $O(\log \log n)$ LSBs) per modular squaring: distinguishing the next bit from uniform reduces directly to deciding quadratic residuosity modulo $n = pq$. Outputting **8 bits** (`state & 0xFF`) per squaring exceeds the $O(\log \log n)$ security bound (for 256-bit $n$, $\log_2 \log_2 n = 8$ is already the asymptotic upper edge before constants, and for practical security only 1 bit has the tight reduction). It leaks 8× as much algebraic information about $s_{i+1} \bmod 256$ per step, weakens the reduction to factoring, and—as demonstrated in Attack 3—lets an attacker verify a guessed seed against 64 bits of state constraints using only 8 squarings rather than 64.

### (c) Why $s = k^{-1}(e + x r) \bmod q$ Makes $k$ Critical & How `DSA-GS` Fixes It
In DSA, $s \equiv k^{-1}(e + x r) \pmod q$ is a **linear equation** in the two secrets $x$ and $k$:
1. **Single-signature leak**: Knowing $k$ immediately yields $x = (s k - e) r^{-1} \bmod q$. Even leaking a few bits of $k$ across multiple signatures enables lattice (HNP) key recovery.
2. **Nonce reuse**: Signing two distinct digests $e_1 \ne e_2 \pmod q$ with the same $k$ yields identical $r = (g^k \bmod p) \bmod q$, eliminating $x r$:
   $$s_1 - s_2 \equiv k^{-1}(e_1 - e_2) \pmod q \implies k \equiv (e_1 - e_2)(s_1 - s_2)^{-1} \pmod q$$
   followed by $x \equiv (s_1 k - e_1) r^{-1} \bmod q$ (Attack 1).

**Fix (`DSA-GS`)**: `dsa_deterministic_nonce` derives $k$ deterministically from the secret key and message digest via `kdf_gs(x_bytes || H(m) || ctr32, q_len)` (analogous to RFC 6979). Identical `(x, m)` pairs produce identical signatures, distinct messages derive independent pseudorandom nonces, and RNG failure or accidental $k$ reuse becomes structurally impossible.

### (d) BSGS Complexity & Table Size for $N = 10^6$ Ballots
Baby-Step / Giant-Step solves $g^T \equiv c \pmod p$ for $0 \le T \le N$ by rewriting $T = i \cdot m + j$ with $0 \le j < m$ and $0 \le i \le \lfloor N / m \rfloor$:
- **Complexity**: Choosing $m = \lceil \sqrt{N + 1} \rceil$ balances precomputation and search to **$O(\sqrt{N})$ time** (modular multiplications + hash lookups) and **$O(\sqrt{N})$ memory**, instead of $O(N)$ brute force.
- **Concrete size for $N = 10^6$**: In `libgs15.bsgs`, $m = \lceil \sqrt{1{,}000{,}001} \rceil = \mathbf{1001}$ baby-step entries in `table`, and at most $\lfloor 10^6 / 1001 \rfloor + 1 = 1000$ giant-step iterations—requiring at most **~2,000 modular multiplications** total (sub-millisecond in Python) rather than $1{,}000{,}000$.

### (e) Expected Digests Before a $b$-Bit Collision
For a uniform $b$-bit hash output ($M = 2^b$ buckets), the birthday paradox gives:
- **Probability of no collision after $k$ hashes**: $\prod_{i=0}^{k-1} \left(1 - \frac{i}{M}\right) \approx \exp\!\left(-\frac{k(k-1)}{2M}\right)$.
- **50% collision threshold**: $k_{0.5} \approx \sqrt{2 \ln(2) \cdot 2^b} \approx 1.1774 \cdot 2^{b/2}$.
- **Expected number of digests to first collision**:
  $$\mathbb{E}[K] \approx \sqrt{\frac{\pi}{2} \cdot 2^b} \approx 1.2533 \cdot 2^{b/2} = O(2^{b/2}).$$
- **Concrete numbers**:
  - $b = 32$ (Attack 2): $2^{16} = 65{,}536$, 50% threshold $\approx 77{,}163$, expected $\approx 82{,}117$ digests.
  - $b = 128$ (`HASH-GS-128`): $O(2^{64})$ digests—within reach of large distributed clusters, which is why modern standards require $\ge 256$-bit digests ($O(2^{128})$ collision resistance).
