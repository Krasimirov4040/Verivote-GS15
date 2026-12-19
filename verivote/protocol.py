"""Core VeriVote-GS15 protocol implementation and security hardening."""

import json
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from libgs15 import (
    DrbgGS,
    aes_gs_ctr,
    dsa_keygen,
    dsa_sign,
    dsa_verify,
    elgamal_add,
    elgamal_decrypt_tally,
    elgamal_encrypt,
    elgamal_generate_params,
    elgamal_keygen,
    hash_gs,
    is_in_subgroup,
    miller_rabin,
    rabin_decrypt_key,
    rabin_encrypt_key,
    rabin_keygen,
    zkp_prove_decryption,
    zkp_verify_decryption,
)

MODE_PARAMS: dict[str, dict[str, int]] = {
    "demo": {"elgamal_bits": 128, "rabin_bits": 256},
    "production": {"elgamal_bits": 1024, "rabin_bits": 1024},
}

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


class ProtocolError(Exception):
    """Raised on malformed inputs, invalid cryptographic checks, or protocol violations."""


# =============================================================================
# CANONICAL SERIALIZATION & STRICT VALIDATORS
# =============================================================================

def canonical_json(obj: Any) -> bytes:
    """Serialize `obj` deterministically as compact UTF-8 JSON with sorted keys."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _require_int(val: Any, name: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool):
        raise ProtocolError(f"{name} must be an integer (not bool)")
    return val


def _require_str(val: Any, name: str, non_empty: bool = True) -> str:
    if not isinstance(val, str):
        raise ProtocolError(f"{name} must be a string")
    if non_empty and not val.strip():
        raise ProtocolError(f"{name} must be a non-empty string")
    return val


def _require_dict(val: Any, name: str) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise ProtocolError(f"{name} must be a JSON object")
    return val


def _require_sig(val: Any, name: str) -> list[int]:
    if not isinstance(val, (list, tuple)) or len(val) != 2:
        raise ProtocolError(f"{name} must be a 2-element [r, s] signature")
    r = _require_int(val[0], f"{name}[0]")
    s = _require_int(val[1], f"{name}[1]")
    return [r, s]


def _parse_hex(val: Any, name: str, expected_bytes: Optional[int] = None) -> bytes:
    if not isinstance(val, str):
        raise ProtocolError(f"{name} must be a hex string")
    if len(val) % 2 != 0 or not all(ch in _HEX_CHARS for ch in val):
        raise ProtocolError(f"{name} contains invalid hexadecimal characters")
    raw = bytes.fromhex(val)
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise ProtocolError(
            f"{name} must decode to {expected_bytes} bytes, got {len(raw)}"
        )
    return raw


def _validate_mode(mode: Any) -> str:
    _require_str(mode, "mode")
    if mode not in MODE_PARAMS:
        raise ProtocolError(
            f"Unsupported mode {mode!r}; expected one of {tuple(MODE_PARAMS.keys())}"
        )
    return mode


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _read_text(path: str | Path, label: str) -> str:
    p = Path(path)
    try:
        return p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ProtocolError(f"Failed to read {label} ({p}): {exc}") from exc


def _read_bytes(path: str | Path, label: str) -> bytes:
    p = Path(path)
    try:
        return p.read_bytes()
    except OSError as exc:
        raise ProtocolError(f"Failed to read {label} ({p}): {exc}") from exc


def _load_json(path: str | Path, label: str) -> dict[str, Any]:
    text = _read_text(path, label)
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"Malformed JSON in {label} ({path}): {exc}") from exc
    return _require_dict(obj, label)


def _voter_sort_key(voter_id: str) -> tuple[int, Any]:
    """Sort voter IDs naturally (e.g. V1, V2, ..., V10) when numerically suffixed."""
    idx = len(voter_id)
    while idx > 0 and voter_id[idx - 1].isdigit():
        idx -= 1
    if 0 < idx < len(voter_id):
        return (0, (voter_id[:idx], int(voter_id[idx:])))
    return (1, voter_id)


def _validate_election_obj(election: dict[str, Any], verify_sig: bool = True) -> None:
    _require_dict(election, "election")
    required = (
        "choices",
        "g",
        "h",
        "id",
        "mode",
        "n_archive",
        "p",
        "q",
        "question",
        "sig_authority",
        "y_authority",
    )
    for key in required:
        if key not in election:
            raise ProtocolError(f"election.json missing required key {key!r}")

    _require_str(election["id"], "election.id")
    _require_str(election["question"], "election.question")
    _validate_mode(election["mode"])
    choices = election["choices"]
    if choices != ["NO", "YES"]:
        raise ProtocolError("election.choices must be ['NO', 'YES']")

    p = _require_int(election["p"], "election.p")
    q = _require_int(election["q"], "election.q")
    g = _require_int(election["g"], "election.g")
    h = _require_int(election["h"], "election.h")
    n_archive = _require_int(election["n_archive"], "election.n_archive")
    y_auth = _require_int(election["y_authority"], "election.y_authority")
    sig_auth = _require_sig(election["sig_authority"], "election.sig_authority")

    if p <= 4 or q < 3 or p != 2 * q + 1:
        raise ProtocolError("Invalid safe prime relation p = 2*q + 1")
    if not miller_rabin(q) or not miller_rabin(p):
        raise ProtocolError("Election p and q must be prime")
    if not is_in_subgroup(g, p, q) or g == 1:
        raise ProtocolError("Election generator g is not in order-q subgroup")
    if not is_in_subgroup(h, p, q) or h == 1:
        raise ProtocolError("Election tally public key h is not in order-q subgroup")
    if not is_in_subgroup(y_auth, p, q) or y_auth == 1:
        raise ProtocolError("Authority public key y_authority is not in order-q subgroup")
    if n_archive <= (1 << 192):
        raise ProtocolError("Archive Rabin modulus n_archive must be > 2^192")

    if verify_sig:
        unsigned = {k: v for k, v in election.items() if k != "sig_authority"}
        if not dsa_verify(p, q, g, y_auth, canonical_json(unsigned), tuple(sig_auth)):
            raise ProtocolError("Invalid election.json authority signature")


def _validate_voters_obj(
    voters_data: dict[str, Any],
    election: dict[str, Any],
    verify_sigs: bool = True,
) -> dict[str, int]:
    _require_dict(voters_data, "voters")
    for key in ("election", "sig_authority", "voters"):
        if key not in voters_data:
            raise ProtocolError(f"voters.json missing required key {key!r}")

    election_id = _require_str(election["id"], "election.id")
    if voters_data["election"] != election_id:
        raise ProtocolError("voters.json election id does not match election.json")

    p = _require_int(election["p"], "election.p")
    q = _require_int(election["q"], "election.q")
    g = _require_int(election["g"], "election.g")
    y_auth = _require_int(election["y_authority"], "election.y_authority")
    top_sig = _require_sig(voters_data["sig_authority"], "voters.sig_authority")

    voters_list = voters_data["voters"]
    if not isinstance(voters_list, list):
        raise ProtocolError("voters.voters must be a list")

    voter_map: dict[str, int] = {}
    for idx, entry in enumerate(voters_list):
        _require_dict(entry, f"voters.voters[{idx}]")
        for key in ("cert_sig", "voter_id", "y"):
            if key not in entry:
                raise ProtocolError(f"voters.voters[{idx}] missing key {key!r}")
        vid = _require_str(entry["voter_id"], f"voters.voters[{idx}].voter_id")
        if vid in voter_map:
            raise ProtocolError(f"Duplicate voter_id {vid!r} in voters.json")
        y_val = _require_int(entry["y"], f"voters.voters[{idx}].y")
        cert_sig = _require_sig(entry["cert_sig"], f"voters.voters[{idx}].cert_sig")

        if not is_in_subgroup(y_val, p, q) or y_val == 1:
            raise ProtocolError(f"Voter {vid!r} public key y is not in order-q subgroup")

        if verify_sigs:
            cert_msg = canonical_json({"election": election_id, "voter_id": vid, "y": y_val})
            if not dsa_verify(p, q, g, y_auth, cert_msg, tuple(cert_sig)):
                raise ProtocolError(f"Invalid certificate signature for voter {vid!r}")

        voter_map[vid] = y_val

    if verify_sigs:
        top_msg = canonical_json({"election": election_id, "voters": voters_list})
        if not dsa_verify(p, q, g, y_auth, top_msg, tuple(top_sig)):
            raise ProtocolError("Invalid top-level voters.json authority signature")

    return voter_map


# =============================================================================
# BOARD HASHING & SHARED EVALUATION
# =============================================================================

def board_genesis_hash(election_id: str) -> str:
    """Compute the genesis hash h_0 = H('BEGIN||' || election_id) as lowercase hex."""
    if not isinstance(election_id, str):
        raise ProtocolError("election_id must be a string")
    return hash_gs(b"BEGIN||" + election_id.encode("utf-8")).hex()


def compute_board_hash(prev_hash_hex: str, entry: dict[str, Any]) -> str:
    """Compute running board hash h_{i+1} from previous hex hash and ballot entry."""
    _require_dict(entry, "board entry")
    for key in ("a", "b", "num", "sig", "voter"):
        if key not in entry:
            raise ProtocolError(f"board entry missing required key {key!r}")

    prev_bytes = _parse_hex(prev_hash_hex, "prev_hash", expected_bytes=16)
    num = _require_int(entry["num"], "entry.num")
    a = _require_int(entry["a"], "entry.a")
    b = _require_int(entry["b"], "entry.b")
    voter = _require_str(entry["voter"], "entry.voter")
    sig = _require_sig(entry["sig"], "entry.sig")

    payload = canonical_json(
        {"a": a, "b": b, "num": num, "sig": sig, "voter": voter}
    )
    return hash_gs(prev_bytes + payload).hex()


def _parse_board_entry_raw(entry: Any, idx: int) -> dict[str, Any]:
    _require_dict(entry, f"board[{idx}]")
    for key in ("a", "b", "num", "prev_hash", "sig", "voter"):
        if key not in entry:
            raise ProtocolError(f"board[{idx}] missing required key {key!r}")

    num = _require_int(entry["num"], f"board[{idx}].num")
    if num != idx:
        raise ProtocolError(f"board[{idx}].num is {num}, expected {idx}")

    voter = _require_str(entry["voter"], f"board[{idx}].voter")
    a = _require_int(entry["a"], f"board[{idx}].a")
    b = _require_int(entry["b"], f"board[{idx}].b")
    _parse_hex(entry["prev_hash"], f"board[{idx}].prev_hash", expected_bytes=16)
    sig = _require_sig(entry["sig"], f"board[{idx}].sig")

    return {
        "a": a,
        "b": b,
        "num": num,
        "prev_hash": entry["prev_hash"],
        "sig": sig,
        "voter": voter,
    }


def _read_and_verify_board(
    board_text: str,
    election_id: str,
) -> tuple[list[dict[str, Any]], str]:
    """Parse board.jsonl text and verify its sequential hash chain."""
    h_cur = board_genesis_hash(election_id)
    if board_text == "":
        return [], h_cur

    lines = board_text.splitlines()
    entries: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if not line.strip():
            raise ProtocolError(f"board.jsonl line {idx} is blank")
        try:
            raw_obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ProtocolError(f"Malformed JSON on board.jsonl line {idx}: {exc}") from exc

        entry = _parse_board_entry_raw(raw_obj, idx)
        if entry["prev_hash"] != h_cur:
            raise ProtocolError(
                f"Hash chain break at board.jsonl line {idx}: "
                f"expected prev_hash={h_cur}, got {entry['prev_hash']}"
            )
        h_cur = compute_board_hash(h_cur, entry)
        entries.append(entry)

    return entries, h_cur


def evaluate_board(
    election: dict[str, Any],
    voters_data: dict[str, Any],
    board_entries: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate ballots, enforce last-valid-ballot anti-duplication, and return deterministic tally inputs."""
    _require_dict(election, "election")
    _require_dict(voters_data, "voters_data")
    if not isinstance(board_entries, list):
        raise ProtocolError("board_entries must be a list")

    election_id = _require_str(election.get("id"), "election.id")
    p = _require_int(election.get("p"), "election.p")
    q = _require_int(election.get("q"), "election.q")
    g = _require_int(election.get("g"), "election.g")

    voters_list = voters_data.get("voters")
    if not isinstance(voters_list, list):
        raise ProtocolError("voters_data.voters must be a list")

    voter_map: dict[str, int] = {}
    for idx, v in enumerate(voters_list):
        _require_dict(v, f"voters_data.voters[{idx}]")
        vid = _require_str(v.get("voter_id"), f"voters_data.voters[{idx}].voter_id")
        y_val = _require_int(v.get("y"), f"voters_data.voters[{idx}].y")
        voter_map[vid] = y_val

    retained_by_voter: dict[str, dict[str, Any]] = {}
    exclusions: list[dict[str, Any]] = []

    for idx, raw_entry in enumerate(board_entries):
        _require_dict(raw_entry, f"board_entries[{idx}]")
        for key in ("a", "b", "num", "sig", "voter"):
            if key not in raw_entry:
                raise ProtocolError(f"board_entries[{idx}] missing key {key!r}")

        num = _require_int(raw_entry["num"], f"board_entries[{idx}].num")
        voter = _require_str(raw_entry["voter"], f"board_entries[{idx}].voter", non_empty=False)
        a = _require_int(raw_entry["a"], f"board_entries[{idx}].a")
        b = _require_int(raw_entry["b"], f"board_entries[{idx}].b")
        sig = _require_sig(raw_entry["sig"], f"board_entries[{idx}].sig")

        if voter not in voter_map:
            exclusions.append(
                {"num": num, "reason": "unregistered_voter", "voter": voter}
            )
            continue

        ballot_msg = canonical_json(
            {"a": a, "b": b, "election": election_id, "num": num, "voter": voter}
        )
        if not dsa_verify(p, q, g, voter_map[voter], ballot_msg, tuple(sig)):
            exclusions.append(
                {"num": num, "reason": "invalid_signature", "voter": voter}
            )
            continue

        if not (is_in_subgroup(a, p, q) and is_in_subgroup(b, p, q)):
            exclusions.append(
                {"num": num, "reason": "ciphertext_out_of_subgroup", "voter": voter}
            )
            continue

        if voter in retained_by_voter:
            prev_entry = retained_by_voter[voter]
            exclusions.append(
                {
                    "num": prev_entry["num"],
                    "reason": "superseded_by_newer_valid_ballot",
                    "voter": voter,
                }
            )
        retained_by_voter[voter] = raw_entry

    counted_voters = sorted(retained_by_voter.keys())
    retained_entries = [retained_by_voter[v] for v in counted_voters]
    retained_ciphertexts = [(entry["a"], entry["b"]) for entry in retained_entries]
    exclusions.sort(key=lambda item: item["num"])

    return {
        "counted_voters": counted_voters,
        "exclusions": exclusions,
        "retained_by_voter": retained_by_voter,
        "retained_ciphertexts": retained_ciphertexts,
        "retained_entries": retained_entries,
        "total_ballots_on_board": len(board_entries),
        "valid_ballots_counted": len(retained_entries),
    }


# =============================================================================
# PHASE 1: KEYGEN & SETUP
# =============================================================================

def generate_keys(
    out_dir: str | Path,
    num_voters: int = 5,
    mode: str = "demo",
    drbg: Optional[DrbgGS] = None,
    election_id: str = "election-01",
    voter_ids: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Generate domain parameters, authority/tally/archive keys, and voter keys using one DrbgGS."""
    mode = _validate_mode(mode)
    _require_str(election_id, "election_id")
    num_voters = _require_int(num_voters, "num_voters")
    if num_voters < 1 and not voter_ids:
        raise ProtocolError("num_voters must be at least 1")

    if voter_ids is not None:
        if not isinstance(voter_ids, list) or not voter_ids:
            raise ProtocolError("voter_ids must be a non-empty list")
        cleaned_ids: list[str] = []
        seen: set[str] = set()
        for vid in voter_ids:
            s = _require_str(vid, "voter_id")
            if s in seen:
                raise ProtocolError(f"Duplicate voter_id {s!r}")
            seen.add(s)
            cleaned_ids.append(s)
    else:
        cleaned_ids = [f"V{i}" for i in range(1, num_voters + 1)]

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    params = MODE_PARAMS[mode]
    rng = drbg if drbg is not None else DrbgGS()

    p, q, g = elgamal_generate_params(params["elgamal_bits"], drbg=rng)
    x_authority, y_authority = dsa_keygen(p, q, g, drbg=rng)
    x_tally, h = elgamal_keygen(p, q, g, drbg=rng)
    n_arch, p_arch, q_arch = rabin_keygen(params["rabin_bits"])

    domain_params = {"g": g, "mode": mode, "p": p, "q": q}
    authority_key = {"x_authority": x_authority, "y_authority": y_authority}
    tally_key = {"h": h, "x_tally": x_tally}
    archive_key = {"n": n_arch, "p": p_arch, "q": q_arch}

    _write_json(out_path / "domain_params.json", domain_params)
    _write_json(out_path / "authority_key.json", authority_key)
    _write_json(out_path / "tally_key.json", tally_key)
    _write_json(out_path / "archive_key.json", archive_key)

    voters: list[dict[str, Any]] = []
    for vid in cleaned_ids:
        x_v, y_v = dsa_keygen(p, q, g, drbg=rng)
        voter_obj = {"election": election_id, "voter_id": vid, "x": x_v, "y": y_v}
        _write_json(out_path / f"voter_{vid}.json", voter_obj)
        voters.append(voter_obj)

    return {
        "archive_key": archive_key,
        "authority_key": authority_key,
        "domain_params": domain_params,
        "out_dir": str(out_path),
        "tally_key": tally_key,
        "voters": voters,
    }


def _load_voter_ids_file(voters_file: str | Path) -> list[str]:
    text = _read_text(voters_file, "voters_file")
    stripped = text.strip()
    if not stripped:
        raise ProtocolError("voters_file is empty")
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ProtocolError(f"Malformed JSON in voters_file: {exc}") from exc
        if isinstance(data, dict):
            data = data.get("voters")
        if not isinstance(data, list) or not data:
            raise ProtocolError("voters_file JSON must be a non-empty list of voter IDs")
        ids: list[str] = []
        for item in data:
            if isinstance(item, dict) and "voter_id" in item:
                ids.append(_require_str(item["voter_id"], "voter_id"))
            else:
                ids.append(_require_str(item, "voter_id"))
        return ids

    ids = [line.strip() for line in stripped.splitlines() if line.strip()]
    if not ids:
        raise ProtocolError("voters_file contains no voter IDs")
    return ids


def setup_election(
    out_dir: str | Path,
    question: str,
    num_voters: int = 5,
    mode: str = "demo",
    election_id: str = "election-01",
    keys_dir: Optional[str | Path] = None,
    drbg: Optional[DrbgGS] = None,
    voters_file: Optional[str | Path] = None,
) -> dict[str, Any]:
    """Create signed election.json, certified voters.json, and empty board.jsonl."""
    _require_str(question, "question")
    _require_str(election_id, "election_id")
    mode = _validate_mode(mode)

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    rng = drbg if drbg is not None else DrbgGS()

    voter_ids = _load_voter_ids_file(voters_file) if voters_file is not None else None

    if keys_dir is not None:
        kdir = Path(keys_dir)
        authority_key = _load_json(kdir / "authority_key.json", "authority_key.json")
        tally_key = _load_json(kdir / "tally_key.json", "tally_key.json")
        archive_key = _load_json(kdir / "archive_key.json", "archive_key.json")

        if (kdir / "domain_params.json").exists():
            dp = _load_json(kdir / "domain_params.json", "domain_params.json")
            p = _require_int(dp.get("p"), "domain_params.p")
            q = _require_int(dp.get("q"), "domain_params.q")
            g = _require_int(dp.get("g"), "domain_params.g")
            if "mode" in dp:
                mode = _validate_mode(dp["mode"])
        elif (kdir / "election.json").exists():
            el = _load_json(kdir / "election.json", "election.json")
            p = _require_int(el.get("p"), "election.p")
            q = _require_int(el.get("q"), "election.q")
            g = _require_int(el.get("g"), "election.g")
            if "mode" in el:
                mode = _validate_mode(el["mode"])
        else:
            params = MODE_PARAMS[mode]
            p, q, g = elgamal_generate_params(params["elgamal_bits"], drbg=rng)

        x_authority = _require_int(authority_key.get("x_authority"), "x_authority")
        y_authority = _require_int(authority_key.get("y_authority"), "y_authority")
        x_tally = _require_int(tally_key.get("x_tally"), "x_tally")
        h = _require_int(tally_key.get("h"), "h")
        n_archive = _require_int(archive_key.get("n"), "archive_key.n")
        p_arch = _require_int(archive_key.get("p"), "archive_key.p")
        q_arch = _require_int(archive_key.get("q"), "archive_key.q")

        if p <= 4 or q < 3 or p != 2 * q + 1 or not miller_rabin(q) or not miller_rabin(p):
            raise ProtocolError("Invalid ElGamal domain parameters")
        if not is_in_subgroup(g, p, q) or g == 1:
            raise ProtocolError("Invalid generator g in domain parameters")
        if not (1 <= x_authority < q) or pow(g, x_authority, p) != y_authority:
            raise ProtocolError("authority_key.json does not match domain parameters")
        if not (1 <= x_tally < q) or pow(g, x_tally, p) != h:
            raise ProtocolError("tally_key.json does not match domain parameters")
        if p_arch * q_arch != n_archive or n_archive <= (1 << 192):
            raise ProtocolError("Invalid archive_key.json")

        voter_files = sorted(
            kdir.glob("voter_*.json"),
            key=lambda fp: _voter_sort_key(fp.stem[len("voter_"):]),
        )
        if not voter_files:
            raise ProtocolError(f"No voter_*.json files found in {kdir}")

        voter_records: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for vf in voter_files:
            vobj = _load_json(vf, vf.name)
            vid = _require_str(vobj.get("voter_id"), f"{vf.name}.voter_id")
            if vid in seen_ids:
                raise ProtocolError(f"Duplicate voter_id {vid!r} in {kdir}")
            seen_ids.add(vid)
            x_v = _require_int(vobj.get("x"), f"{vf.name}.x")
            y_v = _require_int(vobj.get("y"), f"{vf.name}.y")
            if not (1 <= x_v < q) or pow(g, x_v, p) != y_v or not is_in_subgroup(y_v, p, q) or y_v == 1:
                raise ProtocolError(f"Voter key {vf.name} does not match domain parameters")
            voter_records.append(vobj)
    else:
        generated = generate_keys(
            out_path,
            num_voters=num_voters,
            mode=mode,
            drbg=rng,
            election_id=election_id,
            voter_ids=voter_ids,
        )
        dp = generated["domain_params"]
        p, q, g = dp["p"], dp["q"], dp["g"]
        x_authority = generated["authority_key"]["x_authority"]
        y_authority = generated["authority_key"]["y_authority"]
        h = generated["tally_key"]["h"]
        n_archive = generated["archive_key"]["n"]
        voter_records = generated["voters"]

    election_unsigned: dict[str, Any] = {
        "choices": ["NO", "YES"],
        "g": g,
        "h": h,
        "id": election_id,
        "mode": mode,
        "n_archive": n_archive,
        "p": p,
        "q": q,
        "question": question,
        "y_authority": y_authority,
    }
    r_el, s_el = dsa_sign(p, q, g, x_authority, canonical_json(election_unsigned))
    election_obj = {**election_unsigned, "sig_authority": [r_el, s_el]}

    voters_list: list[dict[str, Any]] = []
    for vrec in voter_records:
        vid = vrec["voter_id"]
        y_v = vrec["y"]
        cert_msg = canonical_json({"election": election_id, "voter_id": vid, "y": y_v})
        cr, cs = dsa_sign(p, q, g, x_authority, cert_msg)
        voters_list.append({"cert_sig": [cr, cs], "voter_id": vid, "y": y_v})

    top_msg = canonical_json({"election": election_id, "voters": voters_list})
    vr, vs = dsa_sign(p, q, g, x_authority, top_msg)
    voters_obj = {
        "election": election_id,
        "sig_authority": [vr, vs],
        "voters": voters_list,
    }

    _write_json(out_path / "election.json", election_obj)
    _write_json(out_path / "voters.json", voters_obj)
    (out_path / "board.jsonl").write_text("", encoding="utf-8")

    return {
        "election": election_obj,
        "out_dir": str(out_path),
        "voters": voters_obj,
    }


# =============================================================================
# PHASE 2: VOTE CASTING
# =============================================================================

def _parse_choice(choice: Any) -> int:
    if isinstance(choice, bool):
        raise ProtocolError("choice must be 0, 1, 'NO', or 'YES' (not bool)")
    if isinstance(choice, int):
        if choice in (0, 1):
            return choice
        raise ProtocolError(f"choice integer must be 0 or 1, got {choice}")
    if isinstance(choice, str):
        norm = choice.strip().upper()
        if norm in ("0", "NO"):
            return 0
        if norm in ("1", "YES"):
            return 1
        raise ProtocolError(f"Unsupported choice {choice!r}; expected 0, 1, NO, or YES")
    raise ProtocolError("choice must be 0, 1, 'NO', or 'YES'")


def cast_vote(
    election_path: str | Path,
    voter_key_path: str | Path,
    board_path: str | Path,
    choice: Any,
    drbg: Optional[DrbgGS] = None,
) -> dict[str, Any]:
    """Encrypt and sign a ballot, chaining its prev_hash onto board.jsonl."""
    v = _parse_choice(choice)
    election = _load_json(election_path, "election.json")
    _validate_election_obj(election, verify_sig=True)

    voter_key = _load_json(voter_key_path, "voter_key.json")
    voter_id = _require_str(voter_key.get("voter_id"), "voter_key.voter_id")
    x_voter = _require_int(voter_key.get("x"), "voter_key.x")

    p = election["p"]
    q = election["q"]
    g = election["g"]
    h = election["h"]
    election_id = election["id"]

    if not (1 <= x_voter < q):
        raise ProtocolError("voter_key.x out of range [1, q - 1]")
    if "y" in voter_key:
        y_voter = _require_int(voter_key["y"], "voter_key.y")
        if pow(g, x_voter, p) != y_voter:
            raise ProtocolError("voter_key.x does not match voter_key.y")

    bpath = Path(board_path)
    bpath.parent.mkdir(parents=True, exist_ok=True)
    if bpath.exists():
        board_text = _read_text(bpath, "board.jsonl")
        if board_text == "":
            num = 0
            prev_hash = board_genesis_hash(election_id)
        else:
            lines = board_text.splitlines()
            last_idx = len(lines) - 1
            last_line = lines[last_idx]
            if not last_line.strip():
                raise ProtocolError(f"board.jsonl line {last_idx} is blank")
            try:
                last_raw = json.loads(last_line)
            except json.JSONDecodeError as exc:
                raise ProtocolError(
                    f"Malformed JSON on board.jsonl line {last_idx}: {exc}"
                ) from exc
            last_entry = _parse_board_entry_raw(last_raw, last_idx)
            num = len(lines)
            prev_hash = compute_board_hash(last_entry["prev_hash"], last_entry)
    else:
        num = 0
        prev_hash = board_genesis_hash(election_id)

    rng = drbg if drbg is not None else DrbgGS()
    a, b = elgamal_encrypt(p, q, g, h, v, drbg=rng)
    ballot_msg = canonical_json(
        {"a": a, "b": b, "election": election_id, "num": num, "voter": voter_id}
    )
    r, s = dsa_sign(p, q, g, x_voter, ballot_msg)
    entry = {
        "a": a,
        "b": b,
        "num": num,
        "prev_hash": prev_hash,
        "sig": [r, s],
        "voter": voter_id,
    }

    with bpath.open("a", encoding="utf-8") as fh:
        fh.write(canonical_json(entry).decode("utf-8") + "\n")

    return entry


# =============================================================================
# PHASE 3: HOMOMORPHIC TALLY & ZKP
# =============================================================================

def tally_election(
    election_path: str | Path,
    voters_path: str | Path,
    board_path: str | Path,
    tally_key_path: str | Path,
    authority_key_path: str | Path,
    out_path: str | Path,
    drbg: Optional[DrbgGS] = None,
) -> dict[str, Any]:
    """Compute homomorphic tally, solve BSGS, prove ZKP, and write signed result.json."""
    election = _load_json(election_path, "election.json")
    _validate_election_obj(election, verify_sig=True)

    voters_data = _load_json(voters_path, "voters.json")
    _validate_voters_obj(voters_data, election, verify_sigs=True)

    tally_key = _load_json(tally_key_path, "tally_key.json")
    x_tally = _require_int(tally_key.get("x_tally"), "tally_key.x_tally")
    h_key = _require_int(tally_key.get("h"), "tally_key.h")

    authority_key = _load_json(authority_key_path, "authority_key.json")
    x_authority = _require_int(authority_key.get("x_authority"), "authority_key.x_authority")
    y_authority_key = _require_int(authority_key.get("y_authority"), "authority_key.y_authority")

    p = election["p"]
    q = election["q"]
    g = election["g"]
    h = election["h"]
    election_id = election["id"]

    if h_key != h or not (1 <= x_tally < q) or pow(g, x_tally, p) != h:
        raise ProtocolError("tally_key.json does not match election public key h")
    if (
        y_authority_key != election["y_authority"]
        or not (1 <= x_authority < q)
        or pow(g, x_authority, p) != election["y_authority"]
    ):
        raise ProtocolError("authority_key.json does not match election y_authority")

    board_text = _read_text(board_path, "board.jsonl")
    board_entries, h_board = _read_and_verify_board(board_text, election_id)

    eval_res = evaluate_board(election, voters_data, board_entries)
    A, B = elgamal_add(p, eval_res["retained_ciphertexts"], q=q)
    T = elgamal_decrypt_tally(
        p,
        q,
        g,
        x_tally,
        (A, B),
        max_bound=eval_res["valid_ballots_counted"],
    )

    rng = drbg if drbg is not None else DrbgGS()
    zkp = zkp_prove_decryption(p, q, g, x_tally, h, A, B, T, drbg=rng)

    result_unsigned: dict[str, Any] = {
        "A": A,
        "B": B,
        "T": T,
        "counted_voters": eval_res["counted_voters"],
        "election": election_id,
        "exclusions": eval_res["exclusions"],
        "h_board": h_board,
        "total_ballots_on_board": eval_res["total_ballots_on_board"],
        "valid_ballots_counted": eval_res["valid_ballots_counted"],
        "zkp": zkp,
    }
    sr, ss = dsa_sign(p, q, g, x_authority, canonical_json(result_unsigned))
    result_obj = {**result_unsigned, "sig": [sr, ss]}

    _write_json(Path(out_path), result_obj)
    return result_obj


# =============================================================================
# PHASE 4: ENCRYPTED ARCHIVE (AES-GS-CTR + RABIN-GS)
# =============================================================================

def archive_election(
    election_path: str | Path,
    voters_path: str | Path,
    board_path: str | Path,
    result_path: str | Path,
    authority_key_path: str | Path,
    out_dir: str | Path,
    drbg: Optional[DrbgGS] = None,
) -> dict[str, Any]:
    """Encrypt election artifacts to archive.bin and write signed archive.json."""
    election = _load_json(election_path, "election.json")
    _validate_election_obj(election, verify_sig=True)

    voters_data = _load_json(voters_path, "voters.json")
    _validate_voters_obj(voters_data, election, verify_sigs=True)

    board_raw = _read_text(board_path, "board.jsonl")
    result_obj = _load_json(result_path, "result.json")
    if result_obj.get("election") != election["id"]:
        raise ProtocolError("result.json election id does not match election.json")

    authority_key = _load_json(authority_key_path, "authority_key.json")
    x_authority = _require_int(authority_key.get("x_authority"), "authority_key.x_authority")
    y_authority_key = _require_int(authority_key.get("y_authority"), "authority_key.y_authority")

    p = election["p"]
    q = election["q"]
    g = election["g"]
    if (
        y_authority_key != election["y_authority"]
        or not (1 <= x_authority < q)
        or pow(g, x_authority, p) != election["y_authority"]
    ):
        raise ProtocolError("authority_key.json does not match election y_authority")

    bundle = {
        "board_raw": board_raw,
        "election": election,
        "result": result_obj,
        "voters": voters_data,
    }
    payload_bytes = canonical_json(bundle)

    rng = drbg if drbg is not None else DrbgGS()
    sym_key = rng.next_bytes(16)
    nonce = rng.next_bytes(8)

    archive_bin_bytes = aes_gs_ctr(sym_key, nonce, payload_bytes)
    rabin_envelope = rabin_encrypt_key(sym_key, election["n_archive"])
    archive_hash = hash_gs(archive_bin_bytes).hex()

    archive_unsigned: dict[str, Any] = {
        "archive_hash": archive_hash,
        "election": election["id"],
        "nonce": nonce.hex(),
        "rabin_envelope": rabin_envelope,
        "size": len(archive_bin_bytes),
    }
    ar, asig = dsa_sign(p, q, g, x_authority, canonical_json(archive_unsigned))
    archive_obj = {**archive_unsigned, "sig": [ar, asig]}

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    (out_path / "archive.bin").write_bytes(archive_bin_bytes)
    _write_json(out_path / "archive.json", archive_obj)
    return archive_obj


# =============================================================================
# PHASE 5: UNIVERSAL AUDIT (RESILIENT PER-CHECK VERDICT RECORDING)
# =============================================================================

def _parse_json_bytes(raw: bytes, label: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtocolError(f"Invalid UTF-8 in {label}: {exc}") from exc
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"Malformed JSON in {label}: {exc}") from exc
    return _require_dict(obj, label)


def audit_election(
    election_path: str | Path,
    voters_path: str | Path,
    board_path: str | Path,
    result_path: str | Path,
    archive_path: str | Path,
    archive_bin_path: str | Path,
    out_path: str | Path,
    archive_key_path: Optional[str | Path] = None,
) -> dict[str, Any]:
    """Replay all 8 audit checks, catching corrupt content per-check and writing gsaudit."""
    # Truly missing or unreadable file paths fail immediately at the OS boundary.
    election_raw = _read_bytes(election_path, "election.json")
    voters_raw = _read_bytes(voters_path, "voters.json")
    board_raw_bytes = _read_bytes(board_path, "board.jsonl")
    result_raw = _read_bytes(result_path, "result.json")
    archive_raw = _read_bytes(archive_path, "archive.json")
    archive_bin_bytes = _read_bytes(archive_bin_path, "archive.bin")
    archive_key_raw = (
        _read_bytes(archive_key_path, "archive_key.json")
        if archive_key_path is not None
        else None
    )

    checks: list[dict[str, str]] = []

    def record(name: str, ok: bool, cause: str) -> None:
        checks.append({"cause": "ok" if ok else cause, "name": name, "status": "OK" if ok else "FAIL"})

    election_obj: Optional[dict[str, Any]] = None
    election_params_ok = False
    election_id: Optional[str] = None
    p = q = g = h = y_auth = n_archive = 0

    # Pre-parse election JSON softly so downstream checks can still inspect what they can.
    try:
        election_obj = _parse_json_bytes(election_raw, "election.json")
    except ProtocolError:
        election_obj = None

    # 1. election_signature
    try:
        if election_obj is None:
            election_obj = _parse_json_bytes(election_raw, "election.json")
        _validate_election_obj(election_obj, verify_sig=True)
        p = election_obj["p"]
        q = election_obj["q"]
        g = election_obj["g"]
        h = election_obj["h"]
        y_auth = election_obj["y_authority"]
        n_archive = election_obj["n_archive"]
        election_id = election_obj["id"]
        election_params_ok = True
        record("election_signature", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        # Even if sig_authority failed, try extracting structural params for downstream checks
        if isinstance(election_obj, dict):
            try:
                _validate_election_obj(election_obj, verify_sig=False)
                p = election_obj["p"]
                q = election_obj["q"]
                g = election_obj["g"]
                h = election_obj["h"]
                y_auth = election_obj["y_authority"]
                n_archive = election_obj["n_archive"]
                election_id = election_obj["id"]
                election_params_ok = True
            except (ProtocolError, ValueError, TypeError):
                if isinstance(election_obj.get("id"), str) and election_obj["id"].strip():
                    election_id = election_obj["id"]
        record("election_signature", False, str(exc))

    # 2. voter_registry
    voters_obj: Optional[dict[str, Any]] = None
    try:
        voters_obj = _parse_json_bytes(voters_raw, "voters.json")
        if not election_params_ok or election_obj is None:
            raise ProtocolError("cannot verify voter registry without valid election parameters")
        _validate_voters_obj(voters_obj, election_obj, verify_sigs=True)
        record("voter_registry", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        record("voter_registry", False, str(exc))

    # Parse result.json softly for checks 3-8
    result_obj: Optional[dict[str, Any]] = None
    result_parse_err: Optional[str] = None
    try:
        result_obj = _parse_json_bytes(result_raw, "result.json")
    except ProtocolError as exc:
        result_parse_err = str(exc)

    # 3. board_hash_chain
    board_text: Optional[str] = None
    board_entries: Optional[list[dict[str, Any]]] = None
    computed_h_board: Optional[str] = None
    try:
        try:
            board_text = board_raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError(f"Invalid UTF-8 in board.jsonl: {exc}") from exc
        if election_id is None:
            raise ProtocolError("cannot verify board hash chain without valid election id")
        board_entries, computed_h_board = _read_and_verify_board(board_text, election_id)
        if result_obj is None:
            raise ProtocolError(result_parse_err or "invalid result.json")
        if "h_board" not in result_obj:
            raise ProtocolError("result.json missing 'h_board'")
        _parse_hex(result_obj["h_board"], "result.h_board", expected_bytes=16)
        if computed_h_board != result_obj["h_board"]:
            raise ProtocolError(
                f"Final board hash {computed_h_board} does not match result.h_board={result_obj['h_board']}"
            )
        record("board_hash_chain", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        # Still try parsing entries independently if hash chain broke so check 4/5 can report accurately
        if board_text is not None and board_entries is None:
            try:
                parsed: list[dict[str, Any]] = []
                for idx, line in enumerate(board_text.splitlines()):
                    if not line.strip():
                        raise ProtocolError(f"board.jsonl line {idx} is blank")
                    raw_line = json.loads(line)
                    parsed.append(_parse_board_entry_raw(raw_line, idx))
                board_entries = parsed
            except (ProtocolError, ValueError, TypeError, json.JSONDecodeError):
                board_entries = None
        record("board_hash_chain", False, str(exc))

    # 4. ballot_validation_and_exclusions
    eval_res: Optional[dict[str, Any]] = None
    try:
        if not election_params_ok or election_obj is None:
            raise ProtocolError("cannot evaluate ballots without valid election parameters")
        if voters_obj is None:
            raise ProtocolError("cannot evaluate ballots without valid voters.json")
        if board_entries is None:
            raise ProtocolError("cannot evaluate ballots due to malformed board.jsonl")
        if result_obj is None:
            raise ProtocolError(result_parse_err or "invalid result.json")

        eval_res = evaluate_board(election_obj, voters_obj, board_entries)
        for key in ("exclusions", "counted_voters", "valid_ballots_counted", "total_ballots_on_board"):
            if key not in result_obj:
                raise ProtocolError(f"result.json missing required key {key!r}")

        valid_cnt = _require_int(result_obj["valid_ballots_counted"], "result.valid_ballots_counted")
        total_cnt = _require_int(result_obj["total_ballots_on_board"], "result.total_ballots_on_board")

        if eval_res["exclusions"] != result_obj["exclusions"]:
            raise ProtocolError("result.exclusions does not match recomputed exclusions")
        if eval_res["counted_voters"] != result_obj["counted_voters"]:
            raise ProtocolError("result.counted_voters does not match recomputed counted_voters")
        if eval_res["valid_ballots_counted"] != valid_cnt:
            raise ProtocolError("result.valid_ballots_counted does not match recomputed count")
        if eval_res["total_ballots_on_board"] != total_cnt:
            raise ProtocolError("result.total_ballots_on_board does not match board line count")
        record("ballot_validation_and_exclusions", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        record("ballot_validation_and_exclusions", False, str(exc))

    # 5. homomorphic_product
    try:
        if not election_params_ok:
            raise ProtocolError("cannot verify homomorphic product without valid election parameters")
        if eval_res is None:
            raise ProtocolError("cannot verify homomorphic product without valid ballot evaluation")
        if result_obj is None:
            raise ProtocolError(result_parse_err or "invalid result.json")

        res_A = _require_int(result_obj.get("A"), "result.A")
        res_B = _require_int(result_obj.get("B"), "result.B")
        expected_A, expected_B = elgamal_add(p, eval_res["retained_ciphertexts"], q=q)
        if (expected_A, expected_B) != (res_A, res_B):
            raise ProtocolError("result (A, B) does not match homomorphic product of retained ballots")
        record("homomorphic_product", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        record("homomorphic_product", False, str(exc))

    # 6. zkp_decryption_proof
    try:
        if not election_params_ok:
            raise ProtocolError("cannot verify ZKP without valid election parameters")
        if result_obj is None:
            raise ProtocolError(result_parse_err or "invalid result.json")

        res_A = _require_int(result_obj.get("A"), "result.A")
        res_B = _require_int(result_obj.get("B"), "result.B")
        res_T = _require_int(result_obj.get("T"), "result.T")
        res_valid = _require_int(result_obj.get("valid_ballots_counted"), "result.valid_ballots_counted")
        if not (0 <= res_T <= res_valid):
            raise ProtocolError(f"T={res_T} out of valid range [0, {res_valid}]")
        if eval_res is not None and res_T > eval_res["valid_ballots_counted"]:
            raise ProtocolError(f"T={res_T} exceeds recomputed valid ballots {eval_res['valid_ballots_counted']}")
        if "zkp" not in result_obj or not zkp_verify_decryption(p, q, g, h, res_A, res_B, res_T, result_obj["zkp"]):
            raise ProtocolError("Chaum-Pedersen ZKP decryption proof failed verification")
        record("zkp_decryption_proof", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        record("zkp_decryption_proof", False, str(exc))

    # 7. result_signature
    try:
        if not election_params_ok or election_id is None:
            raise ProtocolError("cannot verify result signature without valid election parameters")
        if result_obj is None:
            raise ProtocolError(result_parse_err or "invalid result.json")
        if result_obj.get("election") != election_id:
            raise ProtocolError("result.json election id does not match election.json")
        if "sig" not in result_obj:
            raise ProtocolError("result.json missing 'sig'")
        sig_res = _require_sig(result_obj["sig"], "result.sig")
        result_unsigned = {k: v for k, v in result_obj.items() if k != "sig"}
        if not dsa_verify(p, q, g, y_auth, canonical_json(result_unsigned), tuple(sig_res)):
            raise ProtocolError("Invalid result.json authority signature")
        record("result_signature", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        record("result_signature", False, str(exc))

    # 8. archive_integrity
    try:
        archive_obj = _parse_json_bytes(archive_raw, "archive.json")
        for key in ("archive_hash", "election", "nonce", "rabin_envelope", "sig", "size"):
            if key not in archive_obj:
                raise ProtocolError(f"archive.json missing required key {key!r}")

        arch_election = _require_str(archive_obj["election"], "archive.election")
        if election_id is not None and arch_election != election_id:
            raise ProtocolError("archive.json election id does not match election.json")

        expected_hash_bytes = _parse_hex(archive_obj["archive_hash"], "archive.archive_hash", expected_bytes=16)
        nonce_bytes = _parse_hex(archive_obj["nonce"], "archive.nonce", expected_bytes=8)
        rabin_env = _require_int(archive_obj["rabin_envelope"], "archive.rabin_envelope")
        arch_size = _require_int(archive_obj["size"], "archive.size")
        arch_sig = _require_sig(archive_obj["sig"], "archive.sig")

        if arch_size < 0:
            raise ProtocolError("archive.size must be non-negative")
        if not election_params_ok:
            raise ProtocolError("cannot verify archive signature without valid election parameters")

        archive_unsigned = {k: v for k, v in archive_obj.items() if k != "sig"}
        if not dsa_verify(p, q, g, y_auth, canonical_json(archive_unsigned), tuple(arch_sig)):
            raise ProtocolError("Invalid archive.json authority signature")

        if len(archive_bin_bytes) != arch_size:
            raise ProtocolError(
                f"archive.bin length {len(archive_bin_bytes)} != archive.size {arch_size}"
            )
        actual_hash = hash_gs(archive_bin_bytes)
        if actual_hash != expected_hash_bytes:
            raise ProtocolError("archive.bin HASH-GS-128 digest does not match archive.archive_hash")

        if archive_key_raw is not None:
            akey = _parse_json_bytes(archive_key_raw, "archive_key.json")
            n_key = _require_int(akey.get("n"), "archive_key.n")
            p_arch = _require_int(akey.get("p"), "archive_key.p")
            q_arch = _require_int(akey.get("q"), "archive_key.q")
            if p_arch * q_arch != n_key or n_key != n_archive:
                raise ProtocolError("archive_key.json modulus does not match election n_archive")

            sym_key = rabin_decrypt_key(rabin_env, p_arch, q_arch)
            decrypted = aes_gs_ctr(sym_key, nonce_bytes, archive_bin_bytes)
            bundle = _parse_json_bytes(decrypted, "decrypted archive payload")
            for bkey in ("board_raw", "election", "result", "voters"):
                if bkey not in bundle:
                    raise ProtocolError(f"decrypted archive missing key {bkey!r}")

            if election_obj is None or bundle["election"] != election_obj:
                raise ProtocolError("Archived election.json does not match live election.json")
            if voters_obj is None or bundle["voters"] != voters_obj:
                raise ProtocolError("Archived voters.json does not match live voters.json")
            if board_text is None or bundle["board_raw"] != board_text:
                raise ProtocolError("Archived board.jsonl does not match live board.jsonl")
            if result_obj is None or bundle["result"] != result_obj:
                raise ProtocolError("Archived result.json does not match live result.json")

        record("archive_integrity", True, "ok")
    except (ProtocolError, ValueError, TypeError) as exc:
        record("archive_integrity", False, str(exc))

    overall = "OK" if all(c["status"] == "OK" for c in checks) else "FAIL"

    summary_T: Optional[int] = None
    summary_total: Optional[int] = None
    summary_valid: Optional[int] = None
    if isinstance(result_obj, dict):
        t_val = result_obj.get("T")
        if isinstance(t_val, int) and not isinstance(t_val, bool):
            summary_T = t_val
        tot_val = result_obj.get("total_ballots_on_board")
        if isinstance(tot_val, int) and not isinstance(tot_val, bool):
            summary_total = tot_val
        val_cnt = result_obj.get("valid_ballots_counted")
        if isinstance(val_cnt, int) and not isinstance(val_cnt, bool):
            summary_valid = val_cnt

    if summary_total is None and board_entries is not None:
        summary_total = len(board_entries)
    if summary_valid is None and eval_res is not None:
        summary_valid = eval_res["valid_ballots_counted"]

    report = {
        "checks": checks,
        "election": election_id or "unknown",
        "overall": overall,
        "summary": {
            "T": summary_T,
            "total_ballots": summary_total,
            "valid_ballots": summary_valid,
        },
    }
    _write_json(Path(out_path), report)
    return report


# =============================================================================
# PHASE 6: END-TO-END SIMULATION & TAMPER SELF-TEST
# =============================================================================

def run_simulation(
    out_dir: str | Path,
    num_voters: int = 20,
    error_rate: float = 0.1,
    mode: str = "demo",
    question: str = "Approve VeriVote-GS15?",
) -> dict[str, Any]:
    """Run a full election simulation with injected faults and isolated tamper detection."""
    mode = _validate_mode(mode)
    _require_str(question, "question")
    num_voters = _require_int(num_voters, "num_voters")
    if num_voters < 1:
        raise ProtocolError("num_voters must be at least 1")
    if isinstance(error_rate, bool) or not isinstance(error_rate, (int, float)) or not (0.0 <= float(error_rate) <= 1.0):
        raise ProtocolError("error_rate must be a float in [0.0, 1.0]")

    sim_dir = Path(out_dir)
    sim_dir.mkdir(parents=True, exist_ok=True)
    rng = DrbgGS()

    # Stage 1: Keygen
    t0 = time.perf_counter()
    keygen_res = generate_keys(sim_dir, num_voters=num_voters, mode=mode, drbg=rng)
    t_keygen = time.perf_counter() - t0

    # Stage 2: Setup (using pre-generated keys in sim_dir)
    t1 = time.perf_counter()
    setup_res = setup_election(
        sim_dir,
        question=question,
        num_voters=num_voters,
        mode=mode,
        keys_dir=sim_dir,
        drbg=rng,
    )
    t_setup = time.perf_counter() - t1

    election = setup_res["election"]
    p = election["p"]
    q = election["q"]
    g = election["g"]
    h = election["h"]
    election_id = election["id"]
    voter_records = keygen_res["voters"]

    # Stage 3: Voting + Fault Injection (all properly hash-chained)
    board_path = sim_dir / "board.jsonl"
    t2 = time.perf_counter()
    h_cur = board_genesis_hash(election_id)
    num = 0
    ballots_lines: list[str] = []
    initial_choices: dict[str, int] = {}

    def append_ballot(voter_id: str, a: int, b: int, sig: list[int]) -> None:
        nonlocal h_cur, num
        entry = {
            "a": a,
            "b": b,
            "num": num,
            "prev_hash": h_cur,
            "sig": sig,
            "voter": voter_id,
        }
        h_cur = compute_board_hash(h_cur, entry)
        ballots_lines.append(canonical_json(entry).decode("utf-8") + "\n")
        num += 1

    # Cast one valid ballot per voter
    for vrec in voter_records:
        vid = vrec["voter_id"]
        x_v = vrec["x"]
        choice = rng.random_below(2)
        initial_choices[vid] = choice
        a, b = elgamal_encrypt(p, q, g, h, choice, drbg=rng)
        msg = canonical_json({"a": a, "b": b, "election": election_id, "num": num, "voter": vid})
        r, s = dsa_sign(p, q, g, x_v, msg)
        append_ballot(vid, a, b, [r, s])

    # Inject duplicate votes, invalid signatures, and out-of-subgroup ciphertexts
    injected_counts = {"duplicate": 0, "invalid_signature": 0, "out_of_subgroup": 0}
    if float(error_rate) > 0.0:
        n_errors = max(3, int(round(num_voters * float(error_rate))))
        fault_kinds = ("duplicate", "invalid_signature", "out_of_subgroup")
        for idx in range(n_errors):
            vrec = voter_records[idx % num_voters]
            vid = vrec["voter_id"]
            x_v = vrec["x"]
            kind = fault_kinds[idx % 3]

            if kind == "duplicate":
                new_choice = 1 - initial_choices[vid]
                a, b = elgamal_encrypt(p, q, g, h, new_choice, drbg=rng)
                msg = canonical_json({"a": a, "b": b, "election": election_id, "num": num, "voter": vid})
                r, s = dsa_sign(p, q, g, x_v, msg)
                append_ballot(vid, a, b, [r, s])
                injected_counts["duplicate"] += 1
            elif kind == "invalid_signature":
                a, b = elgamal_encrypt(p, q, g, h, 1, drbg=rng)
                msg = canonical_json({"a": a, "b": b, "election": election_id, "num": num, "voter": vid})
                r, s = dsa_sign(p, q, g, x_v, msg)
                bad_s = 1 if s != 1 else 2
                append_ballot(vid, a, b, [r, bad_s])
                injected_counts["invalid_signature"] += 1
            else:
                # p - 1 is in [1, p - 1] and (p - 1)^q == p - 1 != 1 (mod p) for odd prime q
                _, b = elgamal_encrypt(p, q, g, h, 1, drbg=rng)
                bad_a = p - 1
                msg = canonical_json({"a": bad_a, "b": b, "election": election_id, "num": num, "voter": vid})
                r, s = dsa_sign(p, q, g, x_v, msg)
                append_ballot(vid, bad_a, b, [r, s])
                injected_counts["out_of_subgroup"] += 1

    board_path.write_text("".join(ballots_lines), encoding="utf-8")
    t_vote = time.perf_counter() - t2
    ballots_per_sec = num / t_vote if t_vote > 0 else float(num)

    # Stage 4: Tally
    t3 = time.perf_counter()
    result_obj = tally_election(
        sim_dir / "election.json",
        sim_dir / "voters.json",
        board_path,
        sim_dir / "tally_key.json",
        sim_dir / "authority_key.json",
        sim_dir / "result.json",
        drbg=rng,
    )
    t_tally = time.perf_counter() - t3

    # Stage 5: Archive
    t4 = time.perf_counter()
    archive_election(
        sim_dir / "election.json",
        sim_dir / "voters.json",
        board_path,
        sim_dir / "result.json",
        sim_dir / "authority_key.json",
        sim_dir,
        drbg=rng,
    )
    t_archive = time.perf_counter() - t4

    # Stage 6: Audit (untampered clean artifacts)
    t5 = time.perf_counter()
    audit_report = audit_election(
        sim_dir / "election.json",
        sim_dir / "voters.json",
        board_path,
        sim_dir / "result.json",
        sim_dir / "archive.json",
        sim_dir / "archive.bin",
        sim_dir / "gsaudit",
        archive_key_path=sim_dir / "archive_key.json",
    )
    t_audit = time.perf_counter() - t5

    # Tamper detection verification on an isolated copy of board.jsonl
    tamper_detected = False
    tamper_failed_checks: list[str] = []
    with tempfile.TemporaryDirectory() as tmp_tamper:
        tdir = Path(tmp_tamper)
        tampered_board = tdir / "board.jsonl"
        shutil.copy2(board_path, tampered_board)
        t_lines = tampered_board.read_text(encoding="utf-8").splitlines()
        if t_lines:
            first_obj = json.loads(t_lines[0])
            first_obj["a"] = (first_obj["a"] + 1) % p
            t_lines[0] = canonical_json(first_obj).decode("utf-8")
            tampered_board.write_text("\n".join(t_lines) + "\n", encoding="utf-8")

        tamper_audit = audit_election(
            sim_dir / "election.json",
            sim_dir / "voters.json",
            tampered_board,
            sim_dir / "result.json",
            sim_dir / "archive.json",
            sim_dir / "archive.bin",
            tdir / "gsaudit",
            archive_key_path=sim_dir / "archive_key.json",
        )
        tamper_detected = tamper_audit["overall"] == "FAIL"
        tamper_failed_checks = [
            c["name"] for c in tamper_audit["checks"] if c["status"] == "FAIL"
        ]

    return {
        "T": result_obj["T"],
        "audit_overall": audit_report["overall"],
        "exclusions_count": len(result_obj["exclusions"]),
        "injected_errors": injected_counts,
        "mode": mode,
        "num_voters": num_voters,
        "out_dir": str(sim_dir),
        "tamper_detected": tamper_detected,
        "tamper_failed_checks": tamper_failed_checks,
        "timings": {
            "archive": t_archive,
            "audit": t_audit,
            "ballots_per_sec": ballots_per_sec,
            "keygen": t_keygen,
            "setup": t_setup,
            "tally": t_tally,
            "vote": t_vote,
        },
        "total_ballots": result_obj["total_ballots_on_board"],
        "valid_ballots": result_obj["valid_ballots_counted"],
    }
