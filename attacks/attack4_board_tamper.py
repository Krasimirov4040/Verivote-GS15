"""Attack 4: Bulletin board tampering detection across modify, delete, and reorder modes."""

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Optional

from libgs15 import DrbgGS
from verivote.protocol import (
    archive_election,
    audit_election,
    canonical_json,
    cast_vote,
    setup_election,
    tally_election,
)


def _tamper_board(lines: list[str], mode: str, p: int) -> list[str]:
    if len(lines) < 3:
        raise ValueError("Need at least 3 ballots on board.jsonl for all tamper modes")

    tampered = list(lines)
    if mode == "modify":
        entry = json.loads(tampered[1])
        entry["a"] = (entry["a"] + 1) % p
        tampered[1] = canonical_json(entry).decode("utf-8")
    elif mode == "delete":
        del tampered[1]
    elif mode == "reorder":
        tampered[1], tampered[2] = tampered[2], tampered[1]
    else:
        raise ValueError(f"Unsupported tamper mode: {mode!r}")
    return tampered


def _run_in_workspace(root: Path) -> dict[str, Any]:
    election_dir = root / "election"
    election_dir.mkdir(parents=True, exist_ok=True)
    rng = DrbgGS(modulus_bits=128)

    setup_res = setup_election(
        election_dir,
        question="Approve VeriVote-GS15 tamper audit demonstration?",
        num_voters=5,
        mode="demo",
        election_id="attack4-tamper-demo",
        drbg=rng,
    )
    election = setup_res["election"]
    p = election["p"]

    board_path = election_dir / "board.jsonl"
    choices = [1, 0, 1, 1, 0]
    for idx, choice in enumerate(choices, start=1):
        cast_vote(
            election_dir / "election.json",
            election_dir / f"voter_V{idx}.json",
            board_path,
            choice,
            drbg=rng,
        )

    tally_election(
        election_dir / "election.json",
        election_dir / "voters.json",
        board_path,
        election_dir / "tally_key.json",
        election_dir / "authority_key.json",
        election_dir / "result.json",
        drbg=rng,
    )

    archive_election(
        election_dir / "election.json",
        election_dir / "voters.json",
        board_path,
        election_dir / "result.json",
        election_dir / "authority_key.json",
        election_dir,
        drbg=rng,
    )

    baseline_report = audit_election(
        election_dir / "election.json",
        election_dir / "voters.json",
        board_path,
        election_dir / "result.json",
        election_dir / "archive.json",
        election_dir / "archive.bin",
        election_dir / "gsaudit",
        archive_key_path=election_dir / "archive_key.json",
    )

    clean_lines = board_path.read_text(encoding="utf-8").splitlines()
    modes_result: dict[str, Any] = {}

    for mode in ("modify", "delete", "reorder"):
        mode_dir = root / f"tamper_{mode}"
        mode_dir.mkdir(parents=True, exist_ok=True)
        tampered_board = mode_dir / "board.jsonl"
        shutil.copy2(board_path, tampered_board)

        tampered_lines = _tamper_board(clean_lines, mode, p)
        tampered_board.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")

        report = audit_election(
            election_dir / "election.json",
            election_dir / "voters.json",
            tampered_board,
            election_dir / "result.json",
            election_dir / "archive.json",
            election_dir / "archive.bin",
            mode_dir / "gsaudit",
            archive_key_path=election_dir / "archive_key.json",
        )

        failed = [
            {"name": chk["name"], "cause": chk["cause"]}
            for chk in report["checks"]
            if chk["status"] == "FAIL"
        ]
        modes_result[mode] = {
            "overall": report["overall"],
            "failed_check_names": [chk["name"] for chk in failed],
            "failed_checks": failed,
        }

    verified = baseline_report["overall"] == "OK" and all(
        modes_result[m]["overall"] == "FAIL" and len(modes_result[m]["failed_checks"]) > 0
        for m in ("modify", "delete", "reorder")
    )

    return {
        "baseline_overall": baseline_report["overall"],
        "modes": modes_result,
        "verified": verified,
    }


def run_attack4(work_dir: Optional[Path] = None) -> dict[str, Any]:
    """Build a 5-voter demo election, tamper board.jsonl in 3 modes, and verify audit failure."""
    if work_dir is None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            return _run_in_workspace(Path(tmp_dir))

    target_dir = Path(work_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    return _run_in_workspace(target_dir)


if __name__ == "__main__":
    print(json.dumps(run_attack4(), indent=2, sort_keys=True))
