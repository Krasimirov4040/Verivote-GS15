"""Command-line interface for VeriVote-GS15 (`python3 -m verivote`)."""

import argparse
import json
import sys
from typing import Optional

from verivote.protocol import (
    ProtocolError,
    archive_election,
    audit_election,
    cast_vote,
    generate_keys,
    run_simulation,
    setup_election,
    tally_election,
)


def _add_mode_flags(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--demo",
        action="store_const",
        const="demo",
        dest="mode",
        help="Use 128-bit ElGamal/DSA and 256-bit Rabin parameters (default)",
    )
    group.add_argument(
        "--production",
        action="store_const",
        const="production",
        dest="mode",
        help="Use 1024-bit ElGamal/DSA and 1024-bit Rabin parameters",
    )
    parser.set_defaults(mode="demo")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m verivote",
        description="VeriVote-GS15 verifiable electronic voting CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_keygen = sub.add_parser("keygen", help="Generate domain parameters and election keys")
    p_keygen.add_argument("--voters", type=int, default=5, help="Number of voters (default: 5)")
    p_keygen.add_argument("--out", default="data", help="Output directory (default: data)")
    p_keygen.add_argument("--election-id", default="election-01", help="Election ID (default: election-01)")
    _add_mode_flags(p_keygen)

    # setup
    p_setup = sub.add_parser("setup", help="Create signed election.json, voters.json, and board.jsonl")
    p_setup.add_argument("--question", default="Approve VeriVote-GS15?", help="Referendum question")
    p_setup.add_argument("--voters", type=int, default=5, help="Number of voters (default: 5)")
    p_setup.add_argument("--voters-file", default=None, help="Optional JSON or newline file of voter IDs")
    p_setup.add_argument("--keys-dir", default=None, help="Optional directory containing pre-generated keys")
    p_setup.add_argument("--election-id", default="election-01", help="Election ID (default: election-01)")
    p_setup.add_argument("--out", default="data", help="Output directory (default: data)")
    _add_mode_flags(p_setup)

    # vote
    p_vote = sub.add_parser("vote", help="Cast an encrypted and signed ballot onto board.jsonl")
    p_vote.add_argument("--election", default="data/election.json", help="Path to election.json")
    p_vote.add_argument("--voter-key", required=True, help="Path to voter_<id>.json")
    p_vote.add_argument("--choice", required=True, help="Ballot choice: 0, 1, NO, or YES")
    p_vote.add_argument("--board", default="data/board.jsonl", help="Path to board.jsonl")

    # tally
    p_tally = sub.add_parser("tally", help="Compute homomorphic tally, BSGS, and Chaum-Pedersen ZKP")
    p_tally.add_argument("--election", default="data/election.json", help="Path to election.json")
    p_tally.add_argument("--voters", default="data/voters.json", help="Path to voters.json")
    p_tally.add_argument("--board", default="data/board.jsonl", help="Path to board.jsonl")
    p_tally.add_argument("--tally-key", default="data/tally_key.json", help="Path to tally_key.json")
    p_tally.add_argument("--authority-key", default="data/authority_key.json", help="Path to authority_key.json")
    p_tally.add_argument("--out", default="data/result.json", help="Output path for result.json")

    # archive
    p_archive = sub.add_parser("archive", help="Encrypt election bundle to archive.bin and sign archive.json")
    p_archive.add_argument("--election", default="data/election.json", help="Path to election.json")
    p_archive.add_argument("--voters", default="data/voters.json", help="Path to voters.json")
    p_archive.add_argument("--board", default="data/board.jsonl", help="Path to board.jsonl")
    p_archive.add_argument("--result", default="data/result.json", help="Path to result.json")
    p_archive.add_argument("--authority-key", default="data/authority_key.json", help="Path to authority_key.json")
    p_archive.add_argument("--out-dir", default="data", help="Output directory for archive.bin and archive.json")

    # audit
    p_audit = sub.add_parser("audit", help="Replay all 8 audit checks and write gsaudit")
    p_audit.add_argument("--election", default="data/election.json", help="Path to election.json")
    p_audit.add_argument("--voters", default="data/voters.json", help="Path to voters.json")
    p_audit.add_argument("--board", default="data/board.jsonl", help="Path to board.jsonl")
    p_audit.add_argument("--result", default="data/result.json", help="Path to result.json")
    p_audit.add_argument("--archive", default="data/archive.json", help="Path to archive.json")
    p_audit.add_argument("--archive-bin", default="data/archive.bin", help="Path to archive.bin")
    p_audit.add_argument("--archive-key", default=None, help="Optional path to archive_key.json")
    p_audit.add_argument("--out", default="data/gsaudit", help="Output path for gsaudit report")

    # simulate
    p_sim = sub.add_parser("simulate", help="Run full simulation with fault injection and tamper check")
    p_sim.add_argument("--voters", type=int, default=20, help="Number of voters (default: 20)")
    p_sim.add_argument("--error-rate", type=float, default=0.1, help="Fault injection rate in [0, 1] (default: 0.1)")
    p_sim.add_argument("--out-dir", default="data/sim", help="Output directory (default: data/sim)")
    p_sim.add_argument("--question", default="Approve VeriVote-GS15?", help="Referendum question")
    _add_mode_flags(p_sim)

    # webui (stub wired in Step 9)
    p_web = sub.add_parser("webui", help="Launch local VeriVote-GS15 web dashboard")
    p_web.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_web.add_argument("--workdir", default="data", help="Workspace directory (default: data)")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            res = generate_keys(
                args.out,
                num_voters=args.voters,
                mode=args.mode,
                election_id=args.election_id,
            )
            print(
                f"Generated {len(res['voters'])} voter keys and authority/tally/archive keys "
                f"({args.mode}) in {res['out_dir']}"
            )
            return 0

        if args.command == "setup":
            res = setup_election(
                args.out,
                question=args.question,
                num_voters=args.voters,
                mode=args.mode,
                election_id=args.election_id,
                keys_dir=args.keys_dir,
                voters_file=args.voters_file,
            )
            print(
                f"Setup election {res['election']['id']!r} ({res['election']['mode']}) "
                f"with {len(res['voters']['voters'])} certified voters in {res['out_dir']}"
            )
            return 0

        if args.command == "vote":
            entry = cast_vote(
                args.election,
                args.voter_key,
                args.board,
                args.choice,
            )
            print(
                f"Cast ballot #{entry['num']} for voter {entry['voter']!r} "
                f"(prev_hash={entry['prev_hash'][:16]}...)"
            )
            return 0

        if args.command == "tally":
            res = tally_election(
                args.election,
                args.voters,
                args.board,
                args.tally_key,
                args.authority_key,
                args.out,
            )
            print(
                f"Tally complete for {res['election']!r}: T={res['T']} "
                f"({res['valid_ballots_counted']}/{res['total_ballots_on_board']} ballots counted)"
            )
            return 0

        if args.command == "archive":
            res = archive_election(
                args.election,
                args.voters,
                args.board,
                args.result,
                args.authority_key,
                args.out_dir,
            )
            print(
                f"Archived {res['election']!r}: size={res['size']} bytes, "
                f"hash={res['archive_hash']}"
            )
            return 0

        if args.command == "audit":
            report = audit_election(
                args.election,
                args.voters,
                args.board,
                args.result,
                args.archive,
                args.archive_bin,
                args.out,
                archive_key_path=args.archive_key,
            )
            print(f"Audit overall={report['overall']} (written to {args.out})")
            for chk in report["checks"]:
                print(f"  [{chk['status']}] {chk['name']}: {chk['cause']}")
            return 0 if report["overall"] == "OK" else 1

        if args.command == "simulate":
            summary = run_simulation(
                args.out_dir,
                num_voters=args.voters,
                error_rate=args.error_rate,
                mode=args.mode,
                question=args.question,
            )
            tm = summary["timings"]
            print(
                f"Simulation ({summary['mode']}, voters={summary['num_voters']}): "
                f"T={summary['T']}, valid={summary['valid_ballots']}/{summary['total_ballots']}, "
                f"exclusions={summary['exclusions_count']}, audit={summary['audit_overall']}"
            )
            print(
                f"Timings (s): keygen={tm['keygen']:.4f}, setup={tm['setup']:.4f}, "
                f"vote={tm['vote']:.4f} ({tm['ballots_per_sec']:.1f} ballots/s), "
                f"tally={tm['tally']:.4f}, archive={tm['archive']:.4f}, audit={tm['audit']:.4f}"
            )
            print(
                f"Tamper self-check: detected={summary['tamper_detected']} "
                f"(failed={summary['tamper_failed_checks']})"
            )
            return 0 if summary["audit_overall"] == "OK" and summary["tamper_detected"] else 1

        if args.command == "webui":
            try:
                from verivote import webui  # type: ignore[attr-defined]
            except ImportError:
                print(
                    "Web dashboard is not yet available (wired in Step 9). "
                    f"Planned target: http://{args.host}:{args.port} (workdir={args.workdir})"
                )
                return 0
            if hasattr(webui, "run_server"):
                webui.run_server(host=args.host, port=args.port, workdir=args.workdir)
                return 0
            print("verivote.webui loaded, but run_server() is not defined.")
            return 1

    except (ProtocolError, ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 1
