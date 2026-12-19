"""Local HTTP web dashboard and JSON API for VeriVote-GS15."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import threading
import time
from typing import Any, Optional
from urllib.parse import urlsplit

from attacks import run_attack1, run_attack2, run_attack3, run_attack4
from libgs15 import (
    DrbgGS,
    dsa_keygen,
    dsa_sign,
    dsa_verify,
    elgamal_encrypt,
    elgamal_generate_params,
    elgamal_keygen,
    is_in_subgroup,
    rabin_keygen,
)
from verivote.protocol import (
    MODE_PARAMS,
    ProtocolError,
    _parse_choice,
    archive_election,
    audit_election,
    board_genesis_hash,
    canonical_json,
    cast_vote,
    compute_board_hash,
    generate_keys,
    setup_election,
    tally_election,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML_PATH = STATIC_DIR / "index.html"
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MiB safety cap for JSON API bodies
CLEAN_BACKUP_NAME = ".board.clean.bak"


class ApiError(Exception):
    """HTTP API error carrying a status code and clean diagnostic message."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _read_json_optional(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {"_error": str(exc)}


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


class DashboardState:
    """Thread-safe state manager backed by a VeriVote workspace directory."""

    def __init__(self, workdir: Optional[Path] = None) -> None:
        self.workdir = (
            Path(workdir) if workdir is not None else Path.cwd() / "data" / "webui"
        ).resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.timings: dict[str, Any] = {}

    @property
    def backup_path(self) -> Path:
        return self.workdir / CLEAN_BACKUP_NAME

    def _clear_stale_artifacts_unlocked(self, include_keys: bool = False) -> None:
        targets = [
            "result.json",
            "archive.json",
            "archive.bin",
            "gsaudit",
            CLEAN_BACKUP_NAME,
        ]
        if include_keys:
            targets.extend(
                [
                    "election.json",
                    "voters.json",
                    "board.jsonl",
                    "domain_params.json",
                    "authority_key.json",
                    "tally_key.json",
                    "archive_key.json",
                ]
            )
            for vf in self.workdir.glob("voter_*.json"):
                if vf.is_file():
                    vf.unlink()

        for name in targets:
            fp = self.workdir / name
            if fp.exists() and fp.is_file():
                fp.unlink()

    def _inspect_board_unlocked(
        self,
        election: Any,
        voters: Any,
    ) -> dict[str, Any]:
        board_path = self.workdir / "board.jsonl"
        election_id = (
            election.get("id")
            if isinstance(election, dict) and isinstance(election.get("id"), str)
            else None
        )
        genesis_hash = board_genesis_hash(election_id) if election_id else None

        if not board_path.exists():
            return {
                "entries": [],
                "raw_lines": [],
                "genesis_hash": genesis_hash,
                "h_board": genesis_hash,
                "chain_valid": True,
            }

        try:
            raw_text = board_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return {
                "entries": [],
                "raw_lines": [],
                "genesis_hash": genesis_hash,
                "h_board": None,
                "chain_valid": False,
                "error": str(exc),
            }

        if raw_text == "":
            return {
                "entries": [],
                "raw_lines": [],
                "genesis_hash": genesis_hash,
                "h_board": genesis_hash,
                "chain_valid": True,
            }

        voter_map: dict[str, int] = {}
        if isinstance(voters, dict) and isinstance(voters.get("voters"), list):
            for v in voters["voters"]:
                if isinstance(v, dict) and isinstance(v.get("voter_id"), str) and _is_int(v.get("y")):
                    voter_map[v["voter_id"]] = v["y"]

        has_crypto_params = (
            isinstance(election, dict)
            and election_id is not None
            and _is_int(election.get("p"))
            and _is_int(election.get("q"))
            and _is_int(election.get("g"))
        )
        p = election["p"] if has_crypto_params else 0
        q = election["q"] if has_crypto_params else 0
        g = election["g"] if has_crypto_params else 0

        raw_lines = raw_text.splitlines()
        entries: list[dict[str, Any]] = []
        h_cur = genesis_hash
        chain_valid = True

        for idx, line in enumerate(raw_lines):
            if not line.strip():
                chain_valid = False
                entries.append(
                    {
                        "index": idx,
                        "raw": line,
                        "parse_error": "Blank line in board.jsonl",
                        "chain_ok": False,
                    }
                )
                h_cur = None
                continue

            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                chain_valid = False
                entries.append(
                    {
                        "index": idx,
                        "raw": line,
                        "parse_error": f"Malformed JSON: {exc}",
                        "chain_ok": False,
                    }
                )
                h_cur = None
                continue

            if not isinstance(obj, dict):
                chain_valid = False
                entries.append(
                    {
                        "index": idx,
                        "raw": line,
                        "parse_error": "Board line is not a JSON object",
                        "chain_ok": False,
                    }
                )
                h_cur = None
                continue

            item = dict(obj)
            item["index"] = idx
            expected_prev = h_cur
            num_ok = _is_int(obj.get("num")) and obj.get("num") == idx
            prev_matches = expected_prev is not None and obj.get("prev_hash") == expected_prev

            computed_next: Optional[str] = None
            try:
                computed_next = compute_board_hash(str(obj.get("prev_hash", "")), obj)
            except (ProtocolError, ValueError, TypeError):
                computed_next = None

            line_chain_ok = bool(num_ok and prev_matches and computed_next is not None)
            if not line_chain_ok:
                chain_valid = False

            sig_valid: Optional[bool] = None
            subgroup_ok: Optional[bool] = None
            voter_registered: Optional[bool] = None
            if has_crypto_params:
                vid = obj.get("voter")
                voter_registered = isinstance(vid, str) and vid in voter_map
                if (
                    voter_registered
                    and _is_int(obj.get("a"))
                    and _is_int(obj.get("b"))
                    and _is_int(obj.get("num"))
                    and isinstance(obj.get("sig"), list)
                    and len(obj["sig"]) == 2
                    and _is_int(obj["sig"][0])
                    and _is_int(obj["sig"][1])
                ):
                    msg = canonical_json(
                        {
                            "a": obj["a"],
                            "b": obj["b"],
                            "election": election_id,
                            "num": obj["num"],
                            "voter": vid,
                        }
                    )
                    sig_valid = dsa_verify(
                        p, q, g, voter_map[vid], msg, (obj["sig"][0], obj["sig"][1])
                    )
                    subgroup_ok = is_in_subgroup(obj["a"], p, q) and is_in_subgroup(obj["b"], p, q)
                else:
                    sig_valid = False
                    subgroup_ok = (
                        is_in_subgroup(obj.get("a"), p, q)
                        and is_in_subgroup(obj.get("b"), p, q)
                        if _is_int(obj.get("a")) and _is_int(obj.get("b"))
                        else False
                    )

            item["expected_prev_hash"] = expected_prev
            item["computed_hash"] = computed_next
            item["chain_ok"] = line_chain_ok
            item["voter_registered"] = voter_registered
            item["sig_valid"] = sig_valid
            item["subgroup_ok"] = subgroup_ok
            entries.append(item)

            h_cur = computed_next if line_chain_ok else None

        return {
            "entries": entries,
            "raw_lines": raw_lines,
            "genesis_hash": genesis_hash,
            "h_board": h_cur if chain_valid else None,
            "chain_valid": chain_valid,
        }

    def _build_state_unlocked(self) -> dict[str, Any]:
        election = _read_json_optional(self.workdir / "election.json")
        voters = _read_json_optional(self.workdir / "voters.json")
        result = _read_json_optional(self.workdir / "result.json")
        archive = _read_json_optional(self.workdir / "archive.json")
        audit = _read_json_optional(self.workdir / "gsaudit")
        board = self._inspect_board_unlocked(election, voters)
        has_clean_backup = self.backup_path.exists()

        return {
            "election": election,
            "voters": voters,
            "board": board,
            "result": result,
            "archive": archive,
            "audit": audit,
            "timings": dict(self.timings),
            "tampered": has_clean_backup,
            "has_clean_backup": has_clean_backup,
            "workdir": str(self.workdir),
        }

    def get_state(self) -> dict[str, Any]:
        with self.lock:
            return self._build_state_unlocked()

    def setup(self, payload: dict[str, Any]) -> dict[str, Any]:
        question = payload.get("question", "Approve VeriVote-GS15?")
        num_voters = payload.get("num_voters", 5)
        mode = payload.get("mode", "demo")
        election_id = payload.get("election_id", "election-01")

        if not isinstance(question, str) or not question.strip():
            raise ApiError(400, "question must be a non-empty string")
        if not _is_int(num_voters) or num_voters < 1 or num_voters > 2000:
            raise ApiError(400, "num_voters must be an integer between 1 and 2000")
        if not isinstance(mode, str) or mode not in MODE_PARAMS:
            raise ApiError(400, f"mode must be one of {tuple(MODE_PARAMS.keys())}")
        if not isinstance(election_id, str) or not election_id.strip():
            raise ApiError(400, "election_id must be a non-empty string")

        with self.lock:
            self._clear_stale_artifacts_unlocked(include_keys=True)
            self.timings = {}
            t0 = time.perf_counter()
            rng = DrbgGS()
            generate_keys(
                self.workdir,
                num_voters=num_voters,
                mode=mode,
                drbg=rng,
                election_id=election_id.strip(),
            )
            setup_election(
                self.workdir,
                question=question.strip(),
                num_voters=num_voters,
                mode=mode,
                election_id=election_id.strip(),
                keys_dir=self.workdir,
                drbg=rng,
            )
            self.timings["setup"] = round(time.perf_counter() - t0, 6)
            return self._build_state_unlocked()

    def vote(self, payload: dict[str, Any]) -> dict[str, Any]:
        voter_id = payload.get("voter_id")
        choice = payload.get("choice")
        tamper_sig = payload.get("tamper_sig", False)

        if not isinstance(voter_id, str) or not voter_id.strip():
            raise ApiError(400, "voter_id must be a non-empty string")
        if choice is None:
            raise ApiError(400, "choice is required (0, 1, NO, or YES)")
        if not isinstance(tamper_sig, bool):
            raise ApiError(400, "tamper_sig must be a boolean")

        voter_id = voter_id.strip()

        with self.lock:
            election_path = self.workdir / "election.json"
            voter_key_path = self.workdir / f"voter_{voter_id}.json"
            board_path = self.workdir / "board.jsonl"

            if not election_path.exists():
                raise ApiError(400, "Election is not set up yet; run Setup first")
            if not voter_key_path.exists():
                raise ApiError(400, f"Voter key not found for voter_id {voter_id!r}")

            t0 = time.perf_counter()
            if not tamper_sig:
                entry = cast_vote(election_path, voter_key_path, board_path, choice)
            else:
                entry = self._cast_vote_corrupted_sig_unlocked(
                    election_path, voter_key_path, board_path, choice
                )
            self.timings["last_vote"] = round(time.perf_counter() - t0, 6)
            state = self._build_state_unlocked()
            return {"ballot": entry, "state": state}

    def _cast_vote_corrupted_sig_unlocked(
        self,
        election_path: Path,
        voter_key_path: Path,
        board_path: Path,
        choice: Any,
    ) -> dict[str, Any]:
        v = _parse_choice(choice)
        election = json.loads(election_path.read_text(encoding="utf-8"))
        voter_key = json.loads(voter_key_path.read_text(encoding="utf-8"))

        p = election["p"]
        q = election["q"]
        g = election["g"]
        h = election["h"]
        election_id = election["id"]
        voter_id = voter_key["voter_id"]
        x_voter = voter_key["x"]

        if board_path.exists():
            board_text = board_path.read_text(encoding="utf-8")
            if board_text == "":
                num = 0
                prev_hash = board_genesis_hash(election_id)
            else:
                lines = board_text.splitlines()
                last_idx = len(lines) - 1
                last_raw = json.loads(lines[last_idx])
                num = len(lines)
                prev_hash = compute_board_hash(last_raw["prev_hash"], last_raw)
        else:
            num = 0
            prev_hash = board_genesis_hash(election_id)

        rng = DrbgGS()
        a, b = elgamal_encrypt(p, q, g, h, v, drbg=rng)
        ballot_msg = canonical_json(
            {"a": a, "b": b, "election": election_id, "num": num, "voter": voter_id}
        )
        r, s = dsa_sign(p, q, g, x_voter, ballot_msg)
        bad_s = 1 if s != 1 else 2
        entry = {
            "a": a,
            "b": b,
            "num": num,
            "prev_hash": prev_hash,
            "sig": [r, bad_s],
            "voter": voter_id,
        }
        with board_path.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(entry).decode("utf-8") + "\n")
        return entry

    def tally(self) -> dict[str, Any]:
        with self.lock:
            required = (
                "election.json",
                "voters.json",
                "board.jsonl",
                "tally_key.json",
                "authority_key.json",
            )
            missing = [name for name in required if not (self.workdir / name).exists()]
            if missing:
                raise ApiError(400, f"Missing required election files: {', '.join(missing)}")

            t0 = time.perf_counter()
            tally_election(
                self.workdir / "election.json",
                self.workdir / "voters.json",
                self.workdir / "board.jsonl",
                self.workdir / "tally_key.json",
                self.workdir / "authority_key.json",
                self.workdir / "result.json",
            )
            self.timings["tally"] = round(time.perf_counter() - t0, 6)
            return self._build_state_unlocked()

    def archive(self) -> dict[str, Any]:
        with self.lock:
            required = (
                "election.json",
                "voters.json",
                "board.jsonl",
                "result.json",
                "authority_key.json",
            )
            missing = [name for name in required if not (self.workdir / name).exists()]
            if missing:
                raise ApiError(400, f"Missing required files for archiving: {', '.join(missing)}")

            t0 = time.perf_counter()
            archive_election(
                self.workdir / "election.json",
                self.workdir / "voters.json",
                self.workdir / "board.jsonl",
                self.workdir / "result.json",
                self.workdir / "authority_key.json",
                self.workdir,
            )
            self.timings["archive"] = round(time.perf_counter() - t0, 6)
            return self._build_state_unlocked()

    def audit(self) -> dict[str, Any]:
        with self.lock:
            required = (
                "election.json",
                "voters.json",
                "board.jsonl",
                "result.json",
                "archive.json",
                "archive.bin",
            )
            missing = [name for name in required if not (self.workdir / name).exists()]
            if missing:
                raise ApiError(400, f"Missing required files for audit: {', '.join(missing)}")

            archive_key = self.workdir / "archive_key.json"
            t0 = time.perf_counter()
            report = audit_election(
                self.workdir / "election.json",
                self.workdir / "voters.json",
                self.workdir / "board.jsonl",
                self.workdir / "result.json",
                self.workdir / "archive.json",
                self.workdir / "archive.bin",
                self.workdir / "gsaudit",
                archive_key_path=archive_key if archive_key.exists() else None,
            )
            self.timings["audit"] = round(time.perf_counter() - t0, 6)
            return {"audit": report, "state": self._build_state_unlocked()}

    def tamper_board(self, payload: dict[str, Any]) -> dict[str, Any]:
        action = payload.get("action")
        line_idx = payload.get("line", 0)

        if not isinstance(action, str) or action not in ("modify", "delete", "reorder", "restore"):
            raise ApiError(400, "action must be one of 'modify', 'delete', 'reorder', 'restore'")
        if not _is_int(line_idx) or line_idx < 0:
            raise ApiError(400, "line must be a non-negative integer")

        with self.lock:
            board_path = self.workdir / "board.jsonl"

            if action == "restore":
                if not self.backup_path.exists():
                    raise ApiError(400, "No clean board.jsonl backup available to restore")
                shutil.copy2(self.backup_path, board_path)
                self.backup_path.unlink()
                return self._build_state_unlocked()

            if not board_path.exists():
                raise ApiError(400, "board.jsonl does not exist yet")

            raw_text = board_path.read_text(encoding="utf-8")
            lines = raw_text.splitlines()
            if not lines:
                raise ApiError(400, "board.jsonl is empty; cast ballots before tampering")

            if line_idx >= len(lines):
                raise ApiError(
                    400, f"Target line {line_idx} out of range (board has {len(lines)} lines)"
                )

            if action == "reorder" and len(lines) < 2:
                raise ApiError(400, "Need at least 2 ballots on board.jsonl to reorder")

            # Backup rule: preserve clean board.jsonl ONLY when transitioning from untampered state
            if not self.backup_path.exists():
                shutil.copy2(board_path, self.backup_path)

            if action == "modify":
                try:
                    entry = json.loads(lines[line_idx])
                except json.JSONDecodeError as exc:
                    raise ApiError(400, f"Cannot modify malformed JSON on line {line_idx}: {exc}") from exc
                if not isinstance(entry, dict) or not _is_int(entry.get("a")):
                    raise ApiError(400, f"Line {line_idx} does not contain an integer ciphertext 'a'")

                election = _read_json_optional(self.workdir / "election.json")
                p = election.get("p") if isinstance(election, dict) and _is_int(election.get("p")) else None
                new_a = (entry["a"] + 1) % p if (p and p > 2) else (entry["a"] + 1)
                if new_a == entry["a"]:
                    new_a = entry["a"] + 1
                entry["a"] = new_a
                lines[line_idx] = canonical_json(entry).decode("utf-8")

            elif action == "delete":
                del lines[line_idx]

            elif action == "reorder":
                other_idx = line_idx + 1 if line_idx + 1 < len(lines) else line_idx - 1
                lines[line_idx], lines[other_idx] = lines[other_idx], lines[line_idx]

            new_text = ("\n".join(lines) + "\n") if lines else ""
            board_path.write_text(new_text, encoding="utf-8")
            return self._build_state_unlocked()

    def run_benchmark(self) -> dict[str, Any]:
        t_total_start = time.perf_counter()
        results: dict[str, dict[str, Any]] = {}

        for mode_name, spec in MODE_PARAMS.items():
            elg_bits = spec["elgamal_bits"]
            rab_bits = spec["rabin_bits"]
            rng = DrbgGS()

            t0 = time.perf_counter()
            p, q, g = elgamal_generate_params(bits=elg_bits, drbg=rng)
            t_params = time.perf_counter() - t0

            t1 = time.perf_counter()
            elgamal_keygen(p, q, g, drbg=rng)
            t_elg_kg = time.perf_counter() - t1

            t2 = time.perf_counter()
            rabin_keygen(bits=rab_bits)
            t_rab_kg = time.perf_counter() - t2

            t3 = time.perf_counter()
            dsa_keygen(p, q, g, drbg=rng)
            t_dsa_kg = time.perf_counter() - t3

            total_mode = t_params + t_elg_kg + t_rab_kg + t_dsa_kg
            results[mode_name] = {
                "elgamal_bits": elg_bits,
                "rabin_bits": rab_bits,
                "elgamal_generate_params": round(t_params, 6),
                "elgamal_keygen": round(t_elg_kg, 6),
                "rabin_keygen": round(t_rab_kg, 6),
                "dsa_keygen": round(t_dsa_kg, 6),
                "total_seconds": round(total_mode, 6),
            }

        speedup: dict[str, float] = {}
        for metric in (
            "elgamal_generate_params",
            "elgamal_keygen",
            "rabin_keygen",
            "dsa_keygen",
            "total_seconds",
        ):
            d_val = max(results["demo"][metric], 1e-9)
            speedup[metric] = round(results["production"][metric] / d_val, 2)

        payload = {
            "demo": results["demo"],
            "production": results["production"],
            "speedup_production_over_demo": speedup,
            "elapsed_seconds": round(time.perf_counter() - t_total_start, 6),
        }
        with self.lock:
            self.timings["benchmark"] = payload
        return payload


class VeriVoteHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        state: DashboardState,
    ) -> None:
        self.state = state
        super().__init__(server_address, RequestHandlerClass)


class VeriVoteRequestHandler(BaseHTTPRequestHandler):
    server: VeriVoteHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy default stderr request logging during tests/CLI runs.
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or raw_len.strip() == "":
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ApiError(400, "Invalid Content-Length header") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ApiError(400, f"Request body length out of bounds (max {MAX_REQUEST_BYTES} bytes)")
        if length == 0:
            return {}
        raw_bytes = self.rfile.read(length)
        if not raw_bytes.strip():
            return {}
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, f"Malformed JSON request body: {exc}") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "JSON request body must be an object")
        return data

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/" or path == "/index.html":
                if not INDEX_HTML_PATH.exists():
                    self._send_json(404, {"error": "Static dashboard index.html not found"})
                    return
                html_bytes = INDEX_HTML_PATH.read_bytes()
                self._send_bytes(200, "text/html; charset=utf-8", html_bytes)
                return

            if path == "/api/state":
                self._send_json(200, self.server.state.get_state())
                return

            self._send_json(404, {"error": f"Unknown GET endpoint: {path}"})
        except ApiError as exc:
            self._send_json(exc.status, {"error": exc.message})
        except (ProtocolError, ValueError, TypeError, OSError) as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:  # pragma: no cover - defensive server boundary
            self._send_json(500, {"error": f"Internal server error: {exc}"})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/api/setup":
                payload = self._read_json_body()
                self._send_json(200, self.server.state.setup(payload))
                return

            if path == "/api/vote":
                payload = self._read_json_body()
                self._send_json(200, self.server.state.vote(payload))
                return

            if path == "/api/tally":
                self._read_json_body()
                self._send_json(200, self.server.state.tally())
                return

            if path == "/api/archive":
                self._read_json_body()
                self._send_json(200, self.server.state.archive())
                return

            if path == "/api/audit":
                self._read_json_body()
                self._send_json(200, self.server.state.audit())
                return

            if path == "/api/board/tamper":
                payload = self._read_json_body()
                self._send_json(200, self.server.state.tamper_board(payload))
                return

            if path == "/api/attack/1":
                self._read_json_body()
                self._send_json(200, run_attack1())
                return

            if path == "/api/attack/2":
                payload = self._read_json_body()
                bits = payload.get("bits", 32)
                if not _is_int(bits) or not (1 <= bits <= 128):
                    raise ApiError(400, "bits must be an integer in [1, 128]")
                self._send_json(200, run_attack2(bits=bits))
                return

            if path == "/api/attack/3":
                self._read_json_body()
                self._send_json(200, run_attack3())
                return

            if path == "/api/attack/4":
                self._read_json_body()
                self._send_json(200, run_attack4())
                return

            if path == "/api/benchmark":
                self._read_json_body()
                self._send_json(200, self.server.state.run_benchmark())
                return

            self._send_json(404, {"error": f"Unknown POST endpoint: {path}"})
        except ApiError as exc:
            self._send_json(exc.status, {"error": exc.message})
        except (ProtocolError, ValueError, TypeError, OSError) as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:  # pragma: no cover - defensive server boundary
            self._send_json(500, {"error": f"Internal server error: {exc}"})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    workdir: Optional[Path] = None,
) -> ThreadingHTTPServer:
    """Create and return a configured ThreadingHTTPServer for the VeriVote web dashboard."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if not _is_int(port) or not (0 <= port <= 65535):
        raise ValueError("port must be an integer in [0, 65535]")

    state = DashboardState(workdir=workdir)
    return VeriVoteHTTPServer((host, port), VeriVoteRequestHandler, state=state)


def serve_webui(
    host: str = "127.0.0.1",
    port: int = 8000,
    workdir: Optional[Path] = None,
) -> None:
    """Start the local VeriVote-GS15 HTTP dashboard and serve until interrupted."""
    server = create_server(host=host, port=port, workdir=workdir)
    bound_host, bound_port = server.server_address[:2]
    print(f"VeriVote-GS15 Web Dashboard running at http://{bound_host}:{bound_port}")
    print(f"Workspace directory: {server.state.workdir}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down VeriVote-GS15 Web Dashboard.")
    finally:
        server.server_close()


run_server = serve_webui
