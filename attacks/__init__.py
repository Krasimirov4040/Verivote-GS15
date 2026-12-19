"""Security lab attacks (Attacks 1 to 4) for VeriVote-GS15."""

import importlib
from typing import Any

__all__ = [
    "run_attack1",
    "run_attack2",
    "run_attack3",
    "run_attack4",
]

_EXPORT_MODULES = {
    "run_attack1": "attacks.attack1_dsa_nonce",
    "run_attack2": "attacks.attack2_birthday",
    "run_attack3": "attacks.attack3_weak_drbg",
    "run_attack4": "attacks.attack4_board_tamper",
}


def __getattr__(name: str) -> Any:
    mod_name = _EXPORT_MODULES.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_name)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(list(globals().keys()) + __all__)
