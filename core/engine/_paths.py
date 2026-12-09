from __future__ import annotations

import sys
from pathlib import Path


def ensure_engine_importable() -> Path:
    """Make ``core.engine`` importable when invoked from workspace ``bin/``."""
    engine_dir = Path(__file__).resolve().parent
    core_dir = engine_dir.parent
    for candidate in (
        core_dir,
        Path.home() / ".bug-bounty-operator" / "core",
    ):
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
    return engine_dir

