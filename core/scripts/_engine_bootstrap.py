from __future__ import annotations

import sys
from pathlib import Path


def bootstrap() -> None:
    script_dir = Path(__file__).resolve().parent
    candidates = (
        script_dir.parent,
        Path.home() / ".bug-bounty-operator" / "core",
    )
    for root in candidates:
        if (root / "engine" / "__init__.py").is_file() and str(root) not in sys.path:
            sys.path.insert(0, str(root))

