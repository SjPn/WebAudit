"""Make `webaudit_red` importable from the monorepo `red/` package."""

from __future__ import annotations

import sys
from pathlib import Path

_RED_PKG = Path(__file__).resolve().parents[2] / "red"
if _RED_PKG.is_dir() and str(_RED_PKG) not in sys.path:
    sys.path.insert(0, str(_RED_PKG))
