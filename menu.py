#!/usr/bin/env python3
"""Interactive launcher for the post-quantum certificate manager.

Run with::

    python3 menu.py

The implementation lives in ``src/pqc_certs/menu.py``; this file only makes
the package importable when it has not been installed.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from pqc_certs.menu import main  # noqa: E402


if __name__ == "__main__":
    main()
