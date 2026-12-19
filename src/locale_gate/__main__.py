"""Module execution entry point (`python -m locale_gate`)."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
