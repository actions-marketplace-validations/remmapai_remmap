"""Entry point for standalone PyInstaller builds of RemMap."""

from __future__ import annotations

import sys

from remmap.cli import main

if __name__ == "__main__":
    sys.exit(main())
