"""Local RemMap state directory helpers."""

from __future__ import annotations

import os
from pathlib import Path


def remmap_home(override: str | Path | None = None) -> Path:
    if override is not None:
        return Path(override).expanduser().resolve()
    env_home = os.environ.get("REMMAP_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".remmap").resolve()
