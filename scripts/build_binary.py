"""Build a standalone single-file RemMap executable with PyInstaller."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build standalone remmap binary via PyInstaller.")
    parser.add_argument("--name", default="remmap", help="Output executable name (without .exe on Windows).")
    parser.add_argument("--dist-dir", default="dist-bin", help="Output directory for the built binary.")
    parser.add_argument("--work-dir", default="build-bin", help="PyInstaller work directory.")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parent.parent
    entry = repo / "scripts" / "pyinstaller_entry.py"
    sep = os.pathsep

    data_specs = [
        (repo / "src" / "remmap" / "_packs", "remmap/_packs"),
        (repo / "src" / "remmap" / "scanners" / "_crosswalk" / "_data", "remmap/scanners/_crosswalk/_data"),
        (repo / "src" / "remmap" / "scanners" / "_ai_crawl_log" / "data", "remmap/scanners/_ai_crawl_log/data"),
        (repo / "src" / "remmap" / "_vendor_tomli", "remmap/_vendor_tomli"),
    ]

    pyi_args = [
        str(entry),
        "--onefile",
        "--clean",
        "--noconfirm",
        "--name",
        args.name,
        "--distpath",
        str(repo / args.dist_dir),
        "--workpath",
        str(repo / args.work_dir),
        "--specpath",
        str(repo / args.work_dir),
        "--paths",
        str(repo / "src"),
        "--collect-submodules",
        "remmap",
    ]
    for src_path, dest_rel in data_specs:
        if src_path.exists():
            pyi_args.extend(["--add-data", f"{src_path}{sep}{dest_rel}"])

    import PyInstaller.__main__

    PyInstaller.__main__.run(pyi_args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
