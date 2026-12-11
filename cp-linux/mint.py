#!/usr/bin/env python3
"""CyberPatriot hardening script for LINUX MINT 21 and 22.

    sudo python3 mint.py --plan      # look only, change nothing
    sudo python3 mint.py             # do it

Keep this file next to cp_core.py and cp_readme.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cp_core import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main("mint"))
