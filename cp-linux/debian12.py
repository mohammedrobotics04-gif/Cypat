#!/usr/bin/env python3
"""CyberPatriot hardening script for DEBIAN 12.

    sudo python3 debian12.py --plan      # look only, change nothing
    sudo python3 debian12.py             # do it

Keep this file next to cp_core.py and cp_readme.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cp_core import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main("debian12"))
