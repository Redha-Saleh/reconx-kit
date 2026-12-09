#!/usr/bin/env python3
"""
reconx launcher — run from anywhere:

    python3 /path/to/reconx-kit/run.py <target> [flags]

It adds its own folder to the path, so you are never stuck in the wrong directory.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from reconx.cli import main   # noqa: E402

if __name__ == "__main__":
    main()
