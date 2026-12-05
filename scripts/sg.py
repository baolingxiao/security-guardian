#!/usr/bin/env python3
"""Security Guardian entry point. Python >= 3.11, standard library only.

Runs in isolated mode semantics: the scanner's own directory is placed first
on sys.path and the current working directory (which may be an untrusted
project containing e.g. a malicious `json.py`) is removed, so scanned files
can never be imported.
"""
import os
import sys

if sys.version_info < (3, 11):
    sys.exit("security-guardian requires Python 3.11+")

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path = [HERE] + [p for p in sys.path if p not in ("", ".", os.getcwd()) and os.path.abspath(p) != os.getcwd()]
sys.dont_write_bytecode = True  # never write __pycache__ into user dirs

from guardian.cli import main  # noqa: E402

sys.exit(main())
