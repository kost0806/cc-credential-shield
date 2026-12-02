import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

PH = "***MASKED***"


def fixture(name):
    path = os.path.join(FIXTURES, name)
    with open(path, "r", encoding="utf-8") as fh:
        return path, fh.read()


def join(*parts):
    """Build token-shaped test strings at runtime so the repository never
    contains literal provider-format secrets (keeps secret scanners quiet)."""
    return "".join(parts)
