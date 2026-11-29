"""Phase D S6 helper: print this interpreter's bytecode settings as one JSON line.

Run as ``python -I [-X pycache_prefix=P] [-B] bytecode.py``. Boundary-owned test code only; it
reads nothing from the environment and writes nothing.
"""

from __future__ import annotations

import json
import sys

print(
    json.dumps(
        {
            "pycache_prefix": sys.pycache_prefix,
            "dont_write_bytecode": sys.dont_write_bytecode,
            "isolated": bool(sys.flags.isolated),
        }
    )
)
