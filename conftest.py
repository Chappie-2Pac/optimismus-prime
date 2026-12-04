"""Make the repository importable for both ``pytest`` entrypoint styles.

``python -m pytest`` puts the current working directory on ``sys.path``;
the standalone ``pytest`` console script may instead start with only its
installation directory.  Tests import the project packages directly, so the
repository root must be added explicitly and deterministically.
"""

from __future__ import annotations

import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
