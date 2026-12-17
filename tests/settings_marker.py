"""The marker settings file the tests read in place of the project .env (#65).

Created once per run, at import. Import it only as `tests.settings_marker`: a second
name would make a second module, with a second marker directory and value.
"""

import os
import tempfile
import uuid
from pathlib import Path

import core.config

MARKER_DIR = Path(tempfile.mkdtemp(prefix="agentguard-settings-marker-"))
MARKER_NAME = "TEST_SETTINGS_FILE_MARKER"
# Unique to this run, so that no real .env can hold it.
MARKER_VALUE = f"marker-{uuid.uuid4().hex}"
MARKER_ENV_FILE = MARKER_DIR / "marker.env"
MARKER_ENV_FILE.write_text(f"{MARKER_NAME}={MARKER_VALUE}\n", encoding="utf-8")
MARKER_ENV_FILE.chmod(0o600)

ENV_FILE_VARIABLE = core.config.ENV_FILE_VARIABLE
# Captured before any test patches PROJECT_ROOT.
REAL_PROJECT_ROOT = core.config.PROJECT_ROOT
REAL_ENV_FILES = frozenset({
    os.path.abspath(REAL_PROJECT_ROOT / ".env"),
    os.path.realpath(REAL_PROJECT_ROOT / ".env"),
})
