"""Check that no comment can hide a finding from `ruff check --ignore-noqa`.

usage: python ci/check_suppressions.py PATH_TO_RUFF

Run after every ruff update. A suppression form that is not listed is not covered.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

# Each sample holds one unused import (F401) under one way of silencing it.
SAMPLES = {
    "no comment": "import os\n",
    "# noqa": "import os  # noqa\n",
    "# noqa: F401": "import os  # noqa: F401\n",
    "# ruff: noqa": "# ruff: noqa\nimport os\n",
    "# ruff: noqa: F401": "# ruff: noqa: F401\nimport os\n",
    "# flake8: noqa": "# flake8: noqa\nimport os\n",
    "# ruff: disable[F401]": "# ruff: disable[F401]\nimport os\n# ruff: enable[F401]\n",
    "# ruff:disable[F401]": "# ruff:disable[F401]\nimport os\n# ruff:enable[F401]\n",
    "# ruff: file-ignore[F401]": "# ruff: file-ignore[F401]\nimport os\n",
    "# ruff: ignore[F401]": "# ruff: ignore[F401]\nimport os\n",
}


def hidden(ruff: str) -> list[str]:
    """The samples whose finding ruff did not report."""
    found = []
    with tempfile.TemporaryDirectory() as directory:
        sample = Path(directory) / "sample.py"
        for form, source in SAMPLES.items():
            sample.write_text(source, encoding="utf-8")
            done = subprocess.run(
                [ruff, "check", "--isolated", "--no-cache", "--ignore-noqa", "--select", "F401",
                 "--output-format", "concise", sample.name],
                cwd=directory, capture_output=True, text=True, timeout=60, check=False,
            )  # fmt: skip
            if done.returncode != 1 or "F401" not in done.stdout:
                found.append(form)
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: check_suppressions.py PATH_TO_RUFF", file=sys.stderr)
        return 2
    ruff = str(Path(argv[0]).absolute())
    found = hidden(ruff)
    for form in found:
        print(f"ruff did not report the finding under: {form}", file=sys.stderr)
    if not found:
        print(f"ruff reported the finding under all {len(SAMPLES)} forms")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
