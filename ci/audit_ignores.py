"""Print the pip-audit --ignore-vuln flags for one audit target.

usage: python ci/audit_ignores.py TARGET

Reads ci/audit-ignores.txt. Every row needs all its fields, and the run fails once
any row is past its review date, so no exception outlives its review.
"""

import re
import sys
from datetime import UTC, date, datetime
from pathlib import Path

IGNORES = Path(__file__).with_name("audit-ignores.txt")
TARGETS = ("requirements", "tools", "bootstrap", "runtime", "sandbox", "image")
ADVISORY = re.compile(r"(PYSEC-\d{4}-\d+|GHSA(-[0-9a-z]{4}){3}|CVE-\d{4}-\d+)")


def flags(target: str, text: str, today: date) -> list[str]:
    """The flags for `target`. Raises ValueError for any bad or expired row."""
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}")
    result = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = [field.strip() for field in line.split("|")]
        if len(fields) != 5 or not all(fields):
            raise ValueError(f"line {number}: expected target | ID | package | review date | reason")
        row_target, advisory, _package, review, _reason = fields
        if row_target not in TARGETS:
            raise ValueError(f"line {number}: unknown target {row_target!r}")
        if not ADVISORY.fullmatch(advisory):
            raise ValueError(f"line {number}: {advisory!r} is not an advisory ID")
        if date.fromisoformat(review) < today:
            raise ValueError(f"line {number}: {advisory} was due for review on {review}")
        if row_target == target:
            result += ["--ignore-vuln", advisory]
    return result


def main(argv: list[str]) -> int:
    try:
        if len(argv) != 1:
            raise ValueError("usage: audit_ignores.py TARGET")
        print(" ".join(flags(argv[0], IGNORES.read_text(encoding="utf-8"), datetime.now(UTC).date())))
    except (OSError, ValueError) as exc:
        print(f"audit exceptions: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
