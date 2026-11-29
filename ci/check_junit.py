"""Fail unless the pytest report shows the whole suite ran and passed.

usage: python ci/check_junit.py REPORT

pytest exits 0 when tests are skipped or not collected, so CI checks the report.
"""

import sys
import xml.etree.ElementTree as ElementTree

# Number of tests on the head that introduced or last changed this value. Raise it
# when tests are added. Lowering it needs a reason that a reviewer accepts.
FLOOR = 823

# Docker tests that must be there, and the tests of the workflow itself.
REQUIRED = (
    "tests.test_sandboxes::test_docker_runs_code",
    "tests.test_sandboxes::test_docker_has_no_network",
    "tests.test_e2e_presets::test_provider_contract[docker]",
    "tests.test_ci_workflow::test_workflow_triggers",
    "tests.test_ci_workflow::test_no_forbidden_tracked_files",
)


def problems(report: str, floor: int = FLOOR, required: tuple[str, ...] = REQUIRED) -> list[str]:
    """Every reason to reject the report. Empty: accept it."""
    try:
        root = ElementTree.parse(report).getroot()
    except (OSError, ElementTree.ParseError) as exc:
        return [f"cannot read the report: {exc}"]
    found = []
    names = set()
    for case in root.iter("testcase"):
        name = f"{case.get('classname')}::{case.get('name')}"
        names.add(name)
        found += [f"{kind}: {name}" for kind in ("skipped", "error", "failure") if case.find(kind) is not None]
    # Counted by pytest itself, and present even where no test case carries the mark.
    for suite in root.iter("testsuite"):
        found += [
            f"the suite reports {suite.get(key)} {key}"
            for key in ("skipped", "errors", "failures")
            if suite.get(key) != "0"
        ]
    if not names:
        found.append("no tests ran")
    if len(names) < floor:
        found.append(f"{len(names)} tests ran, fewer than the floor of {floor}")
    found += [f"required test is missing: {name}" for name in required if name not in names]
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: check_junit.py REPORT", file=sys.stderr)
        return 2
    found = problems(argv[0])
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print(f"test report accepted: at least {FLOOR} tests, none skipped or failed")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
