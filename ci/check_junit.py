"""Fail unless the pytest report shows that the suite ran and passed.

usage: python ci/check_junit.py REPORT

pytest exits 0 when tests are skipped or not collected, so CI checks the report.
"""

import sys
import xml.etree.ElementTree as ElementTree

# Tests that may be skipped, each only with exactly this reason. Add one only for a
# test that cannot run on the hosted runner, never to excuse a missing dependency.
ALLOWED_SKIPS = {
    # Needs the gVisor runtime, which the runner does not have. Without Docker the
    # other Docker tests are skipped too, and none of those is listed here.
    "tests.test_sandboxes::test_the_guest_is_gvisor": (
        "runsc not selected with AGENTGUARD_TEST_SANDBOX_DOCKER_RUNTIME"
    ),
}

# Number of tests that ran (skips not counted) on the head that introduced or last
# changed this value. Raise it when tests are added. Lowering it needs a reason that a reviewer accepts.
FLOOR = 1558

# Docker tests that must be there, and the tests of the workflow itself.
REQUIRED = (
    "tests.test_sandboxes::test_docker_runs_code",
    "tests.test_sandboxes::test_docker_has_no_network",
    "tests.test_sandboxes::test_image_is_current",
    # Skips itself when the registry cannot be reached, which fails the report.
    "tests.test_sandboxes::test_image_starts_from_the_pinned_base",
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
    ran = set()
    allowed = 0
    for case in root.iter("testcase"):
        name = f"{case.get('classname')}::{case.get('name')}"
        names.add(name)
        skip = case.find("skipped")
        if skip is None:
            ran.add(name)
        elif name in ALLOWED_SKIPS and skip.get("message") == ALLOWED_SKIPS[name]:
            allowed += 1
        else:
            found.append(f"skipped: {name}: {skip.get('message')}")
        found += [f"{kind}: {name}" for kind in ("error", "failure") if case.find(kind) is not None]
    # Counted by pytest itself, and present even where no test case carries the mark.
    suites = list(root.iter("testsuite"))
    for suite in suites:
        found += [f"the suite reports {suite.get(key)} {key}" for key in ("errors", "failures") if suite.get(key) != "0"]
    skipped = [suite.get("skipped") for suite in suites]
    if not all(count and count.isdigit() for count in skipped) or sum(map(int, skipped)) != allowed:
        found.append(f"the suite reports {', '.join(map(str, skipped))} skipped; {allowed} allowed")
    if not ran:
        found.append("no tests ran")
    if len(ran) < floor:
        found.append(f"{len(ran)} tests ran, fewer than the floor of {floor}")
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
        print(f"test report accepted: at least {FLOOR} tests ran, none failed, no skip but those allowed")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
