"""Fail unless the pytest report shows that the suite ran and passed.

usage: python ci/check_junit.py REPORT

pytest exits 0 when tests are skipped or not collected, so CI checks the report.
Each rejected test is also printed as a GitHub "::error" annotation, which can be
read without signing in. CI runs this after the tests whether they passed or not,
with TEST_OUTCOME set to the result of the test step.
"""

import os
import re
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
FLOOR = 3181

# Docker tests that must be there, and the tests of the workflow itself.
REQUIRED = (
    "tests.test_sandboxes::test_docker_runs_code",
    "tests.test_sandboxes::test_docker_has_no_network",
    "tests.test_sandboxes::test_image_is_current",
    # Skips itself when the registry cannot be reached, which fails the report.
    "tests.test_sandboxes::test_image_starts_from_the_pinned_base",
    "tests.test_e2e_presets::test_provider_contract[docker]",
    # Skipped without Node 20 or later, which fails the report.
    "tests.test_console::test_console_scripts[access.test.js]",
    "tests.test_console::test_console_scripts[console.test.js]",
    "tests.test_ci_workflow::test_workflow_triggers",
    "tests.test_ci_workflow::test_no_forbidden_tracked_files",
    # The deployment's invariants (issue #45).
    "tests.test_ci_workflow::test_docker_installs_use_hashes_and_wheels[Dockerfile-requirements-runtime.lock]",
    "tests.test_ci_workflow::test_docker_installs_use_hashes_and_wheels[sandbox/Dockerfile-requirements.lock]",
    "tests.test_ci_workflow::test_the_service_definition",
    "tests.test_ci_workflow::test_the_release_version_agrees",
    # Must be in the report, run or skipped as above.
    "tests.test_sandboxes::test_the_guest_is_gvisor",
)

# GitHub shows at most ten error annotations for a step, and adds one for its exit
# status: this many tests get their own, and one more lists the rest by name.
MAX_SINGLE = 8
MAX_NAME = 200
MAX_MESSAGE = 600
MAX_LIST = 3000
# Shorter values are ordinary words, such as "true" or "Linux".
MIN_REDACTED = 8


def examine(
    report: str, floor: int = FLOOR, required: tuple[str, ...] = REQUIRED
) -> tuple[list[tuple[str, str, str]], list[str]]:
    """The rejected tests, as (kind, name, message), and the other reasons to reject."""
    try:
        root = ElementTree.parse(report).getroot()
    except (OSError, ElementTree.ParseError) as exc:
        return [], [f"cannot read the report: {exc}"]
    tests = []
    found = []
    names = set()
    ran = set()
    allowed = 0
    # Counted by pytest itself, and present even where no test case carries the mark.
    suites = list(root.iter("testsuite"))
    cases = [case for suite in suites for case in suite.findall("testcase")]
    if not suites:
        found.append("the report has no test suite")
    if len(cases) != len(list(root.iter("testcase"))):
        found.append("the report has test cases outside a test suite")
    for case in cases:
        name = f"{case.get('classname')}::{case.get('name')}"
        names.add(name)
        skip = case.find("skipped")
        if skip is None:
            ran.add(name)
        # An expected failure is written as a skip too, with another type.
        elif skip.get("type") == "pytest.skip" and ALLOWED_SKIPS.get(name, False) == skip.get("message"):
            allowed += 1
        else:
            tests.append(("skipped", name, describe(skip)))
        for kind, tag in (("error", "error"), ("failed", "failure")):
            tests += [(kind, name, describe(element)) for element in case.findall(tag)]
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
    return tests, found


def describe(element: ElementTree.Element) -> str:
    """The message pytest recorded, and the last file and line of its details."""
    message = element.get("message") or ""
    places = re.findall(r"^([\w./-]+\.py:\d+)", element.text or "", re.MULTILINE)
    if not places:
        return message
    # A skip gives the whole path; keep it from the directory of the project.
    place = re.sub(r"^.*/(?=(?:app|ci|core|sandbox|tests)/)", "", places[-1])
    return f"{message}\nat {place}"


def problems(report: str, floor: int = FLOOR, required: tuple[str, ...] = REQUIRED) -> list[str]:
    """Every reason to reject the report. Empty: accept it."""
    tests, found = examine(report, floor, required)
    return [f"{kind}: {name}: {message}" for kind, name, message in tests] + found


def printable(text: str) -> str:
    return "".join(char for char in text if char.isprintable() or char in "\r\n")


def apart(text: str) -> str:
    """No two colons in a row: they mark a command."""
    return re.sub(r":(?=:)", ": ", text)


def clean(text: str, limit: int) -> str:
    """Text from a test, made fit to print where GitHub reads workflow commands.

    Unprintable characters are removed first, so that none can split what follows: the
    values of this process's environment, then the markers of a command. The result is
    cut to `limit` characters. Line breaks remain.
    """
    text = printable(text)
    for value in sorted(set(map(printable, os.environ.values())), key=len, reverse=True):
        if len(value) >= MIN_REDACTED:
            text = text.replace(value, "***")
    text = apart(text).replace("##[", "## [")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def annotation(text: str) -> str:
    """One error annotation. `text` has been through clean()."""
    return "::error::" + text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def title(kind: str, name: str) -> str:
    # Spaces, not "::", between the module and the test.
    return clean(f"{kind} {name.replace('::', ' ')}", MAX_NAME).replace("\r", " ").replace("\n", " ")


def annotations(tests: list[tuple[str, str, str]], other: list[str]) -> list[str]:
    """Error annotations for the rejected tests, or for the other reasons if there are none."""
    if not tests:
        return [annotation(clean("\n".join(other), MAX_LIST))] if other else []
    lines = [annotation(apart(f"{title(kind, name)}: {clean(message, MAX_MESSAGE)}")) for kind, name, message in tests]
    if len(lines) <= MAX_SINGLE:
        return lines
    rest = tests[MAX_SINGLE:]
    listed = f"{len(rest)} more:"
    for number, (kind, name, _) in enumerate(rest):
        entry = "\n" + title(kind, name)
        if len(listed) + len(entry) > MAX_LIST:
            listed += f"\nand {len(rest) - number} not listed"
            break
        listed += entry
    return [*lines[:MAX_SINGLE], annotation(listed)]


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: check_junit.py REPORT", file=sys.stderr)
        return 2
    tests, other = examine(argv[0], FLOOR)
    outcome = os.environ.get("TEST_OUTCOME")
    if not tests and not other and outcome not in (None, "success"):
        other = [f"the test step ended in {outcome}, but the report shows nothing wrong"]
    for line in annotations(tests, other):
        print(line, flush=True)
    # The whole list, one line each, for the log.
    for line in [f"{kind}: {name}: {message}" for kind, name, message in tests] + other:
        line = clean(line.replace("::", " "), MAX_LIST)
        print("rejected " + line.replace("\r", " ").replace("\n", " "), file=sys.stderr)
    if not tests and not other:
        print(f"test report accepted: at least {FLOOR} tests ran, none failed, no skip but those allowed")
    return 1 if tests or other else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
