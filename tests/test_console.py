"""Console sign-in and access (#33): what can be checked without a browser."""

import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from core import auth
from core.config import PROJECT_ROOT

STATIC_DIR = PROJECT_ROOT / "app" / "static"
NODE = shutil.which("node")


def _node_version() -> int:
    if NODE is None:
        return 0
    found = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=10)
    return int(found.stdout.lstrip("v").split(".")[0] or 0)


# A skip fails CI: ci/check_junit.py allows none of these tests to be skipped.
needs_node = pytest.mark.skipif(_node_version() < 20, reason="needs Node 20 or later")

# Tests that must pass in each file. Raise a number when tests are added.
SCRIPT_TESTS = {"access.test.js": 17, "console.test.js": 50}


def _run_node_tests(path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [NODE, "--test", "--test-reporter=tap", str(path)],
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )


def node_problems(output: str, floor: int) -> list[str]:
    """Why a TAP report with exit status 0 still does not show that the tests ran.

    Node exits 0 for skipped and todo tests, and counts no skipped or todo suite.
    """
    # Node escapes a "#" in a test's name, so only a directive matches.
    found = re.findall(r"^\s*(?:not )?ok \d+ .*(?<!\\)# (?:SKIP|TODO).*$", output, re.MULTILINE)
    passed = re.search(r"^# pass (\d+)$", output, re.MULTILINE)
    if passed is None or int(passed[1]) < floor:
        found.append(f"fewer than {floor} tests passed")
    return found


@needs_node
@pytest.mark.parametrize("name", sorted(SCRIPT_TESTS))
def test_console_scripts(name):
    result = _run_node_tests(PROJECT_ROOT / "tests" / "console" / name)
    assert result.returncode == 0, result.stdout + result.stderr
    assert node_problems(result.stdout, SCRIPT_TESTS[name]) == [], result.stdout


def test_every_console_script_is_run():
    assert {path.name for path in (PROJECT_ROOT / "tests" / "console").glob("*.test.js")} == set(SCRIPT_TESTS)


@needs_node
@pytest.mark.parametrize(
    "body,floor",
    [
        # One test passes, so only the mark can give these away.
        ("test('a', () => {}); test.skip('b', () => {});", 1),
        ("test('a', () => {}); test('b', { skip: 'why' }, () => {});", 1),
        ("test('a', () => {}); test.todo('b');", 1),
        ("test('a', () => {}); describe.skip('s', () => { it('b', () => {}); });", 1),
        ("test('a', () => {}); describe('s', { todo: true }, () => { it('b', () => {}); });", 1),
        ("test('a', async (t) => { await t.test('b', { skip: true }, () => {}); });", 1),
        # Nothing is marked. Node reports an empty file as one passing test.
        ("test('a', () => {});", 2),
        ("", 2),
    ],
    ids=["skip", "skip-option", "todo", "skipped-suite", "todo-suite", "skipped-subtest", "too-few", "empty"],
)
def test_a_console_test_that_did_not_run_is_noticed(tmp_path, body, floor):
    script = tmp_path / "sample.test.js"
    script.write_text("const { describe, it, test } = require('node:test');\n" + body)
    result = _run_node_tests(script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert node_problems(result.stdout, floor)


@needs_node
def test_a_complete_console_run_is_accepted(tmp_path):
    script = tmp_path / "sample.test.js"
    script.write_text("const test = require('node:test');\ntest('a # SKIP', () => {}); test('b', () => {});")
    result = _run_node_tests(script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert node_problems(result.stdout, floor=2) == []


class _Page(HTMLParser):
    """Every element with its attributes, and whether it is inside the template."""

    def __init__(self) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict, bool]] = []
        self.in_template = False

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs), self.in_template))
        self.in_template = self.in_template or tag == "template"

    def handle_endtag(self, tag):
        if tag == "template":
            self.in_template = False


@pytest.fixture(scope="module")
def page():
    parser = _Page()
    parser.feed((STATIC_DIR / "index.html").read_text(encoding="utf-8"))
    return {attrs["id"]: (tag, attrs, inside) for tag, attrs, inside in parser.elements
            if "id" in attrs}, parser.elements


def test_console_markup_exists_only_for_a_signed_in_caller(page):
    ids, _ = page
    for name in ("app", "idbar", "ledger-rows", "c1-code", "c3-stdout", "mcp-json", "mcp-dialog",
                 "reset-dialog", "btn-model-settings", "model-settings-dialog"):
        assert ids[name][2], f"{name} must be inside the console template"
    for name in ("signin", "signin-form", "key-input", "console-root"):
        assert not ids[name][2], name


def test_the_key_field_cannot_leak_the_key(page):
    ids, elements = page
    _, field, _ = ids["key-input"]
    assert field["type"] == "password" and field["autocomplete"] == "off"
    # Without a name, a form sent by the browser itself would carry nothing.
    assert "name" not in field and "value" not in field
    assert ids["signin-form"][1]["method"] == "post"
    assert "hidden" in ids["signin-form"][1]  # no form until the session is checked
    assert not [attrs for tag, attrs, _ in elements if tag == "input" and "name" in attrs]


def test_access_semantics(page):
    ids, _ = page
    assert ids["signin-message"][1]["role"] == "alert"
    assert ids["key-input"][1]["aria-describedby"] == "signin-message"
    assert ids["btn-show-key"][1]["aria-pressed"] == "false"
    assert ids["signin-checking"][1]["role"] == "status"
    assert ids["id-success"][1]["role"] == "status"
    assert ids["id-failure"][1]["role"] == "alert"
    meter = ids["allowance-meter"][1]
    assert (meter["role"], meter["aria-label"], meter["aria-valuemin"]) == (
        "meter", "Allowance left", "0")
    # Console focus order follows the document: header, identity bar, then the body.
    order = list(ids)
    expected = ["btn-reset", "view-select", "btn-reset-client", "btn-signout", "prompt-input",
                "btn-run", "ledger-rows", "c1-code", "btn-show-config"]
    assert sorted(expected, key=order.index) == expected
    assert order.index("btn-reset-cancel") < order.index("btn-reset-confirm")


def test_scripts_keep_nothing_and_build_no_markup():
    for name in ("access.js", "console.js"):
        script = (STATIC_DIR / name).read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                     "localStorage", "sessionStorage", "indexedDB", "document.cookie",
                     "history.pushState", "history.replaceState", "location.hash"):
            assert sink not in script, f"{name}: {sink}"


def test_console_headers_match_the_server():
    script = (STATIC_DIR / "access.js").read_text(encoding="utf-8").lower()
    assert f"'{auth.CSRF_HEADER}'" in script
    assert f"'{auth.CONSOLE_HEADER}': '{auth.CONSOLE_HEADER_VALUE.lower()}'" in script
