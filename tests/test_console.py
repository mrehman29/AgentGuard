"""Console sign-in and access (#33): what can be checked without a browser."""

import shutil
import subprocess
from html.parser import HTMLParser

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


@pytest.mark.skipif(_node_version() < 20, reason="needs Node 20 or later")
@pytest.mark.parametrize("name", ["access.test.js", "console.test.js"])
def test_console_scripts(name):
    result = subprocess.run(
        [NODE, "--test", str(PROJECT_ROOT / "tests" / "console" / name)],
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stdout + result.stderr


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
                 "reset-dialog"):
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
