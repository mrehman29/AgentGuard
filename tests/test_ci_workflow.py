"""The rules of the CI workflow and tests of its scripts (issue #44).

These catch accidents. They run from the branch under test, so they cannot stop a
change that weakens them too: review every change to the CI files and to tests/.
Needs a git checkout.
"""

import configparser
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tomllib
from contextlib import closing
from datetime import date
from pathlib import Path, PurePosixPath

import pytest
import yaml

from ci import audit_ignores, check_junit
from conftest import parse_timing_scale

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
CI_YML = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")

CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
CHECKSUMS = {
    "gitleaks_8.30.1_linux_x64.tar.gz": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "actionlint_1.7.12_linux_amd64.tar.gz": "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
}
# Of ci/gitleaks.toml as parsed.
GITLEAKS_CONFIG_SHA256 = "ca4fc48b974d29c7f8d2d1d107574a80a029383b04b0e036b2bc01ca4f134207"
SHELL = "bash --noprofile --norc -euo pipefail {0}"
WORK_JOBS = ("test", "lint", "secrets", "audit")
INSTALL_LOCKS = ["ci/bootstrap.lock", "ci/requirements.lock"]
# The one conditional step: it reports the tests, also when they failed.
REPORT_STEP = {
    "name": "Check that every test ran and passed",
    "if": "${{ !cancelled() }}",
    "env": {"TEST_OUTCOME": "${{ steps.tests.outcome }}"},
    "run": '.venv/bin/python ci/check_junit.py "$RUNNER_TEMP/junit.xml"',
}
TEST_RUN = '.venv/bin/python -m pytest -c pytest.ini -rs --junitxml="$RUNNER_TEMP/junit.xml"'
DOWNLOAD = r'''
curl --fail --silent --show-error --location --proto '=https' --output "$RUNNER_TEMP/TOOL.tar.gz" "$URL"
echo "$SHA256  $RUNNER_TEMP/TOOL.tar.gz" | sha256sum -c -
mkdir "$RUNNER_TEMP/TOOL"
tar -xzf "$RUNNER_TEMP/TOOL.tar.gz" -C "$RUNNER_TEMP/TOOL"
'''
# What each job must run. Each is the whole of a step, so that nothing can stand in
# front of a command, after it or around it (a function that is never called).
RUNS = {
    "test": ["docker build -t agentguard-sandbox:latest sandbox", TEST_RUN, REPORT_STEP["run"]],
    "lint": [
        ".venv/bin/ruff check --config ruff.toml --ignore-noqa .",
        ".venv/bin/python ci/check_suppressions.py .venv/bin/ruff",
        ".venv/bin/mypy --config-file mypy.ini",
        r'''
node --version
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ]
node --check app/static/console.js
node --check app/static/access.js
''',
        DOWNLOAD.replace("TOOL", "actionlint"),
        '"$RUNNER_TEMP/actionlint/actionlint" -shellcheck= -pyflakes=',
        ".venv/bin/zizmor --offline --no-config --no-ignores --collect=all .github/workflows",
    ],
    "secrets": [DOWNLOAD.replace("TOOL", "gitleaks"), 'bash ci/scan_secrets.sh "$RUNNER_TEMP/gitleaks/gitleaks"'],
    "audit": [
        'bash ci/check_lock.sh "$RUNNER_TEMP/boot/bin/uv"',
        r'''
for target in requirements tools bootstrap runtime sandbox; do
  ignores=$(.venv/bin/python ci/audit_ignores.py "$target")
  read -ra flags <<<"$ignores"
  lock="ci/$target.lock"
  case "$target" in
    runtime) lock=requirements-runtime.lock ;;
    sandbox) lock=sandbox/requirements.lock ;;
  esac
  .venv/bin/pip-audit --strict --require-hashes --disable-pip "${flags[@]}" -r "$lock"
done
''',
        r'''
docker build -t agentguard-sandbox:audit sandbox
docker run --rm --name agentguard-audit-freeze --network none agentguard-sandbox:audit \
  python3 -m pip freeze --all >"$RUNNER_TEMP/image.txt"
''',
        r'''
# As pip compares them: comments and spaces dropped, names in one spelling.
normal() {
  awk '{ sub(/(^|[ \t]+)#.*/, ""); gsub(/[ \t\r]/, "") }
    $0 != "" { split($0, p, "=="); name = tolower(p[1]); gsub(/[-_.]+/, "-", name); print name "==" p[2] }' "$1"
}
pins=$(normal sandbox/requirements.txt)
listed=$(normal "$RUNNER_TEMP/image.txt")
[ -n "$pins" ]
while read -r pin; do
  grep -qxF -- "$pin" <<<"$listed" || { echo "missing from the image list: $pin" >&2; exit 1; }
done <<<"$pins"
''',
        r'''
ignores=$(.venv/bin/python ci/audit_ignores.py image)
read -ra flags <<<"$ignores"
.venv/bin/pip-audit --strict --no-deps --disable-pip "${flags[@]}" -r "$RUNNER_TEMP/image.txt"
''',
        r'''
docker build -t agentguard-app:audit .
docker run --rm --name agentguard-audit-app-freeze --network none --entrypoint python3 agentguard-app:audit \
  -m pip freeze --all >"$RUNNER_TEMP/app-image.txt"
''',
        r'''
# As pip compares them: comments, extras and spaces dropped, names in one spelling.
normal() {
  awk '{ sub(/(^|[ \t]+)#.*/, ""); gsub(/[ \t\r]/, ""); sub(/\[.*\]/, "") }
    $0 != "" { split($0, p, "=="); name = tolower(p[1]); gsub(/[-_.]+/, "-", name); print name "==" p[2] }' "$1"
}
pins=$(normal requirements-runtime.in)
listed=$(normal "$RUNNER_TEMP/app-image.txt")
[ -n "$pins" ]
while read -r pin; do
  grep -qxF -- "$pin" <<<"$listed" || { echo "missing from the application image list: $pin" >&2; exit 1; }
done <<<"$pins"
''',
        r'''
ignores=$(.venv/bin/python ci/audit_ignores.py image)
read -ra flags <<<"$ignores"
.venv/bin/pip-audit --strict --no-deps --disable-pip "${flags[@]}" -r "$RUNNER_TEMP/app-image.txt"
''',
    ],
}


def jobs_of(workflow: dict) -> dict:
    return workflow.get("jobs") or {}


def run_text(job: dict) -> str:
    return "".join(str(step["run"]).rstrip("\n") + "\n" for step in job.get("steps", []) if "run" in step)


def workflow_problems(text: str) -> list[str]:
    """Every rule that `text` breaks as the CI workflow."""
    workflow = yaml.safe_load(text)
    found = []
    # YAML 1.1 reads the key `on` as true.
    triggers = workflow.get("on", workflow.get(True)) or {}
    if set(triggers) != {"pull_request", "push", "schedule", "workflow_dispatch"}:
        found.append(f"triggers: {sorted(map(str, triggers))}")
    if triggers.get("push") != {"branches": ["main"]}:
        found.append("push must run for main")
    if triggers.get("pull_request"):
        found.append("pull_request must not be filtered: a required check that never starts blocks merges")
    for word in ("pull_request_target", "workflow_run", "_API_KEY", "self-hosted"):
        if word in text:
            found.append(f"forbidden: {word}")
    if re.search(r"\$\{\{[^}]*(\bsecrets\b|github\.token)|\bsecrets:\s*inherit", text):
        found.append("a secret or token is referenced")
    if workflow.get("permissions") != {}:
        found.append("top-level permissions must be empty")
    if workflow.get("defaults") != {"run": {"shell": SHELL}}:
        found.append("the default shell must stop on errors and unset variables")
    if "env" in workflow:
        found.append("no workflow-wide env")
    for word in ("|| true", "|| :", "set +", "continue-on-error"):
        if word in text:
            found.append(f"forbidden: {word}")

    jobs = jobs_of(workflow)
    if set(jobs) != {*WORK_JOBS, "ci-ok"}:
        found.append(f"jobs: {sorted(jobs)}")
    for name, job in jobs.items():
        allowed = [{}] if name == "ci-ok" else [{"contents": "read"}]
        if job.get("permissions") not in allowed:
            found.append(f"{name}: permissions")
        if job.get("runs-on") != "ubuntu-24.04":
            found.append(f"{name}: runner")
        if not job.get("timeout-minutes"):
            found.append(f"{name}: no timeout")
        for key in ("defaults", "env", "container", "services", "uses", "strategy"):
            if key in job:
                found.append(f"{name}: unexpected {key}")
        if name != "ci-ok" and ("if" in job or "needs" in job):
            found.append(f"{name}: a work job must always run")
        for step in job.get("steps", []):
            conditional = "if" in step and not (name == "test" and step == REPORT_STEP)
            if conditional or "shell" in step or "working-directory" in step:
                found.append(f"{name}: a step is conditional or changes its shell or directory")
            if "${{" in str(step.get("run", "")):
                found.append(f"{name}: an expression inside run")
            uses = step.get("uses")
            if uses is not None and uses not in (CHECKOUT, SETUP_PYTHON):
                found.append(f"{name}: unpinned or unknown action {uses}")
            if uses == CHECKOUT:
                expected = {"persist-credentials": False}
                if name == "secrets":
                    expected["fetch-depth"] = 0
                if step.get("with") != expected:
                    found.append(f"{name}: checkout settings")
            if uses == SETUP_PYTHON and step.get("with") != {"python-version": "3.11"}:
                found.append(f"{name}: Python settings")
            env = step.get("env") or {}
            scale = env.get("AGENTGUARD_CI_TIMING_SCALE")
            if scale is not None and (name != "test" or scale != "3"):
                found.append(f"{name}: timing scale")
            if "curl " in str(step.get("run", "")):
                url, digest = env.get("URL", ""), env.get("SHA256")
                if not url.startswith("https://github.com/") or CHECKSUMS.get(url.rsplit("/", 1)[-1]) != digest:
                    found.append(f"{name}: download is not pinned")
                script = step["run"]
                check = script.find("| sha256sum -c -")
                if "--proto '=https'" not in script or not 0 <= check < script.find("tar -x"):
                    found.append(f"{name}: download is not checked before unpacking")

    for name, scripts in RUNS.items():
        steps = [str(step.get("run", "")).strip() for step in jobs.get(name, {}).get("steps", [])]
        found += [f"{name}: no step runs only {script.strip()}" for script in scripts if script.strip() not in steps]
    for line in text.splitlines():
        if "pip install" in line and not ("--require-hashes" in line and "--only-binary :all:" in line):
            found.append(f"install without hashes or wheels only: {line.strip()}")
    for name in ("test", "lint", "audit"):
        script = run_text(jobs.get(name, {}))
        locks = INSTALL_LOCKS + ([] if name == "test" else ["ci/tools.lock"])
        found += [f"{name}: does not install {lock}" for lock in locks if f"-r {lock}" not in script]
    test_steps = jobs.get("test", {}).get("steps", [])
    if not any((step.get("env") or {}).get("AGENTGUARD_CI_TIMING_SCALE") == "3" for step in test_steps):
        found.append("test: no timing scale")
    ids = [step.get("id") for step in test_steps if str(step.get("run", "")).strip() == TEST_RUN]
    if ids != ["tests"] or REPORT_STEP not in test_steps:
        found.append("test: the report step must follow the outcome of the test step")
    elif test_steps.index(REPORT_STEP) != [step.get("id") for step in test_steps].index("tests") + 1:
        found.append("test: the report step must come right after the tests")

    gate = jobs.get("ci-ok", {})
    needs = gate.get("needs", [])
    if sorted(needs) != sorted(set(jobs) - {"ci-ok"}):
        found.append("ci-ok must need every other job")
    if gate.get("if") != "always()" or "name" in gate:
        found.append("ci-ok must always run, under that name")
    steps = gate.get("steps", [])
    if len(steps) != 1 or steps[0].get("env") != {"RESULTS": "${{ join(needs.*.result, ' ') }}"}:
        found.append("ci-ok must read every result")
    elif steps[0].get("run", "").split("\n")[:3] != [
        'read -ra r <<<"$RESULTS"',
        f'[ "${{#r[@]}}" -eq {len(needs)} ]',
        'for x in "${r[@]}"; do [ "$x" = success ] || exit 1; done',
    ] or steps[0]["run"].count("\n") != 3:
        found.append("ci-ok script")
    return found


def tracked_files() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True, timeout=30
    ).stdout
    return [name for name in listed.split("\0") if name]


# Configuration or ignore files that a tool would pick up, and that could turn a
# check green. Names are refused anywhere; the others anywhere but the one place.
FORBIDDEN_NAMES = {
    ".ruff.toml", "pyproject.toml", "setup.cfg", "tox.ini", ".mypy.ini", ".pytest.ini", "pytest.toml",
    ".pytest.toml", ".gitattributes", ".gitleaks.toml", "zizmor.yml", ".zizmor.yml", "uv.toml",
}  # fmt: skip
FORBIDDEN_PATHS = {".github/actionlint.yaml", ".github/actionlint.yml"}
ONLY_AT = {
    "ruff.toml": "ruff.toml", "mypy.ini": "mypy.ini", "pytest.ini": "pytest.ini",
    ".gitleaksignore": ".gitleaksignore", "conftest.py": "tests/conftest.py",
}  # fmt: skip


def forbidden(paths: list[str]) -> list[str]:
    found = []
    for path in paths:
        name = PurePosixPath(path).name
        if (
            name in FORBIDDEN_NAMES
            or path in FORBIDDEN_PATHS
            or name.endswith(".pyi")
            or ONLY_AT.get(name, path) != path
        ):
            found.append(path)
    return found


MYPY_SUPPRESSIONS = (r"#\s*mypy\s*:", r"#\s*type\s*:\s*ignore", r"\bno_type_check")
TYPE_CHECKED = ("app/", "core/", "sandbox/", "ci/", "evals/")


def suppresses_mypy(source: str) -> bool:
    return any(re.search(pattern, source) for pattern in MYPY_SUPPRESSIONS)


# --- the workflow ---


def test_workflow_triggers():
    workflow = yaml.safe_load(CI_YML)
    assert set(workflow[True]) == {"pull_request", "push", "schedule", "workflow_dispatch"}
    for path in WORKFLOWS.iterdir():
        text = path.read_text(encoding="utf-8")
        assert "pull_request_target" not in text and "workflow_run" not in text, path.name


def test_workflow_keeps_every_rule():
    assert workflow_problems(CI_YML) == []


@pytest.mark.parametrize(
    "old,new",
    [
        ("  pull_request:\n", "  pull_request_target:\n"),
        ("  pull_request:\n", "  pull_request:\n    paths: [app/**]\n"),
        ("permissions: {}\n\n# A new", "permissions: write-all\n\n# A new"),
        ("      contents: read\n", "      contents: write\n"),
        ("-euo pipefail {0}", "-eo pipefail {0}"),
        ("runs-on: ubuntu-24.04", "runs-on: self-hosted"),
        ("    timeout-minutes: 25\n", ""),
        (CHECKOUT, "actions/checkout@v7"),
        (SETUP_PYTHON, "someone/setup-python@" + "0" * 40),
        ("          persist-credentials: false\n", "          persist-credentials: true\n"),
        ("          fetch-depth: 0\n", ""),
        ("      - name: Lint\n", "      - name: Lint\n        if: false\n"),
        ("      - name: Lint\n", "      - name: Lint\n        if: ${{ !cancelled() }}\n"),
        ("    branches: [main]\n", "    branches: [release]\n"),
        ("    branches: [main]\n", "    branches: [main]\n    paths: [app/**]\n"),
        ("        if: ${{ !cancelled() }}\n", ""),
        ("        if: ${{ !cancelled() }}\n", "        if: false\n"),
        ("        if: ${{ !cancelled() }}\n", "        if: ${{ success() }}\n"),
        ("        id: tests\n", ""),
        ("          TEST_OUTCOME: ${{ steps.tests.outcome }}\n", "          TEST_OUTCOME: success\n"),
        (
            "run: .venv/bin/mypy --config-file mypy.ini",
            "run: |\n          check() {\n            .venv/bin/mypy --config-file mypy.ini\n          }",
        ),
        # The same for the commands of longer steps.
        ("          for target in requirements", "          exit 0\n          for target in requirements"),
        (
            "          ignores=$(.venv/bin/python ci/audit_ignores.py image)",
            "          exit 0\n          ignores=$(.venv/bin/python ci/audit_ignores.py image)",
        ),
        (
            'echo "$SHA256  $RUNNER_TEMP/gitleaks.tar.gz" | sha256sum -c -',
            'check() {\n            echo "$SHA256  $RUNNER_TEMP/gitleaks.tar.gz" | sha256sum -c -\n          }',
        ),
        (
            "          node --check app/static/console.js",
            "          check() {\n            node --check app/static/console.js\n          }",
        ),
        ('grep -qxF -- "$pin" <<<"$listed" ||', "true ||"),
        (
            'grep -qxF -- "$pin" <<<"$listed" || { echo "missing from the application',
            'true || { echo "missing from the application',
        ),
        ("bootstrap runtime sandbox; do", "bootstrap; do"),
        ("              runtime) lock=requirements-runtime.lock ;;\n", ""),
        ("docker build -t agentguard-app:audit .", "true"),
        ('-r "$RUNNER_TEMP/app-image.txt"', '-r "$RUNNER_TEMP/image.txt"'),
        (" --strict --require-hashes", " --require-hashes"),
        (" --strict --no-deps", " --no-deps"),
        ("      - name: Lint\n", "      - name: Lint\n        continue-on-error: true\n"),
        ("  lint:\n", "  lint:\n    if: github.event_name == 'push'\n"),
        (" --ignore-noqa .", " ."),
        (" --ignore-noqa .", " --ignore-noqa . || true"),
        (".venv/bin/mypy --config-file mypy.ini", "echo skipped"),
        (".venv/bin/mypy --config-file mypy.ini", "echo .venv/bin/mypy --config-file mypy.ini"),
        (" --no-ignores", ""),
        ("-m pytest -c pytest.ini", "-m pytest -c pytest.ini -k regex"),
        (' "$RUNNER_TEMP/junit.xml"\n', ' "$RUNNER_TEMP/junit.xml" || echo ignored\n'),
        ("docker build -t agentguard-sandbox:latest sandbox", "true"),
        (' AGENTGUARD_CI_TIMING_SCALE: "3"', ' AGENTGUARD_CI_TIMING_SCALE: "30"'),
        ("--require-hashes --no-deps", "--no-deps"),
        ("--only-binary :all: --require-hashes -r ci/tools.lock", "--require-hashes -r ci/tools.lock"),
        (CHECKSUMS["gitleaks_8.30.1_linux_x64.tar.gz"], "0" * 64),
        ('| sha256sum -c -\n          mkdir "$RUNNER_TEMP/gitleaks"', '\n          mkdir "$RUNNER_TEMP/gitleaks"'),
        ("run: bash ci/scan_secrets.sh", "env:\n          T: ${{ secrets.TOKEN }}\n        run: bash ci/scan_secrets.sh"),
        ('bash ci/scan_secrets.sh "$RUNNER_TEMP', 'bash ci/scan_secrets.sh "${{ github.head_ref }}$RUNNER_TEMP'),
        ("needs: [test, lint, secrets, audit]", "needs: [test, lint, secrets]"),
        ("    if: always()\n", ""),
        ('-eq 4 ]', '-ge 1 ]'),
        ('[ "$x" = success ] || exit 1', '[ "$x" != failure ] || exit 1'),
    ],
)  # fmt: skip
def test_a_weakened_workflow_is_rejected(old, new):
    assert old in CI_YML
    assert workflow_problems(CI_YML.replace(old, new, 1))


def test_exactly_one_job_is_named_ci_ok():
    names = [
        job.get("name", key)
        for path in WORKFLOWS.iterdir()
        for key, job in jobs_of(yaml.safe_load(path.read_text(encoding="utf-8"))).items()
    ]
    assert names.count("ci-ok") == 1


def gate_script() -> str:
    return yaml.safe_load(CI_YML)["jobs"]["ci-ok"]["steps"][0]["run"]


def bash(script: str, cwd: Path = ROOT, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*SHELL.split()[:-1], "-c", script],
        cwd=cwd, env={"PATH": os.environ["PATH"], **env}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


@pytest.mark.parametrize(
    "results,passes",
    [
        ("success success success success", True),
        ("success failure success success", False),
        ("success success skipped success", False),
        ("cancelled success success success", False),
        ("success success success", False),
        ("success success success success success", False),
        ("", False),
    ],
)
def test_ci_ok_passes_only_when_every_job_succeeded(results, passes):
    assert (bash(gate_script(), RESULTS=results).returncode == 0) is passes


@pytest.mark.parametrize(
    "change,passes",
    [
        ("none", True), ("comment", True), ("spelling", True), ("drop", False), ("version", False), ("empty", False),
        ("no-pins", False), ("indented", False), ("unpinned", False), ("longer-name", False),
    ],
)  # fmt: skip
def test_the_image_list_must_hold_every_pinned_package(tmp_path, change, passes):
    steps = yaml.safe_load(CI_YML)["jobs"]["audit"]["steps"]
    [script] = [s["run"] for s in steps if s.get("name") == "Check that the list holds the pinned packages"]
    pins = [x for x in (ROOT / "sandbox" / "requirements.txt").read_text().splitlines() if x.strip()]
    listed = {
        "none": [*pins, "pip==24.0"],
        "drop": pins[1:],
        "version": [pins[0] + "1", *pins[1:]],
        "empty": [],
        "spelling": [*pins, "demo-name==1.0"],
        "longer-name": ["x" + pins[0], *pins[1:]],
    }.get(change, pins)
    source = {
        "comment": [f"{x}  # a reason" for x in pins],
        "spelling": [*pins, "Demo_.Name == 1.0"],
        "no-pins": ["# nothing"],
        "indented": [*pins, "  demo==1.0"],
        "unpinned": [*pins, pins[0].split("==")[0]],
    }.get(change, pins)
    (tmp_path / "sandbox").mkdir()
    (tmp_path / "sandbox" / "requirements.txt").write_text("".join(f"{x}\n" for x in source))
    (tmp_path / "image.txt").write_text("".join(f"{x}\n" for x in listed))
    assert (bash(script, cwd=tmp_path, RUNNER_TEMP=str(tmp_path)).returncode == 0) is passes


# --- files that configure the checks ---


def test_no_forbidden_tracked_files():
    paths = tracked_files()
    assert "tests/test_ci_workflow.py" in paths
    assert forbidden(paths) == []


@pytest.mark.parametrize(
    "path",
    [
        *sorted(FORBIDDEN_NAMES), *sorted(FORBIDDEN_PATHS), "app/pyproject.toml", ".github/zizmor.yml",
        "core/pipeline.pyi", "core/ruff.toml", "app/mypy.ini", "tests/pytest.ini", "app/.gitleaksignore",
        "conftest.py", "tests/sub/conftest.py",
    ],
)  # fmt: skip
def test_a_forbidden_file_is_noticed(path):
    assert forbidden([path]) == [path]


def test_the_expected_files_are_allowed():
    assert forbidden([*ONLY_AT.values(), "ci/gitleaks.toml", "requirements.txt"]) == []


def test_no_comment_silences_mypy():
    checked = [x for x in tracked_files() if x.startswith(TYPE_CHECKED) and x.endswith(".py")]
    assert {"core/pipeline.py", "ci/check_junit.py"} <= set(checked)
    assert [x for x in checked if suppresses_mypy((ROOT / x).read_text(encoding="utf-8"))] == []


@pytest.mark.parametrize(
    "source",
    [
        "# mypy: ignore-errors\n",
        "x = 1\n#mypy: ignore_errors=True\n",
        '# mypy: disable-error-code="return-value"\n',
        "# type: ignore\n",
        "x = f()  #type:ignore[arg-type]\n",
        "from typing import no_type_check\n",
        "from typing import no_type_check as quiet\n",
        "@typing.no_type_check_decorator\n",
    ],
)
def test_each_mypy_suppression_is_noticed(source):
    assert suppresses_mypy(source)


def test_ruff_settings():
    config = tomllib.loads((ROOT / "ruff.toml").read_text(encoding="utf-8"))
    assert config["respect-gitignore"] is False
    assert set(config) == {"target-version", "line-length", "respect-gitignore", "exclude", "lint"}
    # The default list also names directories such as dist, venv and site-packages.
    assert config["exclude"] == [".venv", ".git"]
    lint = config["lint"]
    assert set(lint) == {"select", "ignore", "per-file-ignores"}
    assert lint["select"] == ["E4", "E7", "E9", "F", "B", "ASYNC", "S"] and lint["ignore"] == ["S110"]
    ignores = lint["per-file-ignores"]
    assert ignores.pop("tests/**") == ["S", "E402", "E741", "ASYNC110", "ASYNC221"]
    # The baseline names single files and full codes only.
    for path, codes in ignores.items():
        assert (ROOT / path).is_file(), path
        assert all(re.fullmatch(r"[A-Z]+\d{3,4}", code) for code in codes), path


def test_mypy_settings():
    config = configparser.ConfigParser()
    config.read(ROOT / "mypy.ini", encoding="utf-8")
    assert dict(config["mypy"]) == {
        "python_version": "3.11", "files": "app, core, sandbox, evals", "check_untyped_defs": "True",
    }  # fmt: skip
    # The baseline: single modules, named error codes, nothing else.
    for section in set(config.sections()) - {"mypy"}:
        assert re.fullmatch(r"mypy-(app|core|sandbox)(\.\w+)+", section), section
        assert list(config[section]) == ["disable_error_code"], section


def test_secret_scan_settings():
    config = tomllib.loads((ROOT / "ci" / "gitleaks.toml").read_text(encoding="utf-8"))
    # The default rules of 8.30.1, copied: no extension, and no allowlist that names a path.
    assert set(config) == {"title", "minVersion", "allowlist", "rules"}
    assert set(config["allowlist"]) == {"description", "regexes", "stopwords"}
    assert len({rule["id"] for rule in config["rules"]}) == 222
    allowlists = [(rule["id"], entry) for rule in config["rules"] for entry in rule.get("allowlists", [])]
    assert [rule for rule, entry in allowlists if "paths" in entry] == []
    # Fails when anything in the file changes, an added allowlist included: review it.
    digest = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
    assert digest == GITLEAKS_CONFIG_SHA256
    # The copied rules carry the licence of gitleaks.
    header = (ROOT / "ci" / "gitleaks.toml").read_text(encoding="utf-8").split("\ntitle =")[0]
    for text in ("Copyright (c) 2019 Zachary Rice", "Permission is hereby granted, free of charge",
                 "The above copyright notice and this permission notice shall be included in all",
                 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND'):  # fmt: skip
        assert text in header
    script = (ROOT / "ci" / "scan_secrets.sh").read_text(encoding="utf-8")
    assert '\nlog_opts="--full-history --text --diff-merges=remerge HEAD"\n' in script
    for flag in (
        '--config "$config"', "--gitleaks-ignore-path .gitleaksignore", "--ignore-gitleaks-allow", "--redact",
    ):  # fmt: skip
        assert flag in script
    explained = False
    for line in (ROOT / ".gitleaksignore").read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            explained = True
        elif line.strip():
            assert explained, f"give the reason above {line}"
            explained = False


GOOD_LOG = "INF 5 commits scanned.\nINF scanned ~100 bytes (100 B) in 1ms\nINF no leaks found"


@pytest.mark.parametrize(
    "output,status,passes",
    [
        (GOOD_LOG, 0, True),
        (GOOD_LOG, 1, False),
        ("1:00PM ERR [git] fatal: bad revision\n" + GOOD_LOG, 0, False),
        ("1:00PM WRN skipping error\n" + GOOD_LOG, 0, False),
        ("INF 0 commits scanned.\nINF scanned ~0 bytes (0) in 1ms", 0, False),
        ("INF no leaks found", 0, False),
    ],
)
def test_the_secret_scan_fails_closed(tmp_path, output, status, passes):
    (tmp_path / "ci").mkdir()
    for name in ("scan_secrets.sh", "gitleaks.toml"):
        shutil.copy(ROOT / "ci" / name, tmp_path / "ci")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false",
           "-c", "core.hooksPath=/dev/null"]  # fmt: skip
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "one"]):
        subprocess.run([*git, *command], cwd=tmp_path, check=True, capture_output=True, timeout=30)
    fake = tmp_path / "gitleaks"
    fake.write_text(f"#!/bin/sh\ncat <<'END'\n{output}\nEND\nexit {status}\n")
    fake.chmod(0o755)
    done = bash('bash ci/scan_secrets.sh "$FAKE"', cwd=tmp_path, FAKE=str(fake))
    assert (done.returncode == 0) is passes, done.stderr


# Stands in for gitleaks where these tests need it: it reads the history as git prints it
# for the given options, skips binary files on disk and the file it is configured with.
FAKE_GITLEAKS = r"""#!/usr/bin/env bash
mode=$1
for arg; do case $arg in --log-opts=*) options=${arg#--log-opts=};; esac; done
while [ "$1" != --config ]; do shift; done
[ -s "$2" ] || exit 2
echo "$2" >>"$SEEN"
IGNORED=
if [ "$(realpath "$2")" = "$PWD/ci/gitleaks.toml" ]; then IGNORED=ci/gitleaks.toml; fi
if [ "$mode" = git ]; then
  git log -p -U0 $options -- . ${IGNORED:+":(exclude)$IGNORED"} >"$SEEN.text"
else
  grep -rIh --exclude-dir=.git --exclude="${IGNORED##*/}" PLANTED . >"$SEEN.text"
fi
if grep -qa PLANTED-TOKEN "$SEEN.text"; then exit 1; fi
printf 'INF 1 commits scanned.\nINF scanned ~100 bytes\n'
"""


@pytest.mark.parametrize("case", ["clean", "text", "nul", "sqlite", "sqlite-removed", "config"])
def test_the_secret_scan_reads_binary_files_and_its_own_config(tmp_path, case):
    work, temp = tmp_path / "work", tmp_path / "temp"
    (work / "ci").mkdir(parents=True)
    temp.mkdir()
    for name in ("scan_secrets.sh", "gitleaks.toml"):
        shutil.copy(ROOT / "ci" / name, work / "ci")
    if case == "text":
        (work / "a.py").write_text("PLANTED-TOKEN\n")
    elif case == "nul":
        (work / "a.zip").write_bytes(b"x\0\nPLANTED-TOKEN\n")
    elif case.startswith("sqlite"):
        with closing(sqlite3.connect(work / "state.db")) as db:
            db.execute("CREATE TABLE t (x)")
            db.execute("INSERT INTO t VALUES ('PLANTED-TOKEN')")
            db.commit()
        assert b"\0" in (work / "state.db").read_bytes()
    elif case == "config":
        with (work / "ci" / "gitleaks.toml").open("a") as config:
            config.write("# PLANTED-TOKEN\n")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false",
           "-c", "core.hooksPath=/dev/null"]  # fmt: skip
    commands = [["init", "-q"], ["add", "-A"], ["commit", "-qm", "one"]]
    if case == "sqlite-removed":
        commands += [["rm", "-q", "state.db"], ["commit", "-qm", "two"]]
    for command in commands:
        subprocess.run([*git, *command], cwd=work, check=True, capture_output=True, timeout=30)
    fake = tmp_path / "gitleaks"
    fake.write_text(FAKE_GITLEAKS)
    fake.chmod(0o755)
    seen = tmp_path / "seen"
    done = bash('bash ci/scan_secrets.sh "$FAKE"', cwd=work, FAKE=str(fake), SEEN=str(seen), TMPDIR=str(temp))
    assert (done.returncode == 0) is (case == "clean"), done.stdout + done.stderr
    # A copy outside the checkout, and nothing is left of it.
    used = seen.read_text().splitlines()
    assert used and all(Path(config).is_relative_to(temp) for config in used)
    assert list(temp.iterdir()) == []


# --- the lock check ---

HASH = "    --hash=sha256:" + "{}" * 64
# Every lock that ci/check_lock.sh checks.
LOCKS = (
    "ci/requirements.lock", "ci/tools.lock", "ci/bootstrap.lock", "requirements-runtime.lock",
    "sandbox/requirements.lock",
)  # fmt: skip
ONE, TWO, THREE = (HASH.replace("{}" * 64, digit * 64) for digit in "123")


def lock_text(*hash_lines: str, pin: str = "demo==1.0") -> str:
    return " \\\n".join([pin, *hash_lines]) + "\n    # via -r requirements.txt\n"


@pytest.mark.parametrize(
    "committed,fresh,passes",
    [
        (lock_text(ONE, TWO), lock_text(ONE, TWO), True),
        (lock_text(ONE), lock_text(ONE, TWO), True),  # a file added to the pinned release
        (lock_text(THREE), lock_text(ONE, TWO), False),  # an edited hash
        (lock_text(ONE, THREE), lock_text(ONE, TWO), False),  # a foreign hash beside a real one
        (lock_text(ONE), lock_text(ONE, pin="demo==1.1"), False),
        (lock_text(ONE), lock_text(ONE) + lock_text(TWO, pin="other==1.0"), False),
        (lock_text(ONE) + lock_text(TWO, pin="other==1.0"), lock_text(ONE), False),
        (lock_text(ONE) + lock_text(TWO, pin="other==1.0"), lock_text(TWO) + lock_text(ONE, pin="other==1.0"), False),
        (lock_text(ONE + " --no-binary :all:"), lock_text(ONE), False),
        ("--index-url https://example.invalid\n" + lock_text(ONE), lock_text(ONE), False),
        (lock_text(), lock_text(), False),
    ],
    ids=[
        "same", "added-upstream", "edited", "foreign", "version", "requirement-added",
        "requirement-removed", "hashes-swapped", "option-on-a-hash-line", "option-line", "no-hashes",
    ],
)  # fmt: skip
def test_the_lock_check(tmp_path, committed, fresh, passes):
    (tmp_path / "ci").mkdir()
    (tmp_path / "sandbox").mkdir()
    shutil.copy(ROOT / "ci" / "check_lock.sh", tmp_path / "ci")
    for lock in LOCKS:
        (tmp_path / lock).write_text(committed)
    (tmp_path / "fresh").write_text(fresh)
    # Stands in for uv: writes the fresh compilation to the output file, its last argument.
    fake = tmp_path / "uv"
    fake.write_text('#!/usr/bin/env bash\ncp "$FRESH" "${@: -1}"\n')
    fake.chmod(0o755)
    temp = tmp_path / "temp"
    temp.mkdir()
    done = bash(
        'bash ci/check_lock.sh "$UV"', cwd=tmp_path, UV=str(fake), FRESH=str(tmp_path / "fresh"), TMPDIR=str(temp)
    )
    assert (done.returncode == 0) is passes, done.stdout + done.stderr
    assert list(temp.iterdir()) == []


# --- the report check ---

CASE = '<testcase classname="{}" name="{}">{}</testcase>'


def report(tmp_path, cases, counts=(0, 0, 0)) -> str:
    skipped, errors, failures = counts
    body = "".join(CASE.format(*case) for case in cases)
    path = tmp_path / "junit.xml"
    path.write_text(
        f'<testsuites><testsuite skipped="{skipped}" errors="{errors}" failures="{failures}">'
        f"{body}</testsuite></testsuites>"
    )
    return str(path)


PASSED = [("tests.a", "one", ""), ("tests.a", "two", "")]
NEEDED = ("tests.a::one",)


def test_a_complete_report_is_accepted(tmp_path):
    assert check_junit.problems(report(tmp_path, PASSED), floor=2, required=NEEDED) == []


@pytest.mark.parametrize(
    "cases,counts,floor,required",
    [
        ([("tests.a", "one", '<skipped message="x"/>'), PASSED[1]], (1, 0, 0), 2, NEEDED),
        ([("tests.a", "one", '<failure message="x"/>'), PASSED[1]], (0, 0, 1), 2, NEEDED),
        ([("tests.a", "one", '<error message="x"/>'), PASSED[1]], (0, 1, 0), 2, NEEDED),
        (PASSED, (1, 0, 0), 2, NEEDED),
        ([], (0, 0, 0), 0, ()),
        (PASSED, (0, 0, 0), 3, NEEDED),
        ([PASSED[0], PASSED[0]], (0, 0, 0), 2, NEEDED),
        (PASSED, (0, 0, 0), 2, ("tests.a::three",)),
    ],
    ids=["skip", "failure", "error", "suite-count", "no-tests", "below-floor", "repeated", "missing"],
)
def test_an_incomplete_report_is_rejected(tmp_path, cases, counts, floor, required):
    assert check_junit.problems(report(tmp_path, cases, counts), floor=floor, required=required)


@pytest.mark.parametrize(
    "body,said",
    [
        ("{cases}", "the report has no test suite"),
        ("{cases}<testsuite {counts}/>", "the report has test cases outside a test suite"),
        ("<testsuite {counts}><group>{cases}</group></testsuite>", "the report has test cases outside a test suite"),
    ],
    ids=["no-suite", "beside-a-suite", "not-directly-in-a-suite"],
)
def test_test_cases_must_belong_to_a_test_suite(tmp_path, body, said):
    cases = "".join(CASE.format(*case) for case in PASSED)
    path = tmp_path / "junit.xml"
    path.write_text(
        "<testsuites>" + body.format(cases=cases, counts='skipped="0" errors="0" failures="0"') + "</testsuites>"
    )
    found = check_junit.problems(str(path), floor=2, required=NEEDED)
    assert said in found and "no tests ran" in found


GVISOR = "tests.test_sandboxes::test_the_guest_is_gvisor"
GVISOR_REASON = check_junit.ALLOWED_SKIPS[GVISOR]


def skipped(name: str, reason: str, kind: str = "pytest.skip") -> tuple[str, str, str]:
    return (*name.split("::"), f'<skipped type="{kind}" message="{reason}"/>')


def test_the_gvisor_test_may_be_skipped_for_its_own_reason(tmp_path):
    cases = [*PASSED, skipped(GVISOR, GVISOR_REASON)]
    path = report(tmp_path, cases, (1, 0, 0))
    assert check_junit.problems(path, floor=2, required=NEEDED) == []
    # The skipped test does not count towards the floor.
    assert check_junit.problems(path, floor=3, required=NEEDED)


@pytest.mark.parametrize(
    "name,reason,count",
    [
        (GVISOR, "no Docker daemon or sandbox image", 1),
        ("tests.test_sandboxes::test_docker_runs_code", GVISOR_REASON, 1),
        ("tests.test_sandboxes::test_image_starts_from_the_pinned_base",
         "the registry cannot supply the pinned base: dial tcp", 1),
        ("tests.test_console::test_console_scripts[access.test.js]", "needs Node 20 or later", 1),
        (GVISOR, GVISOR_REASON, 2),
        (GVISOR, GVISOR_REASON, 0),
    ],
    ids=["no-docker", "another-test", "base-image", "console-without-node", "an-unlisted-skip", "count-too-low"],
)  # fmt: skip
def test_any_other_skip_fails_the_report(tmp_path, name, reason, count):
    path = report(tmp_path, [*PASSED, skipped(name, reason)], (count, 0, 0))
    assert check_junit.problems(path, floor=2, required=NEEDED)


@pytest.mark.parametrize("kind", ["pytest.xfail", ""])
def test_an_expected_failure_is_not_the_allowed_skip(tmp_path, kind):
    path = report(tmp_path, [*PASSED, skipped(GVISOR, GVISOR_REASON, kind)], (1, 0, 0))
    assert check_junit.problems(path, floor=2, required=NEEDED)


def test_the_gvisor_test_must_be_in_the_report(tmp_path):
    assert GVISOR in check_junit.REQUIRED
    path = report(tmp_path, PASSED)
    assert check_junit.problems(path, floor=2, required=(GVISOR,)) == [f"required test is missing: {GVISOR}"]


def test_each_allowed_skip_names_a_test_and_its_reason():
    assert set(check_junit.ALLOWED_SKIPS) == {GVISOR}
    for name, reason in check_junit.ALLOWED_SKIPS.items():
        module, test = name.split("::")
        source = (ROOT / f"{module.replace('.', '/')}.py").read_text(encoding="utf-8")
        assert f"def {test}(" in source and f'reason="{reason}"' in source
    # Required means present in the report; these may be present as skips.
    assert set(check_junit.ALLOWED_SKIPS) <= set(check_junit.REQUIRED)


@pytest.mark.parametrize("content", [None, "", "<testsuites>"])
def test_an_unreadable_report_is_rejected(tmp_path, content):
    path = tmp_path / "junit.xml"
    if content is not None:
        path.write_text(content)
    assert check_junit.main([str(path)]) == 1


def test_a_real_report_with_a_skip_is_rejected(tmp_path):
    (tmp_path / "test_sample.py").write_text(
        "import pytest\n\ndef test_a():\n    pass\n\ndef test_b():\n    pytest.skip('no daemon')\n"
    )
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    subprocess.run(
        [sys.executable, "-m", "pytest", "-c", "pytest.ini", "-q", "-p", "no:cacheprovider", "--junitxml=r.xml"],
        cwd=tmp_path, check=True, capture_output=True, timeout=60,
    )  # fmt: skip
    found = check_junit.problems(str(tmp_path / "r.xml"), floor=2, required=())
    assert any(line.startswith("skipped: test_sample::test_b: no daemon\nat ") for line in found), found


def test_the_floor_and_required_tests_are_set():
    assert check_junit.FLOOR > 695
    for name in (
        "test_e2e_presets::test_provider_contract[docker]",
        "test_sandboxes::test_image_is_current",
        "test_console::test_console_scripts[access.test.js]",
        "test_console::test_console_scripts[console.test.js]",
    ):
        assert f"tests.{name}" in check_junit.REQUIRED


# --- annotations ---


def annotated(capsys, monkeypatch, path: str, outcome: str | None = "failure") -> tuple[int, list[str]]:
    if outcome is None:
        monkeypatch.delenv("TEST_OUTCOME", raising=False)
    else:
        monkeypatch.setenv("TEST_OUTCOME", outcome)
    monkeypatch.setattr(check_junit, "FLOOR", 0)
    status = check_junit.main([path])
    out, err = capsys.readouterr()
    # Nothing printed anywhere may be read as another command.
    for line in [*out.splitlines(), *err.splitlines()]:
        assert not line.startswith("::") or line.startswith("::error::")
        assert "::" not in line.removeprefix("::error::") and "##[" not in line
    return status, [line for line in out.splitlines() if line.startswith("::error::")]


def complete(*cases, counts=(0, 0, 0)) -> list:
    """The cases, with every required test passing beside them."""
    present = {f"{case[0]}::{case[1]}" for case in cases}
    return [*cases, *((*name.split("::"), "") for name in check_junit.REQUIRED if name not in present)]


@pytest.mark.parametrize(
    "tag,kind,counts",
    [
        ('failure message="assert 5 == 3"', "failed", (0, 0, 1)),
        ('error message="assert 5 == 3"', "error", (0, 1, 0)),
        ('skipped type="pytest.skip" message="assert 5 == 3"', "skipped", (1, 0, 0)),
    ],
)
def test_each_rejected_test_is_annotated(tmp_path, capsys, monkeypatch, tag, kind, counts):
    element = f"<{tag}>long details\ntests/test_a.py:12: AssertionError</{tag.split()[0]}>"
    path = report(tmp_path, complete(("tests.a", "one[x]", element)), counts)
    status, lines = annotated(capsys, monkeypatch, path)
    assert status == 1
    assert lines == [f"::error::{kind} tests.a one[x]: assert 5 == 3%0Aat tests/test_a.py:12"]


def test_a_whole_path_is_shortened_to_the_project(tmp_path, capsys, monkeypatch):
    skip = '<skipped type="pytest.skip" message="no daemon">/home/x/work/r/r/tests/test_a.py:7: no daemon</skipped>'
    path = report(tmp_path, complete(("tests.a", "one", skip)), (1, 0, 0))
    assert annotated(capsys, monkeypatch, path)[1] == ["::error::skipped tests.a one: no daemon%0Aat tests/test_a.py:7"]


def test_the_allowed_skip_is_not_annotated(tmp_path, capsys, monkeypatch):
    path = report(tmp_path, complete(skipped(GVISOR, GVISOR_REASON)), (1, 0, 0))
    assert annotated(capsys, monkeypatch, path, "success") == (0, [])
    assert annotated(capsys, monkeypatch, path, None) == (0, [])


def test_annotations_cannot_carry_commands_or_environment_values(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SAMPLE_VALUE", "value-from-the-environment")
    hostile = "100% &#13;&#10;::set-output name=x::y&#10;:::z ##[error]w value-from-the-environment"
    path = report(
        tmp_path,
        complete(("tests.a", "n[::add-mask::q&#10;::error::r]", f'<failure message="{hostile}"/>')),
        (0, 0, 1),
    )
    status, [line] = annotated(capsys, monkeypatch, path)
    assert status == 1
    assert "value-from-the-environment" not in line and "***" in line
    assert "100%25 %0D%0A: :set-output name=x: :y%0A: : :z ## [error]w" in line
    assert "\r" not in line


@pytest.mark.parametrize("value", ["supersecretvalue", "super\u200bsecret\tvalue"])
@pytest.mark.parametrize("printed", ["supersecretvalue", "super\u200bsecretvalue", "super\u200bsecret\tvalue"])
def test_unprintable_characters_do_not_hide_an_environment_value(monkeypatch, value, printed):
    monkeypatch.setenv("SAMPLE_VALUE", value)
    assert check_junit.clean(f"a {printed} b", 100) == "a *** b"


@pytest.mark.parametrize("count", [1, 12])
def test_a_test_name_that_ends_with_a_colon_is_kept_apart(tmp_path, capsys, monkeypatch, count):
    cases = [("tests.a", f"t{n}[x:]:", '<failure message=":m"/>') for n in range(count)]
    path = report(tmp_path, complete(*cases), (0, 0, count))
    status, lines = annotated(capsys, monkeypatch, path)
    assert status == 1 and lines[0] == "::error::failed tests.a t0[x:]: : :m"


def test_annotations_are_limited_in_number_and_length(tmp_path, capsys, monkeypatch):
    long = "x" * 5000
    cases = [("tests.a", f"t{n}-{long if n == 0 else ''}", f'<failure message="{long}"/>') for n in range(500)]
    path = report(tmp_path, complete(*cases), (0, 0, 500))
    status, lines = annotated(capsys, monkeypatch, path)
    assert status == 1 and len(lines) == check_junit.MAX_SINGLE + 1 <= 9
    assert max(map(len, lines[:-1])) < check_junit.MAX_NAME + check_junit.MAX_MESSAGE + 30
    assert lines[-1].startswith("::error::492 more:%0Afailed tests.a t8-") and "not listed" in lines[-1]
    assert len(lines[-1].replace("%0A", "\n")) < check_junit.MAX_LIST + 50


@pytest.mark.parametrize(
    "content,outcome,said",
    [
        (None, "failure", "cannot read the report"),
        ("<testsuites>", "failure", "cannot read the report"),
        ("complete", "failure", "ended in failure, but the report shows nothing wrong"),
        ("complete", "skipped", "ended in skipped"),
        ("empty", "success", "no tests ran"),
    ],
)
def test_other_reasons_are_annotated_and_fail(tmp_path, capsys, monkeypatch, content, outcome, said):
    path = tmp_path / "junit.xml"
    if content == "complete":
        report(tmp_path, complete())
    elif content == "empty":
        report(tmp_path, [])
    elif content is not None:
        path.write_text(content)
    status, [line] = annotated(capsys, monkeypatch, str(path), outcome)
    assert status == 1 and said in line


def test_the_report_step_fails_when_run_as_the_workflow_runs_it(tmp_path):
    path = report(tmp_path, [("tests.a", "one", '<failure message="x"/>')], (0, 0, 1))
    done = subprocess.run(
        [sys.executable, "ci/check_junit.py", path],
        cwd=ROOT, env={"TEST_OUTCOME": "failure"}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert done.returncode == 1 and done.stdout.startswith("::error::failed tests.a one: x\n")


# --- audit exceptions ---

ROW = "image | PYSEC-2026-1 | pip | 2027-02-28 | reason\n"


def test_audit_flags_are_per_target():
    text = "# comment\n\n" + ROW + "tools | GHSA-aaaa-bbbb-cccc | x | 2027-02-28 | reason\n"
    assert audit_ignores.flags("image", text, date(2027, 2, 28)) == ["--ignore-vuln", "PYSEC-2026-1"]
    assert audit_ignores.flags("requirements", text, date(2027, 2, 28)) == []


@pytest.mark.parametrize(
    "target,text,today",
    [
        ("image", ROW, date(2027, 3, 1)),
        ("requirements", ROW, date(2027, 3, 1)),  # any expired row stops every audit
        ("image", "image | PYSEC-2026-1 | pip | 2027-02-28\n", date(2026, 12, 1)),
        ("image", "image | PYSEC-2026-1 | pip | 2027-02-28 |  \n", date(2026, 12, 1)),
        ("image", "image | PYSEC-2026-1 | pip | soon | reason\n", date(2026, 12, 1)),
        ("image", "image | pip | pip | 2027-02-28 | reason\n", date(2026, 12, 1)),
        ("image", "images | PYSEC-2026-1 | pip | 2027-02-28 | reason\n", date(2026, 12, 1)),
        ("everything", ROW, date(2026, 12, 1)),
    ],
)
def test_a_bad_or_expired_audit_exception_fails(target, text, today):
    with pytest.raises(ValueError):
        audit_ignores.flags(target, text, today)


def test_the_committed_audit_exceptions_are_well_formed():
    text = audit_ignores.IGNORES.read_text(encoding="utf-8")
    # Expiry is the audit job's concern, so this does not start failing on a date.
    assert len(audit_ignores.flags("image", text, date.min)) == 16
    for target in ("requirements", "tools", "bootstrap", "runtime", "sandbox"):
        assert audit_ignores.flags(target, text, date.min) == []


@pytest.mark.parametrize("target", ["runtime", "sandbox"])
def test_the_image_lock_targets_are_accepted(target):
    assert target in audit_ignores.TARGETS
    row = f"{target} | PYSEC-2026-1 | x | 2027-02-28 | reason\n"
    assert audit_ignores.flags(target, row, date(2027, 2, 28)) == ["--ignore-vuln", "PYSEC-2026-1"]


# --- packaging (issue #45) ---

DOCKERFILES = {"Dockerfile": "requirements-runtime.lock", "sandbox/Dockerfile": "requirements.lock"}
DATA = "/var/lib/agentguard"


def requirement_pins(path: Path) -> list[str]:
    lines = (line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8").splitlines())
    return sorted(line for line in lines if line)


def app_pins_script() -> str:
    steps = yaml.safe_load(CI_YML)["jobs"]["audit"]["steps"]
    [script] = [s["run"] for s in steps if s.get("name") == "Check that the application list holds the runtime pins"]
    return script


@pytest.mark.parametrize(
    "change,passes",
    [("none", True), ("extras", True), ("drop", False), ("version", False), ("longer-name", False)],
)
def test_the_app_image_list_must_hold_every_runtime_pin(tmp_path, change, passes):
    source = ["fastapi==1.0", "uvicorn[standard]==2.0  # a reason", "Demo_.Name == 3.0"]
    listed = {
        "none": ["fastapi==1.0", "uvicorn==2.0", "demo-name==3.0", "pip==24.0"],
        "extras": ["FastAPI==1.0", "uvicorn==2.0", "demo.name==3.0"],
        "drop": ["fastapi==1.0", "demo-name==3.0"],
        "version": ["fastapi==1.0", "uvicorn==2.1", "demo-name==3.0"],
        "longer-name": ["xfastapi==1.0", "uvicorn==2.0", "demo-name==3.0"],
    }[change]
    (tmp_path / "requirements-runtime.in").write_text("# comment\n" + "".join(f"{x}\n" for x in source))
    (tmp_path / "app-image.txt").write_text("".join(f"{x}\n" for x in listed))
    assert (bash(app_pins_script(), cwd=tmp_path, RUNNER_TEMP=str(tmp_path)).returncode == 0) is passes


def test_the_runtime_pins_are_those_of_the_tests():
    tested = requirement_pins(ROOT / "requirements.txt")
    runtime = requirement_pins(ROOT / "requirements-runtime.in")
    assert runtime == [pin for pin in tested if not pin.startswith("pytest")]
    # The sandbox image's direct pins are tested versions too.
    assert set(requirement_pins(ROOT / "sandbox" / "requirements.txt")) <= {
        pin.replace("[standard]", "") for pin in tested
    } | set(tested)


@pytest.mark.parametrize("lock", ["requirements-runtime.lock", "sandbox/requirements.lock"])
def test_the_image_locks_hold_no_test_tools(lock):
    text = (ROOT / lock).read_text(encoding="utf-8")
    pins = re.findall(r"^([A-Za-z0-9_.-]+)==", text, flags=re.MULTILINE)
    assert pins and not {"pytest", "pytest-asyncio", "pluggy", "iniconfig"} & {p.lower() for p in pins}
    assert text.count("--hash=sha256:") >= len(pins)


@pytest.mark.parametrize("dockerfile,lock", DOCKERFILES.items())
def test_docker_installs_use_hashes_and_wheels(dockerfile, lock):
    lines = (ROOT / dockerfile).read_text(encoding="utf-8").splitlines()
    installs = [line for line in lines if "pip install" in line]
    assert installs == [
        f"RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r {lock}"
    ]
    # One base for both images, pinned by digest.
    bases = {line.split()[1] for line in lines if line.startswith("FROM ")}
    assert len(bases) == 1 and re.fullmatch(r"python:3\.11-slim@sha256:[0-9a-f]{64}", bases.pop())
    assert re.search(r"^USER (?!0\b|root\b)\S+", "\n".join(lines), flags=re.MULTILINE)
    assert "ARG " not in "\n".join(line for line in lines if "KEY" in line or "SECRET" in line)


def test_both_images_share_the_base():
    def bases(path: str) -> set[str]:
        lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
        return {line.split()[1] for line in lines if line.startswith("FROM ")}

    assert bases("Dockerfile") == bases("sandbox/Dockerfile")


def test_the_app_image_runs_the_service_as_its_own_account():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "useradd --system --uid 10001" in text
    assert "\nUSER agentguard:agentguard\n" in text
    assert text.rstrip().endswith('CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]')
    assert "ENTRYPOINT" not in text and "http://127.0.0.1:8000/health" in text
    for copied in re.findall(r"^COPY (?:--\S+ )*(.+) \S+$", text, flags=re.MULTILINE):
        for path in copied.split():
            assert path.rstrip("/") in {"requirements-runtime.lock", "VERSION", "LICENSE", "app", "core", "sandbox"}


def test_the_build_context_leaves_out_local_files():
    lines = [x for x in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines() if x and x[0] != "#"]
    # Everything is left out first; only what the image needs is let back in.
    assert lines[0] == "*"
    allowed = {x[1:].rstrip("/") for x in lines if x.startswith("!")}
    assert allowed == {"Dockerfile", "VERSION", "LICENSE", "requirements-runtime.lock", "app", "core", "sandbox"}
    for pattern in ("**/.env", "**/.env.*", "**/*.db", "**/*.db-*", "**/__pycache__"):
        assert pattern in lines


def test_the_service_definition():
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    assert set(compose["services"]) == {"agentguard"}
    service = compose["services"]["agentguard"]
    assert service["image"].startswith("${AGENTGUARD_IMAGE:?") and "latest" not in service["image"]
    assert "build" not in service
    uid, gid = service["user"].split(":")
    assert int(uid) > 0 and int(gid) > 0
    assert service["deploy"]["replicas"] == 1
    assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert "privileged" not in service and "network_mode" not in service
    assert service["ports"] == ["127.0.0.1:${AGENTGUARD_PORT:-8000}:8000"]
    environment = service["environment"]
    assert environment["AUTH_MODE"] == "required"
    for name in ("SQLITE_DB_PATH", "AUTH_DB_PATH", "LIMITS_DB_PATH", "MODEL_SETTINGS_PATH"):
        assert PurePosixPath(environment[name]).parent == PurePosixPath(DATA)
    mounts = {volume["target"]: volume for volume in service["volumes"]}
    assert set(mounts) == {DATA, "/run/secrets/agentguard"}
    assert mounts[DATA]["source"].startswith("${AGENTGUARD_DATA_DIR:?")
    assert mounts["/run/secrets/agentguard"]["read_only"] is True
    assert "docker.sock" not in (ROOT / "compose.yaml").read_text(encoding="utf-8")
    check = service["healthcheck"]["test"]
    assert check[0] == "CMD" and "http://127.0.0.1:8000/health" in check[-1]
    assert not re.search(r"(?i)authorization|bearer|api_key", " ".join(check))


def deploy(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(ROOT / "scripts" / "deploy.sh"), *args],
        cwd=ROOT, env={"PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


def test_the_release_version_agrees():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    done = deploy("--check-version", f"v{version}")
    assert done.returncode == 0, done.stderr
    assert re.search(rf"^## \[{re.escape(version)}\]", (ROOT / "CHANGELOG.md").read_text(), flags=re.MULTILINE)


@pytest.mark.parametrize("tag", ["v99.0.0", "0.1.0", "v1.2", "v01.2.3", "v1.2.3;id", "latest"])
def test_another_version_is_refused(tag):
    assert deploy("--check-version", tag).returncode == 1


@pytest.mark.parametrize("args", [[], ["deploy"], ["rollback", "extra"], ["--check-version"]])
def test_the_deploy_script_shows_its_usage(args):
    done = deploy(*args)
    assert done.returncode == 2 and "bash scripts/deploy.sh rollback" in done.stderr


def test_the_deploy_script_checks_every_build_input_for_untracked_files():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    allowed = {x[1:].rstrip("/") for x in lines if x.startswith("!")}
    script = (ROOT / "scripts" / "deploy.sh").read_text(encoding="utf-8")
    found = re.search(r"^build_inputs=\(([^)]*)\)$", script, flags=re.MULTILINE)
    assert found and set(found.group(1).split()) == allowed
    assert '--untracked-files=all -- "${build_inputs[@]}"' in script


def test_the_deploy_script_is_run_with_bash():
    # The branch may reach GitHub without its executable bit, so every documented call
    # names bash, and the file is committed as a plain file.
    mode = subprocess.run(
        ["git", "ls-files", "-s", "scripts/deploy.sh"], cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split()[0]  # fmt: skip
    assert mode == "100644"
    for name in ("README.md", "CHANGELOG.md", "docs/backup_and_restore.md", "scripts/deploy.sh"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert re.findall(r"scripts/deploy\.sh (?:v|rollback|--check)", text), name
        assert not re.search(r"(?<!bash )(?:\./)?scripts/deploy\.sh (?:v|rollback|--check)", text), name


# A stand-in for docker: one service container whose image is the file "running", and
# an image that fails to become healthy for each line of "fail".
FAKE_DOCKER = r"""#!/usr/bin/env bash
set -eu
cd "$FAKE_DOCKER_DIR"
args=" $* "
case $args in
*" compose version "*) exit 0 ;;
*" image inspect "*"org.opencontainers.image.version"*) echo "${@: -1}" | sed 's/.*://' ;;
*" image inspect "*) exit 0 ;;
*" inspect "*"State.Health"*) cat health 2>/dev/null || echo healthy ;;
*" inspect "*"Config.Image"*) cat running ;;
*" compose "*" up "*)
    printf '%s\n' "$AGENTGUARD_IMAGE" >running
    echo healthy >health
    if grep -qxF "$AGENTGUARD_IMAGE" fail 2>/dev/null; then echo unhealthy >health; exit 1; fi ;;
*" compose "*" ps "*"-q "*) if [ -s running ]; then echo cid; fi ;;
*" compose "*) exit 0 ;;
*) echo "fake docker: $*" >&2; exit 3 ;;
esac
"""


@pytest.fixture
def host(tmp_path):
    bin_dir, fake, state, data, secrets = (tmp_path / x for x in ("bin", "docker", "state", "data", "secrets"))
    for directory in (bin_dir, fake, data, secrets):
        directory.mkdir()
    data.chmod(0o700)
    (bin_dir / "docker").write_text(FAKE_DOCKER)
    (bin_dir / "curl").write_text("#!/bin/sh\nexit 0\n")
    for tool in ("docker", "curl"):
        (bin_dir / tool).chmod(0o755)
    (tmp_path / "service.env").write_text("GEMINI_API_KEY_FILE=/run/secrets/agentguard/gemini_api_key\n")
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(tmp_path), "FAKE_DOCKER_DIR": str(fake),
        "AGENTGUARD_DATA_DIR": str(data), "AGENTGUARD_DATA_UID": str(os.getuid()),
        "AGENTGUARD_ENV_FILE": str(tmp_path / "service.env"), "AGENTGUARD_SECRETS_DIR": str(secrets),
        "AGENTGUARD_DEPLOY_STATE_DIR": str(state), "AGENTGUARD_WAIT_TIMEOUT": "5",
    }  # fmt: skip

    class Host:
        def run(self, *args: str, root: Path = ROOT) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["bash", str(root / "scripts" / "deploy.sh"), *args],
                cwd=root, env=env, capture_output=True, text=True, timeout=60,
            )  # fmt: skip

        def records(self) -> tuple[str, ...]:
            def read(path: Path) -> str:
                return path.read_text().strip() if path.exists() else ""

            return tuple(read(state / name) for name in ("current", "previous", "rollback")) + (read(fake / "running"),)

        def fail(self, *images: str) -> None:
            (fake / "fail").write_text("".join(f"agentguard:{x}\n" for x in images))

    host = Host()
    host.state, host.fake, host.env, host.tmp = state, fake, env, tmp_path
    return host


def test_deploy_and_roll_back_and_forward(host):
    assert host.run("v1.0.0").returncode == 0
    assert host.run("v2.0.0").returncode == 0
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "", "agentguard:v2.0.0")
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v1.0.0", "agentguard:v2.0.0", "", "agentguard:v1.0.0")
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "", "agentguard:v2.0.0")


def test_a_failed_rollback_is_finished_by_the_retry(host):
    assert host.run("v1.0.0").returncode == 0 and host.run("v2.0.0").returncode == 0
    host.fail("v1.0.0")  # e.g. v1 cannot read the schema v2 upgraded
    done = host.run("rollback")
    assert done.returncode == 1 and "run the rollback again" in done.stderr
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "agentguard:v1.0.0", "agentguard:v1.0.0")
    host.fail()  # the operator restored v1's database
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v1.0.0", "agentguard:v2.0.0", "", "agentguard:v1.0.0")


def test_a_rollback_interrupted_after_the_switch_is_finished(host):
    assert host.run("v1.0.0").returncode == 0 and host.run("v2.0.0").returncode == 0
    (host.state / "rollback").write_text("agentguard:v1.0.0\n")
    (host.fake / "running").write_text("agentguard:v1.0.0\n")
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v1.0.0", "agentguard:v2.0.0", "", "agentguard:v1.0.0")


def test_an_interrupted_record_is_completed(host):
    assert host.run("v1.0.0").returncode == 0 and host.run("v2.0.0").returncode == 0
    (host.fake / "running").write_text("agentguard:v3.0.0\n")
    (host.state / "settle").write_text("agentguard:v3.0.0\nagentguard:v2.0.0\n")  # stopped before applying
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v3.0.0", "", "agentguard:v2.0.0")
    assert not (host.state / "settle").exists()


def test_a_rollback_interrupted_after_its_settle_is_not_reversed(host):
    assert host.run("v1.0.0").returncode == 0 and host.run("v2.0.0").returncode == 0
    # Rolled back to v1 and stopped after writing settle, before applying it.
    (host.fake / "running").write_text("agentguard:v1.0.0\n")
    (host.state / "rollback").write_text("agentguard:v1.0.0\n")
    (host.state / "settle").write_text("agentguard:v1.0.0\nagentguard:v2.0.0\n")
    done = host.run("rollback")
    assert done.returncode == 0 and "now complete" in done.stdout and "starting" not in done.stdout
    assert host.records() == ("agentguard:v1.0.0", "agentguard:v2.0.0", "", "agentguard:v1.0.0")


def test_a_failed_recovery_keeps_its_target(host):
    assert host.run("v1.0.0").returncode == 0 and host.run("v2.0.0").returncode == 0
    host.fail("v3.0.0", "v2.0.0")  # v3 migrated the ledger; v2 cannot read it either
    assert host.run("v3.0.0").returncode == 1
    assert host.run("rollback").returncode == 1
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "agentguard:v2.0.0", "agentguard:v2.0.0")
    host.fail()  # the operator restored the pre-upgrade copy
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "", "agentguard:v2.0.0")


def test_a_failed_deploy_is_recovered(host):
    assert host.run("v1.0.0").returncode == 0 and host.run("v2.0.0").returncode == 0
    host.fail("v3.0.0")
    done = host.run("v3.0.0")
    assert done.returncode == 1 and "To go back to agentguard:v2.0.0" in done.stderr
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "", "agentguard:v3.0.0")
    assert host.run("rollback").returncode == 0
    assert host.records() == ("agentguard:v2.0.0", "agentguard:v1.0.0", "", "agentguard:v2.0.0")


@pytest.mark.parametrize("line", ["GEMINI_API_KEY=abc", "gemini_api_key=abc", "export Openai_Api_Key = abc"])
def test_a_key_in_the_service_settings_is_refused(host, line):
    Path(host.env["AGENTGUARD_ENV_FILE"]).write_text(line + "\n")
    done = host.run("v1.0.0")
    assert done.returncode == 1 and "sets an API key" in done.stderr


@pytest.mark.parametrize("value", ['"{}"', "'{}'", "{}"])
def test_host_settings_may_be_quoted_and_end_in_crlf(host, value):
    checkout = host.tmp / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    (checkout / "deploy").mkdir()
    shutil.copy(ROOT / "scripts" / "deploy.sh", checkout / "scripts" / "deploy.sh")
    state = host.tmp / "from-env-file"
    (checkout / "deploy" / ".env").write_bytes(
        f"# comment\r\nAGENTGUARD_DEPLOY_STATE_DIR={value.format(state)}\r\n".encode()
    )
    del host.env["AGENTGUARD_DEPLOY_STATE_DIR"]
    done = host.run("v1.0.0", root=checkout)
    assert done.returncode == 0, done.stderr
    assert (state / "current").read_text() == "agentguard:v1.0.0\n"


def test_only_a_healthy_container_is_adopted(host):
    (host.fake / "running").write_text("agentguard:v0.9.0\n")
    (host.fake / "health").write_text("unhealthy\n")
    host.fail("v1.0.0")
    done = host.run("v1.0.0")
    assert done.returncode == 1 and "no earlier release is recorded" in done.stderr
    assert host.records()[:3] == ("", "", "")


# --- timing scale ---


@pytest.mark.parametrize("value,scale", [(None, 1.0), ("1", 1.0), ("2.5", 2.5), ("3", 3.0)])
def test_timing_scale(value, scale):
    assert parse_timing_scale(value) == scale


@pytest.mark.parametrize("value", ["", "0", "0.5", "3.1", "30", "-3", "nan", "inf", "fast"])
def test_timing_scale_out_of_range(value):
    with pytest.raises(ValueError):
        parse_timing_scale(value)
