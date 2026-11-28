"""The rules of the CI workflow and tests of its scripts (issue #44).

These catch accidents. They run from the branch under test, so they cannot stop a
change that weakens them too: review every change to the CI files and to tests/.
Needs a git checkout.
"""

import configparser
import os
import re
import shutil
import subprocess
import sys
import tomllib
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
SHELL = "bash --noprofile --norc -euo pipefail {0}"
WORK_JOBS = ("test", "lint", "secrets", "audit")
INSTALL_LOCKS = ["ci/bootstrap.lock", "ci/requirements.lock"]

# What each job must still run. Removing or loosening one of these fails the tests.
COMMANDS = {
    "test": [
        "docker build -t agentguard-sandbox:latest sandbox",
        '.venv/bin/python -m pytest -c pytest.ini -rs --junitxml="$RUNNER_TEMP/junit.xml"',
        '.venv/bin/python ci/check_junit.py "$RUNNER_TEMP/junit.xml"',
    ],
    "lint": [
        ".venv/bin/ruff check --config ruff.toml --ignore-noqa .",
        ".venv/bin/python ci/check_suppressions.py .venv/bin/ruff",
        ".venv/bin/mypy --config-file mypy.ini",
        '[ "$(node -p \'process.versions.node.split(".")[0]\')" -ge 20 ]',
        "node --check app/static/console.js",
        '"$RUNNER_TEMP/actionlint/actionlint" -shellcheck= -pyflakes=',
        ".venv/bin/zizmor --offline --no-config --no-ignores --collect=all .github/workflows",
    ],
    "secrets": ['bash ci/scan_secrets.sh "$RUNNER_TEMP/gitleaks/gitleaks"'],
    "audit": [
        'bash ci/check_lock.sh "$RUNNER_TEMP/boot/bin/uv"',
        "for target in requirements tools bootstrap; do",
        '.venv/bin/pip-audit --require-hashes --disable-pip "${flags[@]}" -r "ci/$target.lock"',
        "docker build -t agentguard-sandbox:audit sandbox",
        'python3 -m pip freeze --all >"$RUNNER_TEMP/image.txt"',
        "ignores=$(.venv/bin/python ci/audit_ignores.py image)",
        '.venv/bin/pip-audit --no-deps --disable-pip "${flags[@]}" -r "$RUNNER_TEMP/image.txt"',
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
            if "if" in step or "shell" in step or "working-directory" in step:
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

    for name, commands in COMMANDS.items():
        # Whole lines, so that nothing can be put in front of a command or after it.
        lines = {line.strip() for line in run_text(jobs.get(name, {})).splitlines()}
        found += [f"{name}: missing command {command}" for command in commands if command not in lines]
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
TYPE_CHECKED = ("app/", "core/", "sandbox/", "ci/")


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
        ("    timeout-minutes: 20\n", ""),
        (CHECKOUT, "actions/checkout@v7"),
        (SETUP_PYTHON, "someone/setup-python@" + "0" * 40),
        ("          persist-credentials: false\n", "          persist-credentials: true\n"),
        ("          fetch-depth: 0\n", ""),
        ("      - name: Lint\n", "      - name: Lint\n        if: false\n"),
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


@pytest.mark.parametrize("change,passes", [("none", True), ("drop", False), ("version", False), ("empty", False)])
def test_the_image_list_must_hold_every_pinned_package(tmp_path, change, passes):
    steps = yaml.safe_load(CI_YML)["jobs"]["audit"]["steps"]
    [script] = [s["run"] for s in steps if s.get("name") == "Check that the list holds the pinned packages"]
    pins = [x for x in (ROOT / "sandbox" / "requirements.txt").read_text().splitlines() if x.strip()]
    listed = {
        "none": [*pins, "pip==24.0"],
        "drop": pins[1:],
        "version": [pins[0] + "1", *pins[1:]],
        "empty": [],
    }[change]
    (tmp_path / "image.txt").write_text("".join(f"{x}\n" for x in listed))
    assert (bash(script, RUNNER_TEMP=str(tmp_path)).returncode == 0) is passes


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
    assert set(config) == {"target-version", "line-length", "respect-gitignore", "lint"}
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
        "python_version": "3.11", "files": "app, core, sandbox", "check_untyped_defs": "True",
    }  # fmt: skip
    # The baseline: single modules, named error codes, nothing else.
    for section in set(config.sections()) - {"mypy"}:
        assert re.fullmatch(r"mypy-(app|core|sandbox)(\.\w+)+", section), section
        assert list(config[section]) == ["disable_error_code"], section


def test_secret_scan_settings():
    config = tomllib.loads((ROOT / "ci" / "gitleaks.toml").read_text(encoding="utf-8"))
    assert config == {"title": "AgentGuard", "extend": {"useDefault": True}}
    script = (ROOT / "ci" / "scan_secrets.sh").read_text(encoding="utf-8")
    assert '\nlog_opts="--full-history --diff-merges=remerge HEAD"\n' in script
    for flag in (
        "--config ci/gitleaks.toml", "--gitleaks-ignore-path .gitleaksignore", "--ignore-gitleaks-allow", "--redact",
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
    shutil.copy(ROOT / "ci" / "scan_secrets.sh", tmp_path / "ci")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false",
           "-c", "core.hooksPath=/dev/null"]  # fmt: skip
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "one"]):
        subprocess.run([*git, *command], cwd=tmp_path, check=True, capture_output=True, timeout=30)
    fake = tmp_path / "gitleaks"
    fake.write_text(f"#!/bin/sh\ncat <<'END'\n{output}\nEND\nexit {status}\n")
    fake.chmod(0o755)
    done = bash('bash ci/scan_secrets.sh "$FAKE"', cwd=tmp_path, FAKE=str(fake))
    assert (done.returncode == 0) is passes, done.stderr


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


GVISOR = "tests.test_sandboxes::test_the_guest_is_gvisor"
GVISOR_REASON = check_junit.ALLOWED_SKIPS[GVISOR]


def skipped(name: str, reason: str) -> tuple[str, str, str]:
    return (*name.split("::"), f'<skipped message="{reason}"/>')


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
        (GVISOR, GVISOR_REASON, 2),
        (GVISOR, GVISOR_REASON, 0),
    ],
    ids=["no-docker", "another-test", "base-image", "an-unlisted-skip", "count-too-low"],
)  # fmt: skip
def test_any_other_skip_fails_the_report(tmp_path, name, reason, count):
    path = report(tmp_path, [*PASSED, skipped(name, reason)], (count, 0, 0))
    assert check_junit.problems(path, floor=2, required=NEEDED)


def test_each_allowed_skip_names_a_test_and_its_reason():
    assert set(check_junit.ALLOWED_SKIPS) == {GVISOR}
    for name, reason in check_junit.ALLOWED_SKIPS.items():
        module, test = name.split("::")
        source = (ROOT / f"{module.replace('.', '/')}.py").read_text(encoding="utf-8")
        assert f"def {test}(" in source and f'reason="{reason}"' in source
    assert not set(check_junit.ALLOWED_SKIPS) & set(check_junit.REQUIRED)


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
    assert "skipped: test_sample::test_b: no daemon" in found


def test_the_floor_and_required_tests_are_set():
    assert check_junit.FLOOR > 695
    for name in ("test_e2e_presets::test_provider_contract[docker]", "test_sandboxes::test_image_is_current"):
        assert f"tests.{name}" in check_junit.REQUIRED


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
    for target in ("requirements", "tools", "bootstrap"):
        assert audit_ignores.flags(target, text, date.min) == []


# --- timing scale ---


@pytest.mark.parametrize("value,scale", [(None, 1.0), ("1", 1.0), ("2.5", 2.5), ("3", 3.0)])
def test_timing_scale(value, scale):
    assert parse_timing_scale(value) == scale


@pytest.mark.parametrize("value", ["", "0", "0.5", "3.1", "30", "-3", "nan", "inf", "fast"])
def test_timing_scale_out_of_range(value):
    with pytest.raises(ValueError):
        parse_timing_scale(value)
