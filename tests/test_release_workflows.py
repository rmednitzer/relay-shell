"""Drift guards for the release, SBOM and documentation workflows (A14-D7, SC-4, DOC-7).

The release path signs provenance and publishes, so the job that installs third-party
packages must not hold the OIDC/write token, tooling must be hash-locked, and a
``workflow_dispatch`` run must not be trusted from a feature branch.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[1]
WORKFLOWS = ROOT / ".github/workflows"
RELEASE = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
SBOM = yaml.safe_load((WORKFLOWS / "sbom.yml").read_text(encoding="utf-8"))
REHEARSAL = yaml.safe_load((WORKFLOWS / "release-rehearsal.yml").read_text(encoding="utf-8"))
DOCS = yaml.safe_load((WORKFLOWS / "docs.yml").read_text(encoding="utf-8"))
PIP_INSTALL = re.compile(r"\bpip install\b")


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps", []))


def _run_text(job: dict[str, Any]) -> str:
    return "\n".join(str(step.get("run", "")) for step in _steps(job))


def _pip_lines(job: dict[str, Any]) -> list[str]:
    lines = []
    for raw in _run_text(job).splitlines():
        # A continuation or comment line never starts a command.
        if PIP_INSTALL.search(raw) and not raw.lstrip().startswith("#"):
            lines.append(raw.strip())
    return lines


@pytest.mark.parametrize("workflow", [RELEASE, SBOM], ids=["release", "sbom"])
def test_every_pip_install_is_hash_locked_or_constrained(workflow: dict[str, Any]) -> None:
    found = 0
    for name, job in workflow["jobs"].items():
        for line in _pip_lines(job):
            found += 1
            assert "--upgrade pip" not in line, f"{name}: unpinned pip upgrade: {line}"
            local_project = "--no-deps" in line and (
                ('--no-build-isolation -e ".[dev]"' in line)
                or ("--no-index" in line and ".sbom-dist/*.whl" in line)
            )
            assert "--require-hashes" in line or "-c requirements.txt" in line or local_project, (
                f"{name}: pip install without hashes or constraints: {line}"
            )
    assert found, "expected pip installs in the release/SBOM workflows"


@pytest.mark.parametrize("workflow", [RELEASE, SBOM, DOCS], ids=["release", "sbom", "docs"])
def test_jobs_with_oidc_or_write_tokens_install_nothing(workflow: dict[str, Any]) -> None:
    for name, job in workflow["jobs"].items():
        perms = job.get("permissions", workflow.get("permissions", {}))
        privileged = "write" in perms.values()
        if not privileged:
            continue
        assert not _pip_lines(job), f"{name} holds OIDC/write but installs packages"
        assert not any(
            str(step.get("uses", "")).startswith("actions/setup-python") for step in _steps(job)
        ), f"{name} holds OIDC/write but sets up Python"
        assert "python -m build" not in _run_text(job)


def test_release_build_job_has_no_oidc_or_write_permission() -> None:
    perms = RELEASE["jobs"]["build"]["permissions"]
    assert perms == {"contents": "read"}


@pytest.mark.parametrize(
    "workflow", [RELEASE, SBOM, REHEARSAL], ids=["release", "sbom", "rehearsal"]
)
def test_release_jobs_cannot_read_or_write_actions_caches(workflow: dict[str, Any]) -> None:
    """Cache tokens are scoped separately from GITHUB_TOKEN, even without actions/cache."""
    assert workflow.get("cache-mode") == "none"
    for name, job in workflow["jobs"].items():
        assert job.get("cache-mode", workflow["cache-mode"]) == "none", name


@pytest.mark.parametrize("name", ["rehearse", "cross-version"])
def test_rehearsal_checks_runner_cache_mode_immediately_after_checkout(name: str) -> None:
    job = REHEARSAL["jobs"][name]
    checkout, guard = _steps(job)[:2]
    assert re.fullmatch(r"actions/checkout@[a-f0-9]{40}", checkout["uses"])
    assert checkout["with"]["persist-credentials"] is False
    assert guard["uses"] == "./.github/actions/check-cache-mode"
    assert "if" not in guard
    for scope in (REHEARSAL, job, checkout, guard):
        assert "ACTIONS_CACHE_MODE" not in scope.get("env", {})
        assert not scope.get("continue-on-error")


def test_cache_mode_action_requires_an_explicit_none() -> None:
    action = ROOT / ".github/actions/check-cache-mode"
    metadata = yaml.safe_load((action / "action.yml").read_text(encoding="utf-8"))
    assert metadata["runs"] == {"using": "node24", "main": "index.js"}
    node = shutil.which("node")
    if node is None and not os.environ.get("GITHUB_ACTIONS"):
        pytest.skip("Node.js is needed to exercise the local GitHub action")
    assert node is not None
    for mode in (None, "", "read", "write", "write-only", "unknown", "none"):
        result = subprocess.run(
            [node, action / "index.js"],
            env={} if mode is None else {"ACTIONS_CACHE_MODE": mode},
            capture_output=True,
            timeout=5,
            check=False,
        )
        assert (result.returncode == 0) == (mode == "none"), mode
        assert not result.stdout
        if mode and mode != "none":
            assert mode.encode() not in result.stderr


def test_release_builds_without_fetching_an_unpinned_backend() -> None:
    build = RELEASE["jobs"]["build"]
    text = _run_text(build)
    assert "python -m build --no-isolation" in text
    assert "--no-build-isolation" in text  # the editable dev install too
    assert "requirements-build.txt" in text
    assert "cache" not in {k for step in _steps(build) for k in step.get("with", {})}


def test_release_attests_what_publish_uploads() -> None:
    jobs = RELEASE["jobs"]
    attest_uses = [str(s.get("uses", "")) for s in _steps(jobs["attest"])]
    assert any(u.startswith("actions/download-artifact@") for u in attest_uses)
    assert any(u.startswith("actions/attest-build-provenance@") for u in attest_uses)
    assert set(jobs["attest"]["needs"]) == {"verify", "build"}
    assert "attest" in jobs["publish"]["needs"]
    assert "attest-build-provenance" not in " ".join(
        str(s.get("uses", "")) for s in _steps(jobs["build"])
    )


@pytest.mark.parametrize(
    ("workflow", "job"), [(RELEASE, "verify"), (SBOM, "sbom")], ids=["release", "sbom"]
)
def test_dispatch_is_only_trusted_from_main(workflow: dict[str, Any], job: str) -> None:
    condition = str(workflow["jobs"][job].get("if", ""))
    assert "github.event_name == 'push'" in condition
    assert "github.ref == 'refs/heads/main'" in condition


def test_sbom_runtime_environment_excludes_dev_tools_and_the_sbom_tool() -> None:
    text = _run_text(SBOM["jobs"]["sbom"])
    assert "-c requirements.txt ." in text  # constraints, not a requirements install
    assert "-r requirements.txt" not in text
    assert ".sbom-tool/bin/cyclonedx-py environment" in text  # separate venv for the tool
    assert "requirements-sbom.txt" in text
    assert "requirements/runtime-py3.14.txt" in text
    assert "--no-index --no-deps .sbom-dist/*.whl" in text


def _lock(path: str) -> dict[str, str]:
    """name -> pinned version for a ``pip-compile --generate-hashes`` file; every pin hashed."""
    text = (ROOT / path).read_text(encoding="utf-8")
    pins: dict[str, str] = {}
    for block in re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text):
        match = re.match(r"([A-Za-z0-9_.-]+)==(\S+)", block)
        if not match:
            continue
        assert "--hash=sha256:" in block, f"{path}: {match.group(1)} has no hash"
        pins[match.group(1).lower().replace("_", "-")] = match.group(2)
    return pins


def test_tooling_locks_are_fully_hashed_and_agree_with_requirements() -> None:
    constraints = {
        m.group(1).lower().replace("_", "-"): m.group(2)
        for m in re.finditer(
            r"^([A-Za-z0-9_.-]+)==(\S+)$",
            (ROOT / "requirements.txt").read_text(encoding="utf-8"),
            re.M,
        )
    }
    build, sbom = _lock("requirements-build.txt"), _lock("requirements-sbom.txt")
    assert {"build", "twine", "hatchling", "editables"} <= set(build)
    assert "cyclonedx-bom" in sbom
    for name, lock in (("requirements-build.txt", build), ("requirements-sbom.txt", sbom)):
        for package, version in lock.items():
            if package in constraints:
                # `-c requirements.txt` is applied in the same environment as the build
                # tooling, so a disagreement would silently re-pin a hash-locked package.
                assert constraints[package] == version, f"{name}: {package} drifted"


def test_pip_audit_covers_the_release_tooling_locks() -> None:
    text = (WORKFLOWS / "pip-audit.yml").read_text(encoding="utf-8")
    assert "-r requirements-build.txt" in text and "-r requirements-sbom.txt" in text
    assert "-r requirements-bootstrap.txt" in text


def test_tooling_locks_come_from_the_workflow_revision_not_the_release_checkout() -> None:
    # A workflow_dispatch recovery of an older tag checks out a commit that predates the
    # lock files, so they are fetched by SHA from the commit the workflow runs at.
    for workflow, job, lock in (
        (RELEASE, "build", "requirements-bootstrap.txt"),
        (RELEASE, "build", "requirements-build.txt"),
        (SBOM, "sbom", "requirements-bootstrap.txt"),
        (SBOM, "sbom", "requirements-build.txt"),
        (SBOM, "sbom", "requirements-sbom.txt"),
    ):
        text = _run_text(workflow["jobs"][job])
        assert f"contents/{lock}?ref=${{WORKFLOW_SHA}}" in text
        assert f'-r "$RUNNER_TEMP/{lock}"' in text
        assert f"-r {lock}" not in text


@pytest.mark.parametrize(
    ("job", "python"),
    [
        (RELEASE["jobs"]["build"], "python"),
        (SBOM["jobs"]["sbom"], ".sbom-venv/bin/python"),
        (SBOM["jobs"]["sbom"], ".sbom-builder/bin/python"),
        (SBOM["jobs"]["sbom"], ".sbom-tool/bin/python"),
    ],
)
def test_each_environment_bootstraps_pip_first(job: dict[str, Any], python: str) -> None:
    assert set(_lock("requirements-bootstrap.txt")) == {"pip"}
    installs = [line for line in _pip_lines(job) if line.startswith(python + " ")]
    assert len(installs) >= 2
    assert shlex.split(installs[0]) == [
        python,
        "-m",
        "pip",
        "install",
        "--only-binary=:all:",
        "--no-deps",
        "--force-reinstall",
        "--require-hashes",
        "-r",
        "$RUNNER_TEMP/requirements-bootstrap.txt",
    ]
    if python in {"python", ".sbom-venv/bin/python"}:
        # A dispatch for an older tag takes the other side of the profile branch.
        text = _run_text(job)
        assert text.index(installs[0]) < text.index("if [ -r requirements/")


def test_sbom_pins_the_cyclonedx_spec_version() -> None:
    text = _run_text(SBOM["jobs"]["sbom"])
    for fmt in ("JSON", "XML"):
        block = text.split(f"--of {fmt}", 1)[1].split("--output-reproducible", 1)[0]
        assert "--sv 1.5" in block, f"{fmt} SBOM does not pin spec 1.5"
    assert 'data.get("specVersion") != "1.5"' in text


@pytest.mark.parametrize("minor", ["3.12", "3.14"])
def test_complete_profiles_preserve_runtime_scope_and_direct_constraints(minor: str) -> None:
    runtime = _lock(f"requirements/runtime-py{minor}.txt")
    development = _lock(f"requirements/development-py{minor}.txt")
    assert {"mcp", "asyncssh", "pydantic", "uvicorn"} <= set(runtime)
    assert not {"pytest", "twine", "hatchling", "mypy", "pip-audit"} & set(runtime)
    assert {"pytest", "ruff", "mypy", "hatchling", "editables"} <= set(development)
    assert all(development[name] == version for name, version in runtime.items())
    constraints = dict(
        re.findall(r"^([A-Za-z0-9_.-]+)==([^\s]+)$", (ROOT / "requirements.txt").read_text(), re.M)
    )
    for name, version in constraints.items():
        normalized = name.lower().replace("_", "-")
        for profile in (runtime, development):
            if normalized in profile:
                assert profile[normalized] == version


def test_audit_tool_has_its_own_hashed_environment() -> None:
    assert {"pip", "pip-audit"} <= set(_lock("requirements-audit.txt"))
    text = (WORKFLOWS / "pip-audit.yml").read_text()
    assert ".audit-tool/bin/python -m pip install --only-binary=:all: --require-hashes" in text
    assert '.audit-tool/bin/pip-audit --path "$AUDIT_SITE_PACKAGES"' in text
    assert "--upgrade pip" not in text


def test_profile_inputs_match_the_declared_dependency_scopes() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]

    def entries(name: str) -> set[str]:
        return {
            line.strip()
            for line in (ROOT / name).read_text().splitlines()
            if line.strip() and not line.startswith("#")
        }

    assert entries("requirements/runtime.in") == set(project["dependencies"])
    assert entries("requirements/development.in") == {
        "-r runtime.in",
        "-r ../requirements-build.in",
        *project["optional-dependencies"]["dev"],
    }


def test_lock_headers_use_renovate_compatible_option_arguments() -> None:
    # Renovate's pip-compile parser rejects separated option/value tokens.
    locks = [
        *(
            ROOT / f"requirements-{name}.txt"
            for name in ("build", "sbom", "audit", "bootstrap", "docs")
        ),
        *ROOT.glob("requirements/*.txt"),
    ]
    for lock in locks:
        command = next(
            line.removeprefix("#    ")
            for line in lock.read_text().splitlines()
            if line.startswith("#    uv pip compile ")
        )
        arguments = shlex.split(command)
        assert any(arg.startswith("--python-version=") for arg in arguments), lock
        assert any(arg.startswith("--output-file=") for arg in arguments), lock
        assert "--python-version" not in arguments, lock
        assert "--output-file" not in arguments, lock


def _on(workflow: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads the bare key `on` as boolean True.
    return dict(workflow.get("on", workflow.get(True)) or {})


RELEASE_MUTATIONS = re.compile(r"\bgh release (create|upload|edit)\b|softprops/action-gh-release")


def test_only_the_gated_release_job_creates_a_github_release() -> None:
    """SC-2: no GitHub release before verify, tests, `pypi` approval and the PyPI upload."""
    creators = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, job in (doc.get("jobs") or {}).items():
            text = _run_text(job) + " ".join(str(s.get("uses", "")) for s in _steps(job))
            if RELEASE_MUTATIONS.search(text):
                creators.append((path.name, name))
    assert creators == [("release.yml", "github-release")]
    jobs = RELEASE["jobs"]
    assert set(jobs["github-release"]["needs"]) >= {"verify", "sbom", "publish"}
    assert "if" not in jobs["github-release"], "an if: could run it after a failed dependency"
    assert jobs["publish"]["environment"]["name"] == "pypi"
    assert {"verify", "build", "attest"} <= set(jobs["publish"]["needs"])
    assert jobs["github-release"]["permissions"] == {"contents": "write", "actions": "read"}
    assert "--verify-tag" in _run_text(jobs["github-release"])


def test_sbom_runs_inside_the_release_after_the_tests_and_never_on_its_own_tag_push() -> None:
    triggers = _on(SBOM)
    assert set(triggers) == {"workflow_call", "workflow_dispatch"}, "no independent tag trigger"
    caller = RELEASE["jobs"]["sbom"]
    assert caller["uses"] == "./.github/workflows/sbom.yml"
    assert set(caller["needs"]) == {"verify", "build"}
    assert caller["with"]["tag"] == "${{ needs.verify.outputs.tag }}"
    # The caller grants the ceiling; the installing job drops to a read-only token.
    assert SBOM["jobs"]["sbom"]["permissions"] == {"contents": "read"}
    attest = SBOM["jobs"]["attest"]
    assert attest["permissions"].get("contents") == "read"
    assert not _pip_lines(attest)
    for job in SBOM["jobs"].values():
        assert job.get("permissions", {}).get("contents") != "write"


@pytest.mark.parametrize("workflow", [RELEASE, SBOM], ids=["release", "sbom"])
def test_hash_locked_installs_are_binary_only(workflow: dict[str, Any]) -> None:
    """SC-6: a hash-locked install never builds an sdist (no setup.py execution)."""
    for name, job in workflow["jobs"].items():
        for line in _pip_lines(job):
            if "--require-hashes" in line:
                assert "--only-binary=:all:" in line, f"{name}: {line}"


def test_each_development_profile_is_installed_into_its_own_interpreter() -> None:
    """SC-5: a profile lock is only installed with the interpreter it was compiled for."""
    checked = 0
    for path in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, job in (doc.get("jobs") or {}).items():
            python = str((job.get("strategy") or {}).get("matrix", {}).get("python-version", ""))
            for step in _steps(job):
                if str(step.get("uses", "")).startswith("actions/setup-python@"):
                    python = str(step["with"]["python-version"])
                for match in re.finditer(
                    r"-r requirements/(?:development|runtime)-py(3\.\d+)\.txt",
                    str(step.get("run", "")),
                ):
                    checked += 1
                    if python.startswith("${{"):
                        continue  # matrix-driven; tied to the matrix by the CI tests
                    assert match.group(1) == python, f"{path.name}:{name}: {match.group(0)}"
    assert checked


def test_release_rehearsal_sets_up_each_interpreter_once() -> None:
    jobs = REHEARSAL["jobs"]
    versions = [
        str(step["with"]["python-version"])
        for step in _steps(jobs["cross-version"])
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    ]
    assert sorted(versions) == ["3.12", "3.14"]


def test_docs_build_uses_the_reviewed_lock() -> None:
    """SC-4: a pin-only update or a fallback to an unlocked install must fail."""
    lock = "requirements-docs.txt"
    source = "requirements-docs.in"
    pins = _lock(lock)
    assert {"zensical", "zensical-ui", "pymdown-extensions", "pyyaml"} <= pins.keys()
    assert {"ghp-import", "mergedeep"}.isdisjoint(pins)
    inputs = (ROOT / source).read_text(encoding="utf-8").splitlines()
    for requirement in inputs:
        if requirement and not requirement.startswith("#"):
            package, version = requirement.split("==")
            assert pins[package] == version
    bootstrap = "requirements-bootstrap.txt"
    assert {source, bootstrap, lock} <= set(_on(DOCS)["push"]["paths"])

    build = DOCS["jobs"]["build"]
    assert build["name"] == "Build documentation"
    assert build.get("permissions", DOCS["permissions"]) == {"contents": "read"}
    (setup,) = (
        s["with"] for s in _steps(build) if s.get("uses", "").startswith("actions/setup-python@")
    )
    assert {bootstrap, lock} <= set(setup["cache-dependency-path"].splitlines())
    header = (ROOT / lock).read_text(encoding="utf-8").splitlines()[1]
    assert f"uv pip compile {source} " in header
    assert f"--python-version={setup['python-version']}" in header
    assert f"--output-file={lock}" in header
    assert "python -m venv .venv-docs" in _run_text(build)
    for install, expected in zip(_pip_lines(build), (bootstrap, lock), strict=True):
        args = shlex.split(install)
        assert args[:4] == [".venv-docs/bin/python", "-m", "pip", "install"]
        assert {"--only-binary=:all:", "--require-hashes"} <= set(args)
        assert args[args.index("-r") + 1] == expected
    assert ".venv-docs/bin/python -m pip check" in _run_text(build)
    assert ".venv-docs/bin/zensical build --config-file mkdocs.yml --clean --strict" in _run_text(
        build
    )


def test_docs_check_runs_before_upload() -> None:
    config = yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
    assert config["validation"]["links"]["anchors"] == "warn"
    assert config["validation"]["links"]["not_found"] == "warn"
    # DOC-7: instant navigation could reset the scroll position after a deep link.
    assert "navigation.instant" not in config["theme"]["features"]
    script = "scripts/check_docs_site.py"
    assert script in _on(DOCS)["push"]["paths"]
    steps = _steps(DOCS["jobs"]["build"])
    build = next(i for i, s in enumerate(steps) if "zensical build" in s.get("run", ""))
    check = next(
        i for i, s in enumerate(steps) if s.get("run") == f".venv-docs/bin/python -I {script}"
    )
    upload = next(i for i, s in enumerate(steps) if "upload-pages-artifact@" in s.get("uses", ""))
    assert build < check < upload
    assert "if" not in steps[build] and not steps[build].get("continue-on-error")
    assert "if" not in steps[check] and not steps[check].get("continue-on-error")
    assert steps[upload]["with"]["path"] == "site"


def _search_markup(prefix: str) -> str:
    config = {"base": prefix, "search": f"{prefix}/assets/javascripts/workers/search.test.js"}
    return (
        f'<script id="__config" type="application/json">{json.dumps(config)}</script>'
        f'<script src="{prefix}/assets/javascripts/bundle.test.js"></script>'
    )


def _docs_check(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    # The development profile does not install the docs toolchain. Supply a
    # minimal wheel record to the isolated script without importing theme code.
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import runpy, sys; sys.path.insert(0, 'packages'); "
            "runpy.run_path(sys.argv[1], run_name='__main__')",
            ROOT / "scripts/check_docs_site.py",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


@pytest.fixture
def docs_site(tmp_path: Path) -> Path:
    site = tmp_path / "site"
    info = tmp_path / "packages/zensical_ui-1.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Name: zensical-ui\nVersion: 1\n", encoding="utf-8")
    records = []
    for name in ("bundle.test.js", "workers/search.test.js"):
        script = site / "assets/javascripts" / name
        script.parent.mkdir(parents=True, exist_ok=True)
        data = name.encode()
        script.write_bytes(data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        records.append(
            f"zensical_ui/templates/assets/javascripts/{name},sha256={digest},{len(data)}"
        )
    (info / "RECORD").write_text("\n".join(records) + "\n", encoding="utf-8")
    link = '<a href="https://example.org/" class="md-source">Repository</a>'
    canonical = '<link rel="canonical" href="https://docs.example.org/project/">'
    (site / "index.html").write_text(
        canonical + '<h1 id="home">Home</h1>' + link + _search_markup("."), encoding="utf-8"
    )
    (site / "guide").mkdir()
    (site / "guide/index.html").write_text(link + _search_markup(".."), encoding="utf-8")
    (site / "404.html").write_text(link + _search_markup("/project"), encoding="utf-8")
    items = [{"location": url, "title": "Example", "text": ""} for url in ("", "#h%6Fme", "guide/")]
    index = {"config": {"separator": " "}, "items": items}
    (site / "search.json").write_text(json.dumps(index), encoding="utf-8")
    return site


@pytest.mark.parametrize(
    ("target", "before", "after", "error"),
    [
        ("assets/javascripts/workers/search.test.js", "", None, "JavaScript inventory"),
        ("assets/javascripts/bundle.test.js", "bundle", "changed", "JavaScript digest"),
        ("extra.js", "", "unexpected", "JavaScript inventory"),
        ("index.html", "./assets/", "https://example.org/assets/", "Unexpected search"),
        ("index.html", 'src="./assets/', 'src="https://example.org/', "Unexpected search"),
        ("index.html", "<h1", '<div id="__config"></div><h1', "Unexpected search"),
        ("guide/index.html", "../assets/javascripts/workers", "../elsewhere", "Unexpected search"),
        ("404.html", "/project/assets/", "//example.org/assets/", "Unexpected search"),
        ("index.html", '"base": "."', '"base": ".."', "Unexpected search"),
        ("index.html", "__config", "unused", "Unexpected search"),
        ("index.html", "<h1", '<base href="https://example.org/"><h1', "Unexpected base"),
        ("index.html", "<h1", '<div id="home"></div><h1', "Missing or ambiguous target"),
        ("search.json", "", None, "Missing or invalid search index"),
        ("search.json", "{", "!", "Missing or invalid search index"),
        ("search.json", '"items"', '"unused"', "Missing or empty search result list"),
        ("search.json", '"separator"', '"unused"', "Missing or invalid search separator"),
        ("search.json", '"title"', '"unused"', "Invalid search content"),
        ("search.json", '"text": ""', '"text": "", "path": 0', "Invalid search path"),
        ("search.json", '"text": ""', '"text": "", "tags": [1]', "Invalid search tags"),
        ("search.json", "#h%6Fme", "#missing", "Missing or ambiguous target"),
        ("search.json", "#h%6Fme", "https://example.org/", "Missing or ambiguous target"),
        ("search.json", "#h%6Fme", "../", "Missing or ambiguous target"),
        ("search.json", "#h%6Fme", "guide/", "Invalid or duplicate search location"),
        ("search.json", '"guide/"', "null", "Invalid or duplicate search location"),
        ("search.json", "guide/", "#home", "Rendered page missing"),
    ],
)
def test_docs_check_search(
    docs_site: Path, target: str, before: str, after: str | None, error: str
) -> None:
    path = docs_site / target
    if after is None:
        path.unlink()
    elif not before:
        path.write_text(after, encoding="utf-8")
    else:
        text = path.read_text(encoding="utf-8")
        assert before in text
        path.write_text(text.replace(before, after, 1), encoding="utf-8")
    result = _docs_check(docs_site.parent)
    assert result.returncode == 1
    assert result.stderr.startswith(error), result.stderr


@pytest.mark.parametrize(
    ("path", "markup", "error"),
    [
        ("guide/index.html", '&lt;a data-md-component="source"&gt;', ""),
        (
            "index.html",
            "<p>Missing canonical</p>",
            "Missing or invalid canonical site URL in index.html",
        ),
        ("guide/index.html", '<a href="../?q=1#h%6Fme">Overview</a>', ""),
        ("guide/index.html", '<a href="/project/guide/">Guide</a>', ""),
        (
            "guide/index.html",
            '<nav><a href="../missing.md">Missing</a></nav>',
            "Missing link target in site/guide/index.html: /project/missing.md",
        ),
        (
            "guide/index.html",
            '<a href="missing.zip">Download</a>',
            "Missing link target in site/guide/index.html: /project/guide/missing.zip",
        ),
        (
            "guide/index.html",
            '<img src="/outside.png">',
            "Link outside the site in site/guide/index.html: /outside.png",
        ),
        (
            "guide/index.html",
            '<a href="../#missing">Missing</a>',
            "Missing section in site/guide/index.html: /project/#missing",
        ),
        (
            "guide/index.html",
            "<a data-md-component='source'></a>",
            "Automatic repository statistics enabled: site/guide/index.html",
        ),
        (
            ".overrides/partials/source.html",
            "template",
            "Theme template in site output: site/.overrides",
        ),
        (
            "partials/source.html",
            "template",
            "Theme template in site output: site/partials/source.html",
        ),
        ("404.html", "", "Missing repository link: site/404.html"),
    ],
)
def test_docs_check_rendered_html(docs_site: Path, path: str, markup: str, error: str) -> None:
    page = docs_site / path
    page.parent.mkdir(parents=True, exist_ok=True)
    if path == "index.html" or not markup:
        link = '<a href="https://example.org/" class="md-source">Repository</a>'
        page.write_text(link + markup if markup else "", encoding="utf-8")
    else:
        with page.open("a", encoding="utf-8") as output:
            output.write(markup)
    result = _docs_check(docs_site.parent)
    if error:
        assert result.returncode == 1
        assert result.stderr.strip() == error
    else:
        assert result.returncode == 0, result.stderr


def test_pip_audit_checks_the_docs_lock() -> None:
    audit = yaml.safe_load((WORKFLOWS / "pip-audit.yml").read_text(encoding="utf-8"))
    assert any(
        line.strip().startswith(".audit-tool/bin/pip-audit ")
        and "--require-hashes" in line
        and "--strict" in line
        and "-r requirements-docs.txt" in line
        for line in _run_text(audit["jobs"]["audit"]).splitlines()
    )
