"""Dependency floors must cover upstream requirements and security fixes (A14-D14, SEC-3)."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from importlib.metadata import requires, version
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent


def _floor(req: Requirement) -> Version | None:
    floors = [Version(s.version) for s in req.specifier if s.operator in (">=", "==", "~=", ">")]
    return max(floors) if floors else None


def _declared() -> dict[str, Requirement]:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    out: dict[str, Requirement] = {}
    for dep in cfg["project"]["dependencies"]:
        req = Requirement(dep)
        out[req.name.lower()] = req
    return out


def _required_by(package: str) -> dict[str, Requirement]:
    out: dict[str, Requirement] = {}
    for dep in requires(package) or []:
        req = Requirement(dep)
        if req.marker is not None and not req.marker.evaluate({"extra": ""}):
            continue
        out.setdefault(req.name.lower(), req)
    return out


@pytest.mark.parametrize("package", ["mcp", "pydantic-settings", "asyncssh"])
def test_declared_floors_cover_what_dependencies_require(package: str) -> None:
    declared = _declared()
    for name, upstream in _required_by(package).items():
        mine = declared.get(name)
        up_floor = _floor(upstream)
        if mine is None or up_floor is None:
            continue
        my_floor = _floor(mine)
        assert my_floor is not None, f"{name} has no lower bound but {package} needs {up_floor}"
        assert my_floor >= up_floor, (
            f"pyproject allows {name}>={my_floor} but {package} {version(package)} "
            f"requires {name}>={up_floor}"
        )


@pytest.mark.parametrize(
    ("package", "minimum"),
    [
        ("mcp", "2.4.0"),  # Public clients can revoke without sending a secret.
        ("pydantic", "2.14.2"),  # JSON and aliased field validation fixes.
        ("starlette", "1.11.2"),  # Form parsing and routing fixes.
        ("pyjwt", "2.15.0"),  # JWK consistency and payload parsing fixes.
        ("python-multipart", "0.0.36"),  # Form parsing and upload path fixes.
        ("anyio", "4.14.2"),  # TLS hostname and worker fixes.
    ],
)
def test_wheel_requirements_cover_runtime_fixes(package: str, minimum: str) -> None:
    # A wheel install can resolve versions independently of the profile locks.
    requirement = _declared()[package]
    floor = _floor(requirement)
    assert floor is not None and floor >= Version(minimum)
    assert Version(version(package)) in requirement.specifier


def test_http_extra_is_an_empty_alias() -> None:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert cfg["project"]["optional-dependencies"]["http"] == []


def _lint(source: str) -> list[tuple[str, str]]:
    """Run the actual project rules on text only. Never execute the sample."""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-m",
            "ruff",
            "check",
            "--config",
            "pyproject.toml",
            "--no-cache",
            "--output-format=json",
            "--stdin-filename",
            "src/relay_shell/fixture.py",
            "-",
        ],
        input=source,
        cwd=ROOT,
        timeout=15,
        capture_output=True,
        text=True,
    )
    assert result.returncode in (0, 1), result.stderr
    return [(row["code"], row["message"]) for row in json.loads(result.stdout)]


@pytest.mark.parametrize("name", ["open_process", "run_process"])
def test_anyio_process_launch_is_banned_by_project_rules(name: str) -> None:
    for source in (
        f"import anyio\n\nanyio.{name}(['example'])\n",
        f"import anyio as io\n\nio.{name}(['example'])\n",
        f"from anyio import {name} as launch\n\nlaunch(['example'])\n",
    ):
        (finding,) = _lint(source)
        assert finding[0] == "TID251" and f"anyio.{name}" in finding[1]


def test_anyio_cancellation_and_ssh_processes_remain_available() -> None:
    assert not _lint(
        "import anyio\n\n\n"
        "async def invoke(app):\n"
        "    with anyio.CancelScope():\n"
        "        await anyio.lowlevel.checkpoint()\n"
        "        await app.ssh.open_process('example')\n"
    )
