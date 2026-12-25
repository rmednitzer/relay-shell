"""Prevent release version drift between package metadata and entry-point docs."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_release_entry_points_match_package_version() -> None:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    readme = (ROOT / "README.md").read_text()
    overview = (ROOT / "docs/index.md").read_text()
    readme_version = re.search(r"^v([0-9]+\.[0-9]+\.[0-9]+) · Python", readme, re.MULTILINE)
    assert readme_version is not None, "README release banner missing"
    assert readme_version.group(1) == version
    release = re.search(
        r"Current release: \*\*\[v([^]]+)\]"
        r"\(https://github\.com/rmednitzer/relay-shell/releases/tag/v([^)]+)\)"
        r"\*\* \((\d{4}-\d{2}-\d{2})\)",
        overview,
    )
    assert release is not None, "Website release banner missing"
    assert release.group(1) == release.group(2) == version
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert f"## [{version}] - {release.group(3)}" in changelog


def test_unreleased_labels_name_the_latest_release() -> None:
    """A version bump fails here until the guides drop the labels of what it ships."""
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    example = "Not in vX.Y.Z"  # the runbook shows how to write a label
    for page in [*sorted((ROOT / "docs").rglob("*.md")), ROOT / "README.md", ROOT / "SECURITY.md"]:
        text = page.read_text(encoding="utf-8")
        for label in re.findall(r'<span class="rs-unreleased">(.*?)</span>', text, re.DOTALL):
            assert label in (f"Not in v{version}", example), f"{page.name}: {label}"
        for named in re.findall(r"\b[Nn]ot\s+in\s+v(\d+\.\d+\.\d+)", text):
            assert named == version, f"{page.name}: not in v{named}"


def test_install_pages_name_the_latest_release() -> None:
    """A version bump fails here until these pages are updated. Remove a note on the
    dependencies of the previous release if it no longer holds."""
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    any_release = r"\bv(\d+\.\d+\.\d+)"
    patterns = {
        "getting-started.md": any_release,
        "index.md": any_release,
        "deployment.md": rf"dependency\s+locks\s+of\s+{any_release}",
    }
    for name, pattern in patterns.items():
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        assert set(re.findall(pattern, text)) <= {version}, name
    assert f"git checkout v{version}" in (ROOT / "docs/getting-started.md").read_text()


def test_versioned_trust_updates_record_the_policy_evidence() -> None:
    """Each release entry on the trust page records what its Policy section requires."""
    text = (ROOT / "docs/release-trust.md").read_text()
    sections = re.split(r"^## ", text, flags=re.MULTILINE)
    heading = r"Verification update: \d{4}-\d{2}-\d{2} — v\d+\.\d+\.\d+\n"
    versioned = [s for s in sections if re.match(heading, s)]
    assert versioned, "no versioned verification update"
    for section in versioned:
        title = section.splitlines()[0]
        object_ids = set(re.findall(r"`([0-9a-f]{40})`", section))
        assert len(object_ids) >= 2, f"{title}: tag object and commit"
        assert re.search(r"SHA256:[A-Za-z0-9+/]{43}", section), f"{title}: signer fingerprint"
        assert re.search(r"`[0-9a-f]{64}`", section), f"{title}: artifact digest"
        assert "attestation" in section, f"{title}: attestation check"


def test_parts_of_a_list_item_are_nested_on_the_site() -> None:
    """GitHub also nests what is indented less, and starts a list directly behind a paragraph.
    The site then shows the part outside its item, and the list as a part of the paragraph."""
    flat = []
    for page in sorted((ROOT / "docs").rglob("*.md")):
        items: list[int] = []  # the indents of the open items
        fence, blank, paragraph = "", True, False
        for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
            indent = len(line) - len(line.lstrip(" "))
            mark = re.match(r" *(`{3,}|~{3,})", line)
            if fence or not line.strip():
                blank = not fence
                fence = "" if mark and mark[1].startswith(fence) else fence
                paragraph = paragraph and blank
                continue
            item = re.match(r" *([-*+]|\d+[.)]) +\S", line)
            if item or mark or blank:  # a new block
                glued = item and paragraph and not blank
                while items and items[-1] >= indent:
                    items.pop()
                if glued or (items and indent - items[-1] < 4):
                    flat.append(f"{page.relative_to(ROOT)}:{number}")
                paragraph = not (item or mark or line.startswith("#"))
                items += [indent] * bool(item)
            fence, blank = mark[1] if mark else "", False
    assert flat == []
