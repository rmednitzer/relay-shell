"""A24-D16. A complete package audit still requires an independent upstream review."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_advisory_review.py"
TODAY = datetime.now(UTC).date()
TAG = "v1.2.3"
DIGEST = hashlib.sha256(b"fixture").hexdigest()
MCP = f"mcp==1.0 \\\n    --hash=sha256:{DIGEST}\n"
EXTRA = f"extra_pkg==2.0 --hash=sha256:{DIGEST}\n"
SOURCE = "https://example.org/advisories"


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", *args],
        cwd=repo,
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        },
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "requirements", "deploy")
    git(repo, "commit", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def subjects(tmp_path: Path) -> tuple[Path, str, str]:
    if not shutil.which("ssh-keygen"):
        pytest.skip("OpenSSH is needed for the signed tag fixture")
    repo = tmp_path / "fixture"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.name", "Release fixture")
    git(repo, "config", "user.email", "release@example.org")
    key = tmp_path / "test-signing-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    git(repo, "config", "gpg.format", "ssh")
    git(repo, "config", "user.signingkey", str(key))
    (repo / "deploy").mkdir()
    (repo / "deploy/release-signing.pub").write_text(
        "release@example.org " + key.with_suffix(".pub").read_text()
    )
    locks = repo / "requirements"
    locks.mkdir()
    (locks / "runtime-py3.12.txt").write_text(MCP + EXTRA)
    newest = locks / "runtime-py3.14.txt"
    newest.write_text(MCP)
    commit(repo, "Release fixture")
    git(repo, "tag", "-s", TAG, "-m", "Signed fixture")
    obj = git(repo, "rev-parse", TAG)
    newest.write_text(MCP.replace("1.0", "1.1") + EXTRA)
    candidate = commit(repo, "Minor versions can differ")
    git(repo, "update-ref", "refs/remotes/origin/main", candidate)
    return repo, candidate, obj


def invoke(subjects, *extra: str, tag: str = TAG) -> subprocess.CompletedProcess[str]:
    repo, candidate, obj = subjects
    assert SCRIPT.is_file()
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-O",
            SCRIPT,
            "--candidate",
            candidate,
            "--release",
            tag,
            "--tag-object",
            obj,
            *extra,
        ],
        cwd=repo,
        text=True,
        capture_output=True,
        timeout=15,
    )


def filled(subjects) -> dict:
    response = invoke(subjects)
    assert response.returncode == 0, response.stderr
    review = json.loads(response.stdout)
    review["owner"] = "Release fixture"
    review["reviewed_on"] = TODAY.isoformat()
    review["next_review"] = (TODAY + timedelta(days=1)).isoformat()
    for pins in review["reviews"].values():
        for row in pins.values():
            assert row["outcome"] == ""
            row.update(source=SOURCE, outcome="none", assessment="No applicable notice in fixture")
    return review


def check(subjects, review: dict | str) -> subprocess.CompletedProcess[str]:
    path = subjects[0].parent / "review.json"
    content = review if isinstance(review, str) else json.dumps(review)
    path.write_text(content)
    result = invoke(subjects, "--check", str(path))
    assert path.read_text() == content
    assert "private-marker" not in result.stderr + result.stdout
    return result


def test_separate_subjects_include_both_locks_and_each_pin(subjects) -> None:
    repo, candidate, obj = subjects
    (repo / "requirements/runtime-py3.12.txt").write_text("dirty fixture")
    (repo / "deploy/release-signing.pub").write_text("dirty signer file")
    review = filled(subjects)
    assert review["inventory"]["candidate"] == candidate
    assert review["inventory"]["release"] == git(repo, "rev-parse", TAG + "^{}")
    assert review["inventory"]["tag_object"] == obj
    assert (
        review["inventory"]["locks"]["release"]["3.12"]["sha256"]
        == hashlib.sha256((MCP + EXTRA).encode()).hexdigest()
    )
    assert set(review["reviews"]["release"]) == {"mcp==1.0", "extra-pkg==2.0"}
    assert set(review["reviews"]["candidate"]) == {"mcp==1.1", "mcp==1.0", "extra-pkg==2.0"}
    assert check(subjects, review).returncode == 0
    pin = review["reviews"]["release"]["mcp==1.0"]
    pin.update(outcome="hold", assessment="private-marker remains unresolved")
    assert check(subjects, review).returncode == 1
    pin["outcome"] = "reviewed"
    assert check(subjects, review).returncode == 2
    pin["notices"] = [{"url": SOURCE + "/1", "affected": "<1", "fix": "1.0"}]
    assert check(subjects, review).returncode == 0
    pin["notices"][0]["fix"] = ""
    assert check(subjects, review).returncode == 2


def test_incomplete_or_stale_reviews_are_refused(subjects) -> None:
    review = filled(subjects)
    original = json.dumps(review)
    assert check(subjects, '{"owner":"private-marker",' + original[1:]).returncode == 2
    for field, wrong in (
        ("reviewed_on", (TODAY + timedelta(days=1)).isoformat()),
        ("next_review", TODAY.isoformat()),
        ("reviewed_on", TODAY.strftime("%Y%m%d")),
        ("next_review", (TODAY + timedelta(days=1)).strftime("%Y%m%d")),
        ("owner", "   "),
        ("owner", None),
    ):
        assert check(subjects, {**review, field: wrong}).returncode == 2
    for change in (
        {"source": "file:///private-marker"},
        {"source": "https://example.org:invalid/private-marker"},
        {"source": "https://foo bar/private-marker"},
        {"source": "https://example.org/?private-marker"},
        {"source": "https://example.org/\nprivate-marker"},
        {"source": "https://user:private-marker@example.org/"},
        {"outcome": "typo"},
        {"assessment": ""},
        {"notices": [{}]},
    ):
        bad = json.loads(original)
        bad["reviews"]["release"]["extra-pkg==2.0"].update(change)
        assert check(subjects, bad).returncode == 2
    for subject in ("candidate", "release"):
        bad = json.loads(original)
        del bad["reviews"][subject]["extra-pkg==2.0"]
        assert check(subjects, bad).returncode == 2
    review["inventory"]["locks"]["release"]["3.14"]["sha256"] = "0" * 64
    assert check(subjects, review).returncode == 2


def test_moved_or_untrusted_release_is_refused(subjects) -> None:
    repo, candidate, obj = subjects
    assert invoke((repo, candidate, "0" * 40)).returncode == 2
    assert invoke((repo, "HEAD", obj)).returncode == 2
    assert invoke(subjects, tag="--help").returncode == 2
    git(repo, "tag", "-a", "v2.0.0", "-m", "Unsigned")
    assert invoke((repo, candidate, git(repo, "rev-parse", "v2.0.0")), tag="v2.0.0").returncode == 2
    git(repo, "update-ref", "refs/tags/v1.2.4", obj)
    assert invoke(subjects, tag="v1.2.4").returncode == 2
    (repo / "deploy/release-signing.pub").write_text("No trusted key\n")
    changed = commit(repo, "Changed trust anchor")
    git(repo, "update-ref", "refs/remotes/origin/main", changed)
    assert invoke(subjects).returncode == 2


def test_candidate_changes_invalidate_review_and_bad_locks_stop_it(subjects) -> None:
    repo, _, obj = subjects
    review = filled(subjects)
    lock = repo / "requirements/runtime-py3.14.txt"
    lock.write_text(lock.read_text() + "# same pins, different evidence\n")
    assert check((repo, commit(repo, "Recompiled"), obj), review).returncode == 2
    for text in (
        "# empty\n",
        MCP + EXTRA + EXTRA.replace("extra_pkg", "ExTrA-pkg"),
        MCP + "private-marker==1\n",
        MCP + "-r other.txt\n",
        MCP + "# fragment \\\n" + EXTRA,
        MCP + EXTRA.replace(DIGEST, "abc"),
    ):
        lock.write_text(text)
        result = invoke((repo, commit(repo, "Malformed profile"), obj))
        assert result.returncode == 2 and "private-marker" not in result.stderr + result.stdout
    lock.unlink()
    lock.symlink_to("runtime-py3.12.txt")
    assert invoke((repo, commit(repo, "Not a file"), obj)).returncode == 2


def test_refuse_new_or_missing_interpreter_profiles(subjects) -> None:
    repo, _, obj = subjects
    locks = repo / "requirements"
    extra = locks / "runtime-py3.15.txt"
    extra.write_text(MCP)
    assert invoke((repo, commit(repo, "New profile"), obj)).returncode == 2
    extra.unlink()
    (locks / "runtime-py3.14.txt").unlink()
    assert invoke((repo, commit(repo, "Missing profile"), obj)).returncode == 2


def test_new_signed_tag_outside_main_does_not_qualify(subjects) -> None:
    repo, candidate, _ = subjects
    tag = "v2.1.0"
    (repo / "requirements/runtime-py3.12.txt").write_text(MCP)
    next_commit = commit(repo, "An unrelated release branch")
    git(repo, "tag", "-s", tag, "-m", "Unreleased fixture")
    new = git(repo, "rev-parse", tag)
    assert invoke((repo, next_commit, new), tag=tag).returncode == 2
    git(repo, "update-ref", "refs/remotes/origin/main", next_commit)
    assert invoke((repo, candidate, new), tag=tag).returncode == 2
    assert invoke((repo, next_commit, new), tag=tag).returncode == 0
