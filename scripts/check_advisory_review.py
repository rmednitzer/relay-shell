"""Prepare or check a private review of the candidate and latest release, offline.

Run from a trusted checkout with a fresh origin/main. Supply the published tag
and tag object independently. A completed record is not a release approval.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAIN = "refs/remotes/origin/main"
OID = re.compile(r"[0-9a-f]{40}")
MAX_BYTES = 4 * 1024 * 1024


def git(*args: str) -> bytes:
    # Do not fetch missing objects, use replacement refs or invoke a shell.
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args],
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "",
        },
        stderr=subprocess.DEVNULL,
        timeout=15,
    )


def blob(commit: str, path: str) -> bytes:
    entry = git("ls-tree", "-l", commit, "--", path).split()
    if len(entry) != 5 or entry[:2] != [b"100644", b"blob"] or int(entry[3]) > MAX_BYTES:
        raise ValueError("expected a bounded regular file")
    return git("cat-file", "blob", entry[2].decode("ascii"))


def pins(lock: bytes) -> list[str]:
    """Accept the generated runtime format. Never resolve a requirement."""
    found: dict[str, str] = {}
    pending = ""
    for line in lock.decode().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            if pending or line.endswith("\\"):
                raise ValueError("ambiguous continuation")
            continue
        if line.endswith(" \\"):
            pending += line[:-1]
            continue
        parts = (pending + line).split()
        pending = ""
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][A-Za-z0-9.!+_-]*)", parts[0])
        if (
            not match
            or len(parts) < 2
            or any(not re.fullmatch(r"--hash=sha256:[a-f0-9]{64}", part) for part in parts[1:])
        ):
            raise ValueError("expected plain hash-locked pins")
        name = re.sub(r"[-_.]+", "-", match[1]).lower()
        if name in found:
            raise ValueError("duplicate pin")
        found[name] = match[2]
    if pending or "mcp" not in found:
        raise ValueError("incomplete runtime lock")
    return sorted(f"{name}=={version}" for name, version in found.items())


def inventory(candidate: str, tag: str, obj: str) -> dict[str, Any]:
    if (
        not OID.fullmatch(candidate)
        or not OID.fullmatch(obj)
        or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag)
    ):
        raise ValueError("expected exact object IDs and a release tag")
    ref = "refs/tags/" + tag
    main = git("rev-parse", "--verify", MAIN).strip().decode("ascii")
    if git("cat-file", "-t", candidate) != b"commit\n" or git("cat-file", "-t", obj) != b"tag\n":
        raise ValueError("expected a commit and an annotated tag")
    if (
        git("rev-parse", "--verify", ref).strip() != obj.encode()
        or int(git("cat-file", "-s", obj)) > MAX_BYTES
    ):
        raise ValueError("tag identity or size")
    raw = git("cat-file", "tag", obj)
    header = re.match(rb"object ([0-9a-f]{40})\ntype commit\ntag ([^\n]+)\n", raw)
    if not header or header[2] != tag.encode() or b"\n-----BEGIN SSH SIGNATURE-----\n" not in raw:
        raise ValueError("expected a direct SSH-signed release tag")
    release = header[1].decode("ascii")
    # Use the allowlist from the protected branch, never from either subject.
    trust = blob(main, "deploy/release-signing.pub")
    with tempfile.TemporaryDirectory() as work:
        signers = Path(work) / "signers"
        signers.write_bytes(trust)
        git("-c", f"gpg.ssh.allowedSignersFile={signers}", "verify-tag", obj)
    locks: dict[str, dict[str, Any]] = {}
    git("merge-base", "--is-ancestor", release, main)
    git("merge-base", "--is-ancestor", release, candidate)
    for subject, commit in (("candidate", candidate), ("release", release)):
        locks[subject] = {}
        minors = ("3.12", "3.14")
        files = git("ls-tree", "-z", "--name-only", f"{commit}:requirements").split(b"\0")
        profiles = {f for f in files if f.startswith(b"runtime-py") and f.endswith(b".txt")}
        if profiles != {f"runtime-py{v}.txt".encode() for v in minors}:
            raise ValueError("the supported runtime profiles changed")
        for minor in minors:
            data = blob(commit, f"requirements/runtime-py{minor}.txt")
            locks[subject][minor] = {"sha256": hashlib.sha256(data).hexdigest(), "pins": pins(data)}
    if git("rev-parse", MAIN, ref).splitlines() != [main.encode(), obj.encode()]:
        raise ValueError("references moved")
    return {
        "candidate": candidate,
        "release": release,
        "tag": tag,
        "tag_object": obj,
        "main": main,
        "signers_sha256": hashlib.sha256(trust).hexdigest(),
        "locks": locks,
    }


def template(scope: dict[str, Any]) -> dict[str, Any]:
    reviews = {}
    for subject, profiles in scope["locks"].items():
        required = {pin for profile in profiles.values() for pin in profile["pins"]}
        reviews[subject] = {
            pin: {"source": "", "outcome": "", "assessment": "", "notices": []}
            for pin in sorted(required)
        }
    return {
        "inventory": scope,
        "owner": "",
        "reviewed_on": "",
        "next_review": "",
        "reviews": reviews,
    }


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def same_keys(value: Any, expected: dict[str, Any]) -> None:
    if not isinstance(value, dict) or value.keys() != expected.keys():
        raise ValueError("missing or unexpected field")


def text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing review text")
    return value


def reference(value: Any) -> None:
    address = text(value)
    url = urlsplit(address)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.query
        or url.port == 0
        or re.search(r"[\s\x00-\x1f\x7f\\]", address)
    ):
        raise ValueError("expected a public upstream reference")


def check(path: Path, expected: dict[str, Any]) -> int:
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a local review file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("review too large")
    review = json.loads(raw.decode(), object_pairs_hook=unique)
    same_keys(review, expected)
    text(review["owner"])
    start = date.fromisoformat(text(review["reviewed_on"]))
    end = date.fromisoformat(text(review["next_review"]))
    if start.isoformat() != review["reviewed_on"] or end.isoformat() != review["next_review"]:
        raise ValueError("use calendar dates with hyphens")
    if not start <= datetime.now(UTC).date() < end:
        raise ValueError("review not current")
    if review["inventory"] != expected["inventory"]:
        raise ValueError("inventory differs")
    same_keys(review["reviews"], expected["reviews"])
    holds = 0
    for subject, required in expected["reviews"].items():
        rows = review["reviews"][subject]
        same_keys(rows, required)
        for pin, row in rows.items():
            same_keys(row, required[pin])
            reference(row["source"])
            text(row["assessment"])
            outcome = row["outcome"]
            notices = row["notices"]
            if outcome not in ("none", "reviewed", "hold") or not isinstance(notices, list):
                raise ValueError("missing outcome or notices")
            if outcome != "hold" and (outcome == "reviewed") != bool(notices):
                raise ValueError("outcome conflicts with notices")
            for notice in notices:
                same_keys(notice, {"url": "", "affected": "", "fix": ""})
                reference(notice["url"])
                text(notice["affected"])
                text(notice["fix"])
            holds += outcome == "hold"
    return holds


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True, help="full candidate commit ID")
    parser.add_argument("--release", required=True, help="latest published tag, e.g. v0.7.0")
    parser.add_argument("--tag-object", required=True, help="full annotated tag object ID")
    parser.add_argument(
        "--check", type=Path, help="validate this review instead of printing a template"
    )
    args = parser.parse_args()
    try:
        scope = inventory(args.candidate, args.release, args.tag_object)
        expected = template(scope)
        if args.check is None:
            print(json.dumps(expected, indent=2))
            return 0
        holds = check(args.check, expected)
    except (ValueError, RecursionError, OSError, subprocess.SubprocessError):
        print(
            "Review refused. Check Git identities, signed tag, locks and review fields.",
            file=sys.stderr,
        )
        return 2
    print(f"Review structure checked. Found {holds} holds. No release authorization.")
    return int(holds != 0)


if __name__ == "__main__":
    sys.exit(main())
