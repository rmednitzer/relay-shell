"""A24-D15: artifact-bound delivery SBOMs, using the locked SBOM environment.

This is a release helper, not a relay runtime dependency or a host inventory.
It never fetches component metadata. Unknown execution dependencies stay unknown.
"""

from __future__ import annotations

import argparse
import copy
import email
import hashlib
import io
import json
import re
import subprocess
import tarfile
import uuid
import zipfile
from datetime import UTC, datetime
from email.utils import getaddresses
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

PROJECT = "https://github.com/rmednitzer/relay-shell"
NS = "http://cyclonedx.org/schema/bom/1.7"
TEMPLATE = "docs/.overrides/partials/source.html"
MAX_MEMBER = 20 * 1024 * 1024
MAX_TOTAL = 100 * 1024 * 1024
MAX_FILES = 5000
CODE_SUFFIXES = {".py", ".sh", ".js", ".ps1", ".bat", ".cmd", ".c", ".h", ".cpp", ".rs", ".go"}
# Exact MIT notice reviewed with locked zensical-ui 0.0.46 (A24-D15).
APACHE_LICENSE_SHA256 = "322f8de16b985f26f93ef7a49058aaa5862644d58661fdef59808c9c717f1fa4"
MIT_NOTICE_SHA256 = "ac044e6db7ba08069f635afc1759b0ae11a7d47f79144a4ccdd16fc94ba47d1e"
EMPTY_DEFAULTS = {
    "citations",
    "annotations",
    "properties",
    "patentAssertions",
    "lifecycles",
    "vulnerabilities",
    "formulation",
    "contact",
    "hashes",
    "provides",
    "authors",
    "components",
    "data",
    "omniborId",
    "swhid",
    "tags",
    "url",
}
METADATA_PROBE = """
import importlib.metadata as m, json, platform
keys = ('Name', 'Version', 'Author-email', 'Maintainer-email', 'Project-URL', 'Home-page')
packages = [{k: d.metadata.get_all(k, []) for k in keys} for d in m.distributions()]
print(json.dumps({'python': platform.python_version(),
                  'implementation': platform.python_implementation(), 'packages': packages}))
"""


def require(condition: Any, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def digest(body: bytes, algorithm: str = "sha512") -> str:
    return hashlib.new(algorithm, body).hexdigest()


def properties(values: dict[str, str]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in values.items()]


def canonical(value: Any, root: bool = False) -> Any:
    if isinstance(value, dict):
        return {
            k: canonical(v)
            for k, v in value.items()
            if not (root and k == "$schema") and not (k in EMPTY_DEFAULTS and v == [])
        }
    if isinstance(value, list):
        return sorted((canonical(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    return value


def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def read_json(path: Path) -> dict[str, Any]:
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_TOTAL,
        "invalid JSON input",
    )
    value = json.loads(path.read_bytes(), object_pairs_hook=no_duplicates)
    require(isinstance(value, dict), "JSON object required")
    return value


def creator(meta: dict[str, list[str]]) -> dict[str, Any]:
    for field in ("Maintainer-email", "Author-email"):
        contacts = [
            {**({"name": n} if n else {}), "email": a}
            for n, a in getaddresses(meta.get(field, []))
            if len(a) <= 1024 and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", a)
        ]
        if contacts:
            return {"contact": contacts}
    links = [
        v.split(", ", 1)[1]
        for v in meta.get("Project-URL", [])
        if v.split(", ", 1)[0].lower() in {"source", "source code", "homepage"}
    ]
    for link in links + meta.get("Home-page", []):
        parsed = urlsplit(link)
        if (
            parsed.scheme == "https"
            and parsed.hostname
            and not parsed.username
            and not parsed.password
        ):
            return {"url": [link]}
    raise ValueError("missing declared component creator")


def runtime_metadata(python: Path) -> dict[str, Any]:
    result = subprocess.run(
        [str(python), "-I", "-B", "-c", METADATA_PROBE], capture_output=True, timeout=30, check=True
    )
    require(len(result.stdout) <= 5 * 1024 * 1024, "metadata bound exceeded")
    data = json.loads(result.stdout, object_pairs_hook=no_duplicates)
    require(
        data["implementation"] == "CPython" and len(data["packages"]) <= 512,
        "unsupported runtime profile",
    )
    return data


def archive_members(path: Path) -> dict[str, tuple[bytes, int, str]]:
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_TOTAL,
        "invalid distribution",
    )
    rows: dict[str, tuple[bytes, int, str]] = {}
    total = 0

    def add(name: str, body: bytes, mode: int, modified: datetime) -> None:
        nonlocal total
        part = PurePosixPath(name)
        total += len(body)
        require(
            not part.is_absolute()
            and ".." not in part.parts
            and "\\" not in name
            and name not in rows
            and len(rows) < MAX_FILES
            and len(body) <= MAX_MEMBER
            and total <= MAX_TOTAL,
            "unsafe, duplicate or oversized member",
        )
        require(
            not body.startswith((b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c")),
            "nested archive needs new delivery review",
        )
        rows[name] = body, mode, modified.isoformat().replace("+00:00", "Z")

    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if entry.is_dir():
                    continue
                mode = entry.external_attr >> 16
                require(
                    entry.file_size <= MAX_MEMBER and mode & 0o170000 in (0, 0o100000),
                    "invalid ZIP member",
                )
                # Hatchling uses UTC for reproducible ZIP timestamps.
                add(
                    entry.filename,
                    archive.read(entry),
                    mode,
                    datetime(*entry.date_time, tzinfo=UTC),
                )
    else:
        with tarfile.open(path) as archive:
            roots = set()
            for entry in archive:
                if entry.isdir():
                    continue
                part = PurePosixPath(entry.name)
                require(
                    entry.isfile()
                    and entry.size <= MAX_MEMBER
                    and not part.is_absolute()
                    and ".." not in part.parts
                    and len(part.parts) > 1,
                    "invalid tar member",
                )
                roots.add(part.parts[0])
                require(len(roots) == 1, "ambiguous source root")
                stream = archive.extractfile(entry)
                require(stream is not None, "unreadable member")
                add(
                    str(PurePosixPath(*part.parts[1:])),
                    stream.read(MAX_MEMBER + 1),
                    entry.mode,
                    datetime.fromtimestamp(entry.mtime, UTC),
                )
    require(rows, "empty distribution")
    return rows


def executable(name: str, body: bytes, mode: int) -> bool:
    return (
        bool(mode & 0o111)
        or Path(name).suffix in CODE_SUFFIXES
        or name == TEMPLATE
        or body.startswith((b"#!", b"\x7fELF", b"MZ"))
    )


def file_properties(name: str, *, code: bool = False, archive: bool = False) -> dict[str, str]:
    return {
        "bsi:component:filename": name,
        "bsi:component:executable": "executable" if code else "non-executable",
        "bsi:component:archive": "archive" if archive else "no archive",
        "bsi:component:structured": "structured" if archive else "unstructured",
    }


def envelope(root: dict[str, Any], created: str) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "metadata": {"timestamp": created, "manufacturer": {"url": [PROJECT]}, "component": root},
    }


def lock_versions(path: Path) -> dict[str, str]:
    result = {}
    for block in re.split(r"\n(?=[A-Za-z0-9_.-]+==)", path.read_text()):
        match = re.match(r"([A-Za-z0-9_.-]+)==([^\s\\]+)", block)
        if match:
            key = canonicalize_name(match[1])
            require(key not in result and "--hash=sha256:" in block, "invalid profile lock")
            result[key] = match[2]
    require(result, "empty profile lock")
    return result


def delivery(
    path: Path,
    tag: str,
    created: str,
    packages: dict[str, Any],
    python: str,
    runtime_lock: dict[str, str],
    backend: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    members = archive_members(path)
    wheel = path.suffix == ".whl"
    names = [n for n in members if n.endswith(".dist-info/METADATA")] if wheel else ["PKG-INFO"]
    require(len(names) == 1 and names[0] in members, "ambiguous package metadata")
    meta = email.message_from_bytes(members[names[0]][0])
    require(
        meta["Name"] == "relay-shell"
        and Version(meta["Version"]) == Version(tag[1:])
        and meta["License-Expression"] == "Apache-2.0"
        and set(meta.get_all("License-File", [])) == {"LICENSE", "NOTICE"},
        "unreviewed project identity/license metadata",
    )
    for name in ("LICENSE", "NOTICE"):
        matches = (
            [n for n in members if n.endswith(".dist-info/licenses/" + name)] if wheel else [name]
        )
        require(
            len(matches) == 1 and matches[0] in members and members[matches[0]][0],
            "missing delivered license notice",
        )
    license_name = (
        next(n for n in members if n.endswith(".dist-info/licenses/LICENSE"))
        if wheel
        else "LICENSE"
    )
    require(
        digest(members[license_name][0], "sha256") == APACHE_LICENSE_SHA256,
        "unreviewed project license text",
    )
    if not wheel:
        require(
            "docs/.overrides/LICENSE" in members and TEMPLATE in members, "missing template notice"
        )
        require(
            digest(members["docs/.overrides/LICENSE"][0], "sha256") == MIT_NOTICE_SHA256
            and b"Zensical UI 0.0.46" in members[TEMPLATE][0],
            "unreviewed template license",
        )
    require(SpecifierSet(meta["Requires-Python"]).contains(python), "unsupported interpreter")
    ref = "urn:relay:delivery:" + digest(path.read_bytes(), "sha256")
    license_expression = "Apache-2.0" if wheel else "Apache-2.0 AND MIT"
    root = {
        "type": "application",
        "bom-ref": ref,
        "name": meta["Name"],
        "version": meta["Version"],
        "manufacturer": {"url": [PROJECT]},
        "hashes": [{"alg": "SHA-512", "content": digest(path.read_bytes())}],
        "licenses": [{"expression": license_expression, "acknowledgement": "concluded"}],
        "properties": properties(
            {
                **file_properties(path.name, archive=True),
                "bsi:component:effectiveLicence": license_expression,
                "cdx:relay-shell:scope": (
                    "package delivery and declared runtime/build profile; "
                    "not a host or optional helper execution inventory"
                ),
            }
        ),
        "components": [],
    }
    census = []
    for name, (body, mode, modified) in members.items():
        code = executable(name, body, mode)
        census.append(
            {
                "path": name,
                "bytes": len(body),
                "sha512": digest(body),
                "member_mtime_utc": modified,
                "code_component": code,
            }
        )
        if not code:
            continue
        expression = "Apache-2.0 AND MIT" if name == TEMPLATE else "Apache-2.0"
        headers = re.findall(
            r"(?m)^\s*(?:#|//|/\*|\*)\s*SPDX-License-Identifier:\s*([^\r\n*]+)",
            body.decode("utf-8", "replace"),
        )
        require(
            all(h.strip() in expression.split(" AND ") for h in headers), "unreviewed file license"
        )
        root["components"].append(
            {
                "type": "file",
                "bom-ref": ref + ":file:" + digest(name.encode(), "sha256"),
                "name": PurePosixPath(name).name,
                "version": modified,
                "manufacturer": {"url": [PROJECT]},
                "hashes": [{"alg": "SHA-512", "content": digest(body)}],
                "licenses": [{"expression": expression, "acknowledgement": "concluded"}],
                "properties": properties(
                    {
                        **file_properties(PurePosixPath(name).name, code=True),
                        "bsi:component:effectiveLicence": expression,
                        "cdx:relay-shell:archive-path": name,
                        "cdx:relay-shell:version-basis": (
                            "archive member mtime; reproducible packaging epoch, "
                            "not source authoring time"
                        ),
                        "cdx:relay-shell:license-basis": (
                            "project LICENSE/NOTICE; source template additionally "
                            "retains Zensical UI MIT notice"
                        ),
                    }
                ),
            }
        )
    outside = []
    env = {
        "extra": "",
        "python_version": ".".join(python.split(".")[:2]),
        "python_full_version": python,
    }
    for text in meta.get_all("Requires-Dist", []):
        req = Requirement(text)
        if req.marker and not req.marker.evaluate(env):
            continue
        name = canonicalize_name(req.name)
        package = packages[name]
        version = package["Version"][0]
        require(
            version == runtime_lock[name] and req.specifier.contains(version, prereleases=True),
            "dependency/profile mismatch",
        )
        outside.append(
            {
                "type": "library",
                "bom-ref": f"pkg:pypi/{name}@{version}",
                "purl": f"pkg:pypi/{name}@{version}",
                "name": package["Name"][0],
                "version": version,
                "manufacturer": creator(package),
            }
        )
    outside.append(
        {
            "type": "platform",
            "bom-ref": f"pkg:generic/cpython@{python}",
            "purl": f"pkg:generic/cpython@{python}",
            "name": "CPython",
            "version": python,
            "manufacturer": {"url": ["https://www.python.org/"]},
            "properties": properties(
                {
                    "cdx:relay-shell:requires-python": meta["Requires-Python"],
                    "cdx:relay-shell:version-basis": (
                        "actual qualified runtime, not a minimum patch version"
                    ),
                }
            ),
        }
    )
    if not wheel:
        outside.append(
            {
                "type": "library",
                "bom-ref": f"pkg:pypi/hatchling@{backend}",
                "purl": f"pkg:pypi/hatchling@{backend}",
                "name": "hatchling",
                "version": backend,
                "manufacturer": {"url": ["https://hatch.pypa.io/latest/"]},
                "properties": properties(
                    {
                        "cdx:relay-shell:phase": (
                            "build; first external backend from workflow build lock"
                        )
                    }
                ),
            }
        )
    data = envelope(root, created)
    data["components"] = outside
    data["dependencies"] = [{"ref": ref, "dependsOn": [c["bom-ref"] for c in outside]}]
    data["compositions"] = [
        {"aggregate": "complete", "assemblies": [ref]},
        {
            "aggregate": "unknown",
            "dependencies": [ref, *[c["bom-ref"] for c in root["components"]]],
        },
    ]
    return data, census


def validate_graph(data: dict[str, Any]) -> None:
    pending = [data["metadata"]["component"], *data.get("components", [])]
    components = []
    while pending:
        require(len(components) < MAX_FILES, "component bound exceeded")
        component = pending.pop()
        components.append(component)
        pending.extend(component.get("components", []))
    refs = [c["bom-ref"] for c in components]
    require(len(refs) == len(set(refs)), "duplicate component reference")
    nodes = set()
    for row in data.get("dependencies", []):
        require(
            row["ref"] in refs
            and row["ref"] not in nodes
            and set(row.get("dependsOn", [])) <= set(refs),
            "invalid dependency graph",
        )
        nodes.add(row["ref"])
    for row in data.get("compositions", []):
        for field in ("assemblies", "dependencies"):
            require(set(row.get(field, [])) <= set(refs), "invalid composition reference")


def xml_relationships(xml: ET.Element, data: dict[str, Any]) -> None:
    """Preserve explicit unknowns omitted by python-lib 11.14.0's model.

    Its normal outputter adds empty external dependency leaves and omits
    compositions. Replace only these structures using the source assertions.
    Everything else must survive the independent parse/comparison below.
    """
    for name in ("dependencies", "compositions"):
        existing = xml.find(f"{{{NS}}}{name}")
        if existing is not None:
            xml.remove(existing)
    graph = ET.SubElement(xml, f"{{{NS}}}dependencies")
    for row in data.get("dependencies", []):
        node = ET.SubElement(graph, f"{{{NS}}}dependency", {"ref": row["ref"]})
        for ref in row.get("dependsOn", []):
            ET.SubElement(node, f"{{{NS}}}dependency", {"ref": ref})
    comp = ET.SubElement(xml, f"{{{NS}}}compositions")
    for row in data.get("compositions", []):
        require(set(row) <= {"aggregate", "assemblies", "dependencies"}, "unsupported composition")
        node = ET.SubElement(comp, f"{{{NS}}}composition")
        ET.SubElement(node, f"{{{NS}}}aggregate").text = row["aggregate"]
        for field, item in (("assemblies", "assembly"), ("dependencies", "dependency")):
            if field in row:
                items = ET.SubElement(node, f"{{{NS}}}{field}")
                for ref in row[field]:
                    ET.SubElement(items, f"{{{NS}}}{item}", {"ref": ref})
    xml.find(f"{{{NS}}}metadata/{{{NS}}}timestamp").text = data["metadata"]["timestamp"]


def render(data: dict[str, Any]) -> tuple[str, str]:
    # Imports are confined to the separate locked tool environment; unit tests
    # of archive/profile policy do not add these packages to the runtime/dev lock.
    from cyclonedx.model.bom import Bom
    from cyclonedx.output import make_outputter
    from cyclonedx.schema import OutputFormat, SchemaVersion
    from cyclonedx.validation import make_schemabased_validator

    validate_graph(data)
    model = Bom.from_json(copy.deepcopy(data))
    require(model is not None, "model import failed")
    raw = make_outputter(model, OutputFormat.XML, SchemaVersion.V1_7).output_as_string()
    xml = ET.fromstring(raw)
    xml_relationships(xml, data)
    ET.register_namespace("", NS)
    encoded = ET.tostring(xml, encoding="unicode", xml_declaration=True) + "\n"
    encoded_json = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    for fmt, text in ((OutputFormat.JSON, encoded_json), (OutputFormat.XML, encoded)):
        require(
            make_schemabased_validator(fmt, SchemaVersion.V1_7).validate_str(text) is None,
            "CycloneDX 1.7 schema refused",
        )
    # Read actual XML bytes. Do not copy the JSON assertions over lost fields.
    parsed = ET.fromstring(encoded)
    back = Bom.from_xml(io.StringIO(encoded))
    require(back is not None, "XML import failed")
    observed = json.loads(
        make_outputter(back, OutputFormat.JSON, SchemaVersion.V1_7).output_as_string()
    )
    observed["dependencies"] = [
        {
            "ref": node.get("ref"),
            **({"dependsOn": [c.get("ref") for c in node]} if len(node) else {}),
        }
        for node in parsed.findall("./{*}dependencies/{*}dependency")
    ]
    observed["compositions"] = [
        {
            "aggregate": node.findtext("{*}aggregate"),
            **{
                field: [child.get("ref") for child in node.find("{*}" + field)]
                for field in ("assemblies", "dependencies")
                if node.find("{*}" + field) is not None
            },
        }
        for node in parsed.findall("./{*}compositions/{*}composition")
    ]
    observed["metadata"]["timestamp"] = parsed.findtext("./{*}metadata/{*}timestamp")
    require(
        canonical(data, True) == canonical(observed, True), "populated field loss in JSON/XML pair"
    )
    return encoded_json, encoded


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "runtime-json",
        "runtime-python",
        "runtime-lock",
        "build-lock",
        "dist-dir",
        "output-dir",
    ):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--tag", required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+([+.-][0-9A-Za-z.-]+)?", args.tag), "invalid tag")
    runtime = runtime_metadata(args.runtime_python)
    minor = ".".join(runtime["python"].split(".")[:2])
    require(args.runtime_lock.name == f"runtime-py{minor}.txt", "wrong interpreter/profile lock")
    packages = {}
    for item in runtime["packages"]:
        name = canonicalize_name(item["Name"][0])
        require(name not in packages, "duplicate installed distribution")
        packages[name] = item
    created = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    inventory = read_json(args.runtime_json)
    require(inventory.get("specVersion") == "1.7", "runtime format refused")
    root = inventory["metadata"]["component"]
    require(
        root["name"] == "relay-shell" and Version(root["version"]) == Version(args.tag[1:]),
        "runtime identity refused",
    )
    inventory["serialNumber"] = "urn:uuid:" + str(uuid.uuid4())
    inventory["metadata"].update({"timestamp": created, "manufacturer": {"url": [PROJECT]}})
    for component in [root, *inventory["components"]]:
        meta = packages[canonicalize_name(component["name"])]
        require(
            meta["Version"] == [component["version"]], "inventory attribution identity mismatch"
        )
        component["manufacturer"] = creator(meta)
    inventory["compositions"] = [{"aggregate": "incomplete", "dependencies": [root["bom-ref"]]}]
    outputs = {}
    stem = "relay-shell-" + args.tag
    for fmt, body in zip(("json", "xml"), render(inventory), strict=True):
        outputs[f"{stem}.cdx.{fmt}"] = body
    receipt: dict[str, Any] = {
        "profile_version": 1,
        "compiled_utc": created,
        "dependency_scope": (
            "declared package profile; overall helper/dynamic execution dependencies unknown"
        ),
        "runtime_lock_sha256": digest(args.runtime_lock.read_bytes(), "sha256"),
        "build_lock_sha256": digest(args.build_lock.read_bytes(), "sha256"),
        "artifacts": [],
    }
    runtime_lock, build_lock = lock_versions(args.runtime_lock), lock_versions(args.build_lock)
    wheel_profile = None
    wheel_notice = None
    for glob, label in (("*.whl", "wheel"), ("*.tar.gz", "source")):
        paths = list(args.dist_dir.glob(glob))
        require(len(paths) == 1, "ambiguous distribution input")
        path = paths[0]
        data, census = delivery(
            path,
            args.tag,
            created,
            packages,
            runtime["python"],
            runtime_lock,
            build_lock["hatchling"],
        )
        notice = (
            next(
                row["sha512"]
                for row in census
                if row["path"].endswith(".dist-info/licenses/NOTICE")
                if label == "wheel"
            )
            if label == "wheel"
            else next(row["sha512"] for row in census if row["path"] == "NOTICE")
        )
        if label == "source":
            require(
                notice == wheel_notice
                and canonical(
                    [c for c in data["components"] if canonicalize_name(c["name"]) != "hatchling"]
                )
                == wheel_profile,
                "wheel/source declaration mismatch",
            )
        if label == "wheel":
            wheel_profile = canonical(data["components"])
            wheel_notice = notice
            refs = [
                r for r in root.get("externalReferences", []) if r.get("type") == "distribution"
            ]
            require(
                any(
                    r.get("url") == path.name
                    and {"alg": "SHA-256", "content": digest(path.read_bytes(), "sha256")}
                    in r.get("hashes", [])
                    for r in refs
                ),
                "inventory/release wheel binding refused",
            )
        for fmt, body in zip(("json", "xml"), render(data), strict=True):
            outputs[f"{stem}.{label}.cdx.{fmt}"] = body
        outputs[f"{stem}.{label}.files.json"] = json.dumps(census, indent=2) + "\n"
        receipt["artifacts"].append(
            {
                "file": path.name,
                "sha256": digest(path.read_bytes(), "sha256"),
                "sha512": digest(path.read_bytes()),
                "files": len(census),
                "code_components": len(data["metadata"]["component"]["components"]),
            }
        )
    # Fail before any final output is staged. Only reviewed relative names go
    # to the uploader; a failed check cannot leave a partial new asset set.
    for body in outputs.values():
        require(
            not re.search(r"\bfile:/", body, re.I) and str(Path.cwd()) not in body,
            "unshareable path in SBOM",
        )
    receipt["outputs"] = {name: digest(body.encode(), "sha256") for name, body in outputs.items()}
    outputs[f"{stem}.sbom-receipt.json"] = json.dumps(receipt, indent=2) + "\n"
    require(args.output_dir.is_dir(), "output directory required")
    for name in outputs:
        destination = args.output_dir / name
        require(not destination.exists(), "refusing existing output")
    for name, body in outputs.items():
        with (args.output_dir / name).open("x", encoding="utf-8") as output:
            output.write(body)


if __name__ == "__main__":
    main()
