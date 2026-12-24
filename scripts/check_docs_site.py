"""Check the rendered site before upload. Run from the repository root."""

import base64
import csv
import hashlib
import io
import json
import posixpath
from collections import Counter
from html.parser import HTMLParser
from importlib import metadata
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Page(HTMLParser):
    """Check markup, ignoring escaped examples in the documentation."""

    def __init__(self) -> None:
        super().__init__()
        self.fetches_stats = False
        self.has_repo_link = False
        self.canonical = ""
        self.ids: Counter[str] = Counter()
        self.scripts: list[str] = []
        self.configs: list[str] = []
        self.in_config = False
        self.targets: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # The theme looks for this attribute to query the GitHub API.
        if ("data-md-component", "source") in attrs:
            self.fetches_stats = True
        link = dict(attrs)
        if tag == "link" and link.get("rel") == "canonical":
            self.canonical = link.get("href") or ""
        if ident := link.get("id"):
            self.ids[ident] += 1
        if tag == "base" and "href" in link:
            raise SystemExit("Unexpected base URL in generated HTML")
        if tag == "script":
            if "src" in link:
                self.scripts.append(link["src"] or "")
            self.in_config = link.get("id") == "__config" and link.get("type") == "application/json"
        for key in ("href", "src"):
            if target := link.get(key):
                self.targets.add(target)
        if tag == "a" and link.get("href") and "md-source" in (link.get("class") or "").split():
            self.has_repo_link = True

    def handle_data(self, data: str) -> None:
        if self.in_config:
            self.configs.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self.in_config = False


def check_links(site: Path, pages: dict[Path, Page], files: set[Path]) -> None:
    """Cover navigation and downloads that Zensical's strict mode can miss."""
    # GitHub Pages serves this project under a prefix, including on the 404 page.
    base = pages[site / "index.html"].canonical
    root = urlsplit(base)
    if not root.netloc or root.scheme not in {"http", "https"} or not root.path.endswith("/"):
        raise SystemExit("Missing or invalid canonical site URL in index.html")
    for path, page in pages.items():
        url = urljoin(base, path.relative_to(site).as_posix())
        for value in sorted(page.targets):
            target = urlsplit(urljoin(url, value))
            if target.netloc != root.netloc or target.scheme not in {"http", "https"}:
                continue
            if not target.path.startswith(root.path):
                raise SystemExit(f"Link outside the site in {path}: {target.path}")
            # Compare with the output inventory. Never open a path taken from HTML.
            dest = site / unquote(target.path.removeprefix(root.path))
            if dest / "index.html" in pages:
                dest /= "index.html"
            if dest not in files:
                raise SystemExit(f"Missing link target in {path}: {target.path}")
            if (
                target.fragment
                and dest in pages
                and unquote(target.fragment) not in pages[dest].ids
            ):
                raise SystemExit(f"Missing section in {path}: {target.path}#{target.fragment}")


def check_scripts(site: Path, pages: dict[Path, Page], files: set[Path]) -> None:
    """Compare emitted JavaScript with the UI wheel installed from the docs lock."""
    try:
        # metadata.files() omits missing files. Keep the full wheel inventory.
        records = metadata.distribution("zensical-ui").read_text("RECORD")
    except metadata.PackageNotFoundError:
        raise SystemExit("Run this check in the locked documentation environment") from None
    if not records:
        raise SystemExit("Missing installed UI wheel record")
    templates = "zensical_ui/templates/"
    expected = {
        name.removeprefix(templates): digest
        for name, digest, _ in csv.reader(io.StringIO(records))
        if name.startswith(templates) and name.endswith(".js")
    }
    emitted = {p.relative_to(site).as_posix(): p for p in files if p.suffix == ".js"}
    if emitted.keys() != expected.keys():
        raise SystemExit("JavaScript inventory differs from the installed UI package")
    for name, path in emitted.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(path.read_bytes()).digest())
        if expected[name] != "sha256=" + digest.rstrip(b"=").decode():
            raise SystemExit(f"JavaScript digest mismatch in {path}")

    def script(prefix: str) -> str:
        matches = [name for name in emitted if name.startswith("assets/javascripts/" + prefix)]
        if len(matches) != 1:
            raise SystemExit(f"Expected exactly one packaged {prefix} script")
        return matches[0]

    bundle, worker = script("bundle."), script("workers/search.")
    root = urlsplit(pages[site / "index.html"].canonical).path.rstrip("/")
    for path, page in pages.items():
        # The 404 page can be served at any depth. Its URLs use the project prefix.
        base = root if path == site / "404.html" else posixpath.relpath(site, path.parent)
        try:
            config = json.loads(page.configs[0]) if len(page.configs) == 1 else None
        except ValueError:
            config = None
        if (
            not isinstance(config, dict)
            or page.ids["__config"] != 1
            or config.get("base") != base
            or config.get("search") != f"{base}/{worker}"
            or page.scripts != [f"{base}/{bundle}"]
        ):
            raise SystemExit(f"Unexpected search configuration or script URL in {path}")


def check_search(site: Path, pages: dict[Path, Page]) -> None:
    """Resolve results through the rendered page inventory, never as file paths."""
    try:
        index = json.loads((site / "search.json").read_bytes())
    except (OSError, ValueError):
        raise SystemExit("Missing or invalid search index") from None
    items = index.get("items") if isinstance(index, dict) else None
    if not isinstance(items, list) or not items:
        raise SystemExit("Missing or empty search result list")
    config = index.get("config")
    if not isinstance(config, dict) or not isinstance(config.get("separator"), str):
        raise SystemExit("Missing or invalid search separator")
    guides = {
        path.relative_to(site).as_posix().removesuffix("index.html"): page
        for path, page in pages.items()
        if path.name == "index.html"
    }
    seen: set[str] = set()
    for number, item in enumerate(items, start=1):
        location = item.get("location") if isinstance(item, dict) else None
        if not isinstance(location, str) or location in seen:
            raise SystemExit(f"Invalid or duplicate search location at result {number}")
        if not isinstance(item.get("title"), str) or not isinstance(item.get("text"), str):
            raise SystemExit(f"Invalid search content at result {number}")
        for field in ("path", "tags"):
            values = item.get(field, [])
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise SystemExit(f"Invalid search {field} at result {number}")
        seen.add(location)
        path, sep, fragment = location.partition("#")
        if path not in guides or (sep and guides[path].ids[unquote(fragment)] != 1):
            raise SystemExit(f"Missing or ambiguous target at search result {number}")
    if not guides.keys() <= seen:
        raise SystemExit("Rendered page missing from the search index")


def check(site: Path) -> None:
    if not (site / "index.html").is_file():
        raise SystemExit("Build the documentation before checking the site")
    pages = {}
    files = set()
    for path in site.rglob("*"):
        if path.is_symlink():
            raise SystemExit(f"Unexpected symbolic link in site output: {path}")
        if path.name == ".overrides" or path.parts[-2:] == ("partials", "source.html"):
            raise SystemExit(f"Theme template in site output: {path}")
        if path.is_file():
            files.add(path)
        if path.suffix == ".html":
            page = Page()
            page.feed(path.read_text(encoding="utf-8"))
            page.close()
            if page.fetches_stats:
                raise SystemExit(f"Automatic repository statistics enabled: {path}")
            if not page.has_repo_link:
                raise SystemExit(f"Missing repository link: {path}")
            pages[path] = page
    check_links(site, pages, files)
    check_scripts(site, pages, files)
    check_search(site, pages)


if __name__ == "__main__":
    check(Path("site"))
