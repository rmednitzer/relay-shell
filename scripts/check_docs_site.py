"""Check the rendered site before upload. Run from the repository root."""

from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Page(HTMLParser):
    """Check markup, ignoring escaped examples in the documentation."""

    def __init__(self) -> None:
        super().__init__()
        self.fetches_stats = False
        self.has_repo_link = False
        self.canonical = ""
        self.ids: set[str] = set()
        self.targets: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # The theme looks for this attribute to query the GitHub API.
        if ("data-md-component", "source") in attrs:
            self.fetches_stats = True
        link = dict(attrs)
        if tag == "link" and link.get("rel") == "canonical":
            self.canonical = link.get("href") or ""
        if ident := link.get("id"):
            self.ids.add(ident)
        for key in ("href", "src"):
            if target := link.get(key):
                self.targets.add(target)
        if tag == "a" and link.get("href") and "md-source" in (link.get("class") or "").split():
            self.has_repo_link = True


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


def check(site: Path) -> None:
    if not (site / "index.html").is_file():
        raise SystemExit("Build the documentation before checking the site")
    pages = {}
    files = set()
    for path in site.rglob("*"):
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


if __name__ == "__main__":
    check(Path("site"))
