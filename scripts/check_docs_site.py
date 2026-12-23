"""Check the rendered Material site before upload. Run from the repository root."""

from html.parser import HTMLParser
from pathlib import Path


class Page(HTMLParser):
    """Check markup, ignoring escaped examples in the documentation."""

    def __init__(self) -> None:
        super().__init__()
        self.fetches_stats = False
        self.has_repo_link = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # Material's JavaScript looks for this attribute to query the GitHub API.
        if ("data-md-component", "source") in attrs:
            self.fetches_stats = True
        if tag == "a":
            link = dict(attrs)
            if link.get("href") and "md-source" in (link.get("class") or "").split():
                self.has_repo_link = True


def check(site: Path) -> None:
    if not (site / "index.html").is_file():
        raise SystemExit("Build the documentation before checking the site")
    for path in site.rglob("*"):
        if path.name == ".overrides" or path.parts[-2:] == ("partials", "source.html"):
            raise SystemExit(f"Theme template in site output: {path}")
        if path.suffix == ".html":
            page = Page()
            page.feed(path.read_text(encoding="utf-8"))
            page.close()
            if page.fetches_stats:
                raise SystemExit(f"Automatic repository statistics enabled: {path}")
            if not page.has_repo_link:
                raise SystemExit(f"Missing repository link: {path}")


if __name__ == "__main__":
    check(Path("site"))
