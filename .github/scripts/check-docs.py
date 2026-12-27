"""Checks the docs site in docs/, and the links and C# in README.md. Run it from anywhere: python3 .github/scripts/check-docs.py

It fails if
- a page has a broken link, a repeated id, unbalanced HTML, an image with no alt text, or another menu than the other pages
- a page or the stylesheet loads anything from another site
- a link to this repository on GitHub names a file or heading that is not there
- a C# example is not in the file that it names, spaces aside. A line "// ..." marks something left out
- a C# example in README.md is not in docs/code, samples or tests."""
import pathlib
import re
import sys
from html.parser import HTMLParser
from urllib.parse import unquote

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
BADGES = ("https://github.com/magna-nz/zeroproofly/actions/workflows/", "https://img.shields.io/badge/")  # The only outside images, and only in the README.
GITHUB = re.compile(r"https://github\.com/magna-nz/zeroproofly/(?:blob|tree)/main/([^#?]+)(?:#(.+))?$")
LANGUAGES = {"language-csharp", "language-bash", "language-json", "language-html", "language-text"}
VOID = {"meta", "link", "img", "br", "hr", "input", "source"}
LOADS = {("img", "src"), ("script", "src"), ("source", "src"), ("source", "srcset"), ("img", "srcset"), ("iframe", "src"), ("video", "src"), ("link", "href")}


def outside_styles(text):
    return re.findall(r"""(?i)(?:url\(\s*|@import\s+)["']?((?:[a-z]+:)?//[^"')\s]+)""", text)


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids, self.links, self.open, self.errors, self.examples, self.example = set(), [], [], [], [], None
        self.text = path.read_text(encoding="utf-8")
        self.feed(self.text)
        self.errors += [f"<{tag}> is never closed" for tag in self.open]
        self.errors += [f"loads something from another site: {url}" for url in outside_styles(self.text)]

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag not in VOID:
            self.open.append(tag)
        self.example = None
        if tag == "code" and self.open[-2:-1] == ["pre"] and (attrs.get("class") or "") not in LANGUAGES:
            self.errors.append(f"the code at line {self.getpos()[0]} has an unknown language: {attrs.get('class')}")
        if attrs.get("class") == "language-csharp":
            if "data-source" not in attrs:
                self.errors.append(f"the C# at line {self.getpos()[0]} does not say which file it is from")
            self.example = [attrs.get("data-source"), ""]
            self.examples.append(self.example)
        if "id" in attrs:
            if attrs["id"] in self.ids:
                self.errors.append(f"id '{attrs['id']}' is used twice")
            self.ids.add(attrs["id"])
        for name in ("href", "src", "srcset"):
            if name in attrs:
                self.links.append(attrs[name])
                if (tag, name) in LOADS and re.match(r"(?:[a-z]+:)?//", attrs[name], re.I):
                    self.errors.append(f"loads something from another site: {attrs[name]}")
        if tag == "img" and "alt" not in attrs:
            self.errors.append("an image has no alt text")

    def handle_data(self, data):
        if self.example:
            self.example[1] += data

    def handle_endtag(self, tag):
        self.example = None
        if not self.open or self.open.pop() != tag:
            self.errors.append(f"unexpected </{tag}> at line {self.getpos()[0]}")


def squeeze(text):
    return re.sub(r"\s", "", text)


def missing_parts(example, sources):
    """The parts of an example that are in none of the sources. All parts must be in the same one, in order."""
    parts = [part for part in map(squeeze, re.split(r"(?m)^\s*// \.\.\.\s*$", example)) if part]
    if not parts:
        return ["it is empty"]
    worst = parts
    for source in map(squeeze, (re.sub(r"(?s)/\*.*?\*/", "", source) for source in sources)):
        at, missing = 0, []
        for part in parts:
            found = source.find(part, at)
            if found < 0:
                missing.append(part)
            else:
                at = found + len(part)
        if len(missing) < len(worst) or not missing:
            worst = missing
    return worst


def headings(path):
    """The anchors that GitHub gives to a Markdown file's headings."""
    seen, anchors = {}, set()
    text = re.sub(r"(?ms)^```.*?^```", "", path.read_text(encoding="utf-8"))
    for title in re.findall(r"(?m)^#{1,6}\s+(.+?)\s*#*$", text):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(f"{slug}-{count}" if count else slug)
    return anchors


def repository_error(name, fragment):
    target = (ROOT / unquote(name)).resolve()
    if not target.is_relative_to(ROOT) or not target.exists():
        return "missing file"
    if fragment and target.suffix == ".md" and fragment not in headings(target):
        return "missing heading"
    return None


def check_pages():
    pages = {path: Page(path) for path in sorted(DOCS.glob("*.html"))}
    errors = [] if pages else ["no pages found"]
    menus = {}
    for path, page in pages.items():
        menu = re.search(r'<nav class="sidebar".*?</nav>', page.text, re.S)
        menu = re.sub(r' aria-current="page"|<ul class="sub-nav">.*?</ul>', "", menu[0], flags=re.S) if menu else ""
        menus.setdefault(menu, []).append(path.name)
        if f'<a href="{path.name}" aria-current="page">' not in page.text:
            errors.append(f"{path.name}: its own link in the menu is missing or not marked")
    if len(menus) > 1:
        errors.append("the pages have different menus: " + " / ".join(", ".join(names) for names in menus.values()))
    for path, page in pages.items():
        errors += [f"{path.name}: {error}" for error in page.errors]
        for source, text in page.examples:
            if source is None:
                continue
            file = ROOT / source
            sources = [file.read_text(encoding="utf-8")] if file.is_file() else []
            errors += [f"{path.name}: an example is not in {source}: {part[:60]}" for part in missing_parts(text, sources)]
        for link in page.links:
            if github := GITHUB.match(link):
                if error := repository_error(*github.groups()):
                    errors.append(f"{path.name}: {error} {link}")
                continue
            if link.startswith(("https://", "mailto:")):
                continue
            file, _, fragment = link.partition("#")
            target = (path.parent / file).resolve() if file else path
            if not target.is_file() or not target.is_relative_to(DOCS):
                errors.append(f"{path.name}: missing file {link}")
            elif fragment and (target not in pages or fragment not in pages[target].ids):
                errors.append(f"{path.name}: missing section {link}")
    return pages, errors


def check_styles():
    return [f"{path.name}: loads something from another site: {url}" for path in DOCS.glob("*.css") for url in outside_styles(path.read_text(encoding="utf-8"))]


def check_readme(pages):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    sources = [path.read_text(encoding="utf-8") for folder in ("docs/code", "samples", "tests") for path in sorted((ROOT / folder).rglob("*.cs"))
               if not {"bin", "obj"} & set(path.relative_to(ROOT).parts)]
    errors = []
    for language in re.findall(r"(?ms)^ {0,3}```([^\n]*)\n.*?^ {0,3}```", text):
        if language not in ("csharp", "bash", "html"):
            errors.append(f"README.md: a code block has an unknown language: '{language}'")
    for example in re.findall(r"(?ms)^```csharp\n(.*?)^```", text):
        errors += [f"README.md: an example is not in the code: {part[:60]}" for part in missing_parts(example, sources)]
    prose = re.sub(r"(?ms)^```.*?^```", "", text)
    for image in re.findall(r'<img[^>]*?src="([^"]+)"', prose) + re.findall(r"!\[[^\]]*\]\(([^)\s]+)", prose):
        if re.match(r"(?:[a-z]+:)?//", image, re.I) and not image.startswith(BADGES):
            errors.append(f"README.md: loads an image from another site: {image}")
    for link in re.findall(r"\]\(([^)\s]+)\)", prose) + re.findall(r'(?:href|src)="([^"]+)"', prose):
        if site := re.match(r"https://magna-nz\.github\.io/zeroproofly/([^#]*)(?:#(.+))?$", link):
            page = pages.get(DOCS / (site[1] or "index.html"))
            if page is None or (site[2] and site[2] not in page.ids):
                errors.append(f"README.md: missing page or section {link}")
        elif github := GITHUB.match(link):
            if error := repository_error(*github.groups()):
                errors.append(f"README.md: {error} {link}")
        elif not link.startswith(("https://", "mailto:")):
            name, _, fragment = link.partition("#")
            if error := repository_error(name or "README.md", fragment):
                errors.append(f"README.md: {error} {link}")
    return errors


def main():
    pages, errors = check_pages()
    errors += check_styles() + check_readme(pages)
    print("\n".join(errors) or f"{len(pages)} pages and README.md OK")
    sys.exit(bool(errors))


if __name__ == "__main__":
    main()
