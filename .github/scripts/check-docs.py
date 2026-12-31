"""Checks the docs site in docs/, and the links and C# in README.md. Run it from anywhere: python3 .github/scripts/check-docs.py

It fails if
- a page has a broken link, a repeated id, unbalanced HTML, an image with no alt text, or another menu than the other pages
- a page, stylesheet, script or drawing in docs/ loads anything from another site
- a stylesheet hides anything but the menu whenever scripts are allowed, even if site.js did not load and so cannot show it
- a link to this repository on GitHub names a file or heading that is not there
- a C# example is not in the file that it names, line for line, except for how far it is indented. A line "// ..." marks something left out
- a C# example in README.md is not in docs/code, samples or tests
- docs/service-api.html does not name an address, a reply, an error or a failure that service/openapi.yaml has
- the docs or the starter name another version than the last release, or speak of a release candidate when that was not one."""
import pathlib
import re
import sys
from html.parser import HTMLParser
from urllib.parse import unquote

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
BADGES = ("https://github.com/magna-nz/zeroproofly/actions/workflows/", "https://img.shields.io/badge/", "https://img.shields.io/nuget/", "https://img.shields.io/github/v/release/magna-nz/zeroproofly?")  # The only outside images, and only in the README.
GITHUB = re.compile(r"https://github\.com/magna-nz/zeroproofly/(?:blob|tree)/main/([^#?]+)(?:#(.+))?$")
LANGUAGES = {"language-csharp", "language-bash", "language-json", "language-html", "language-text"}
VOID = {"meta", "link", "img", "br", "hr", "input", "source"}
OUTSIDE = re.compile(r"(?:https?:)?//[\w[]", re.I)
MENU = ".js .sidebar:not(.open)"
INLINE_SCRIPT = "document.documentElement.classList.add('js')"  # The only one that a page may have.


class Loads(HTMLParser):
    """What a page or drawing loads from another site. Only a link that a person follows may point at one."""

    def __init__(self, text, allow_scripts=False):
        super().__init__()
        self.errors, self.within, self.allow_scripts = [], None, allow_scripts
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.within = tag
        for name, value in attrs:
            if (tag, name) == ("a", "href") or name == "xmlns" or name.startswith("xmlns:") or name in ("alt", "content", "aria-label"):
                continue
            if OUTSIDE.search(value or ""):
                self.errors.append(f"loads something from another site: <{tag} {name}> {value}")
        if tag in ("iframe", "object", "embed", "base") or (tag == "meta" and "http-equiv" in dict(attrs)):
            self.errors.append(f"<{tag}> is not allowed here")

    handle_startendtag = handle_starttag

    def handle_data(self, data):
        if self.within == "style" and OUTSIDE.search(without_comments(data)):
            self.errors.append("a style loads something from another site")
        if self.within == "script" and data.strip():
            if not self.allow_scripts and data.strip() != INLINE_SCRIPT:
                self.errors.append("an unknown script is written in the page")
            self.errors += script_errors(data)

    def handle_endtag(self, tag):
        self.within = None


def without_comments(text):
    return re.sub(r"(?s)/\*.*?\*/", "", text)


def hidden_without_script(text):
    """The class js is on the page before site.js loads. So only a class that site.js itself adds may hide text."""
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", without_comments(text))
    hiding = [" ".join(selector.split()) for selectors, style in rules if re.search(r"(?i)display\s*:\s*none|visibility\s*:\s*hidden", style)
              for selector in selectors.split(",")]
    return [f"hides something even if site.js did not load: {selector}" for selector in hiding if re.search(r"\.js\b", selector) and selector != MENU]


def script_errors(text):
    return [f"a script names another site or loads something: {found}" for found in
            re.findall(r"""https?:[^\s"'`]*|["'`]//[^"'`]*|\bfetch\s*\(|\bimport\s*\(|\bXMLHttpRequest\b|\bsendBeacon\b|\bWebSocket\b""", without_comments(text))]


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids, self.links, self.open, self.errors, self.examples, self.example = set(), [], [], [], [], None
        self.text = path.read_text(encoding="utf-8")
        self.feed(self.text)
        self.errors += [f"<{tag}> is never closed" for tag in self.open]

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag not in VOID:
            self.open.append(tag)
        if self.example:
            self.errors.append(f"the example at line {self.getpos()[0]} has a tag in it")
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
        if tag == "img" and "alt" not in attrs:
            self.errors.append("an image has no alt text")

    def handle_data(self, data):
        if self.example:
            self.example[1] += data

    def handle_endtag(self, tag):
        self.example = None
        if not self.open or self.open.pop() != tag:
            self.errors.append(f"unexpected </{tag}> at line {self.getpos()[0]}")


def lines_of(text):
    """Its lines, without their indents and without the empty ones."""
    return [line.strip() for line in without_comments(text).splitlines() if line.strip()]


def find(part, source, start):
    return next((at for at in range(start, len(source) - len(part) + 1) if source[at:at + len(part)] == part), -1)


def missing_parts(example, sources):
    """The first line of each part of an example that is in none of the sources. All parts must be in the same one, in order."""
    parts = [part for part in map(lines_of, re.split(r"(?m)^\s*// \.\.\.\s*$", example)) if part]
    if not parts:
        return ["it is empty"]
    worst = [part[0] for part in parts]
    for source in map(lines_of, sources):
        at, missing = 0, []
        for part in parts:
            found = find(part, source, at)
            if found < 0:
                missing.append(part[0])
            else:
                at = found + len(part)
        if len(missing) < len(worst):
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


def check_loads():
    """Everything that GitHub Pages would serve, docs/animation included. docs/code is only source."""
    errors = []
    for path in sorted(DOCS.rglob("*")):
        name = path.relative_to(DOCS)
        if name.parts[0] == "code" or path.suffix not in (".html", ".svg", ".css", ".js"):
            continue
        text = path.read_text(encoding="utf-8")
        if path.suffix in (".html", ".svg"):
            found = Loads(text, allow_scripts=name.parts[0] == "animation").errors
        elif path.suffix == ".js":
            found = script_errors(text)
        else:
            found = [f"loads something from another site: {url}" for url in re.findall(r"(?:https?:)?//[^\s\"')]+", without_comments(text))]
            found += hidden_without_script(text)
        errors += [f"{name}: {error}" for error in found]
    return errors


def check_readme(pages):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    sources = [path.read_text(encoding="utf-8") for folder in ("docs/code", "samples", "tests") for path in sorted((ROOT / folder).rglob("*.cs"))
               if not {"bin", "obj"} & set(path.relative_to(ROOT).parts)]
    errors = []
    if re.search(r"(?m)^[ \t]+```|^[ \t]*~~~", text):
        errors.append("README.md: write code blocks with ``` at the start of the line, so that they can be checked")
    for language in re.findall(r"(?ms)^```([^\n]*)\n.*?^```", text):
        if language not in ("csharp", "bash", "html"):
            errors.append(f"README.md: a code block has an unknown language: '{language}'")
    for example in re.findall(r"(?ms)^```csharp\n(.*?)^```", text):
        errors += [f"README.md: an example is not in the code: {part[:60]}" for part in missing_parts(example, sources)]
    prose = re.sub(r"(?ms)^```.*?^```", "", text)
    for image in re.findall(r'<img[^>]*?src="([^"]+)"', prose) + re.findall(r"!\[[^\]]*\]\(([^)\s]+)", prose):
        if re.match(r"(?:[a-z]+:)?//", image, re.I) and not image.startswith(BADGES):
            errors.append(f"README.md: loads an image from another site: {image}")
    if re.search(r"(?m)^\s*\[[^\]]+\]:", prose):
        errors.append("README.md: write each link's address in the text, so that it can be checked")
    for link in re.findall(r"\]\(([^)\s]+)[^)]*\)", prose) + re.findall(r'(?:href|src)="([^"]+)"', prose):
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


def check_service(pages):
    """The page describes the verifier service's API by hand. So it must name all that the API's own file has, or it has fallen behind."""
    page = pages.get(DOCS / "service-api.html")
    if page is None:
        return ["service-api.html: the page is missing"]
    api = (ROOT / "service" / "openapi.yaml").read_text(encoding="utf-8")
    paths = api[api.index("\npaths:"):api.index("\ncomponents:")]
    # The file is read by its lines and not as YAML, which Python cannot read without a package. A name may be in quotes of either kind or in none, and a
    # comment may follow it. What YAML can write in yet another way is not found, so keep the file as plain as it is.
    quote, tail, names, path = "['\"]?", r"[ \t]*(?:#.*)?", [], None
    for line in paths.splitlines():  # Each address, with each of its methods.
        if match := re.fullmatch(rf"  {quote}(/[^'\":\s]*){quote}:{tail}", line):
            path = match[1]
        elif path and (match := re.fullmatch(rf"    {quote}(get|put|post|delete|options|head|patch|trace){quote}:{tail}", line)):
            names.append(f"{match[1].upper()} {path}")
    names += re.findall(rf"(?m)^\s+{quote}([1-5]\d\d){quote}:{tail}$", paths)  # Each reply's status.
    names += re.findall(rf"(?m)^\s+error:[ \t]*{quote}([\w.-]+){quote}{tail}$", paths)  # Each error's name that an example shows.
    # Every list of the values that something can have: the errors, the failures, and what health can be. On one line, or one value to a line.
    for inline, block in re.findall(rf"(?m)^\s+enum:[ \t]*(?:\[(.*?)\]{tail}$|{tail}((?:\n\s+-[ \t]+\S.*)+))", api):
        values = inline.split(",") if inline else re.findall(r"(?m)^\s+-[ \t]+(.*?)(?:[ \t]+#.*)?$", block)
        # A null with no quotes is no name: it says that the value may be missing.
        names += [value.strip("'\"") for value in (value.strip() for value in values) if value not in ("", "null", "~")]
    if len(names) < 20:
        return ["service/openapi.yaml: its addresses, replies and failures were not found. Change check_service with the file."]
    return [f"service-api.html: does not name {name}, which service/openapi.yaml has" for name in dict.fromkeys(names) if f"<code>{name}</code>" not in page.text]


def check_versions():
    """What people copy must get the last release: the version that the packages are compared with, which a pull request after each release sets."""
    last = re.search(r"<PackageValidationBaselineVersion>(.+?)</", (ROOT / "Directory.Build.props").read_text(encoding="utf-8"))[1]
    starter = ROOT / "service" / "starter" / "compose.yaml"
    named = re.compile(r"(?:zeroproofly-verifier:|nuget\.org/packages/ZeroProofly[\w.]*/|release candidate[ ,(]*(?:<code>)?)(\d+\.\d[\w.-]*\w)", re.I)
    errors = []
    for path in [ROOT / "README.md", *sorted(DOCS.glob("*.html")), ROOT / "service" / "README.md", starter]:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            where = f"{path.relative_to(ROOT)}:{number}"
            errors += [f"{where}: names {version}, and the last release is {last}" for version in named.findall(line) if version != last]
            if "-" not in last and re.search(r"release candidate|--prerelease", line, re.I):
                errors.append(f"{where}: speaks of a release candidate, and the last release, {last}, is not one")
    if f"\n    image: ${{ZEROPROOFLY_IMAGE:-ghcr.io/magna-nz/zeroproofly-verifier:{last}}}\n" not in starter.read_text(encoding="utf-8"):
        errors.append(f"service/starter/compose.yaml: does not run ZEROPROOFLY_IMAGE, or the published image of {last} without it")
    return errors


def main():
    pages, errors = check_pages()
    errors += check_loads() + check_readme(pages) + check_service(pages) + check_versions()
    print("\n".join(errors) or f"{len(pages)} pages and README.md OK")
    sys.exit(bool(errors))


if __name__ == "__main__":
    main()
