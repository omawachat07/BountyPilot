"""Safe, scriptless HTML parser using standard library html.parser."""

import contextlib
import urllib.parse
from html.parser import HTMLParser


class LinkExtractor(HTMLParser):
    """
    Non-executing, resilient HTML parser extracting same-scope link references.

    Extracts:
    - <a> href
    - <link> href
    - <form> action
    - <frame>/<iframe> src
    - <script> src (for endpoint inventory and passive analysis only, NEVER executed!)
    """

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.discovered_urls: set[str] = set()
        self.forms: list[dict[str, str]] = []
        self.script_sources: list[str] = []
        self.insecure_asset_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict: dict[str, str] = {k.lower(): (v or "") for k, v in attrs}

        # Links in <a href>, <link href>
        if tag in ("a", "link"):
            href = attr_dict.get("href")
            if href:
                self._record_candidate_url(href)

        # Form actions
        elif tag == "form":
            action = attr_dict.get("action", "")
            method = attr_dict.get("method", "get").upper()
            form_info = {
                "action": action,
                "method": method,
                "base_url": self.base_url,
            }
            self.forms.append(form_info)
            if action:
                self._record_candidate_url(action)

        # Frame/iframe sources
        elif tag in ("frame", "iframe"):
            src = attr_dict.get("src")
            if src:
                self._record_candidate_url(src)

        # Script sources (cataloged as assets, NEVER executed)
        elif tag == "script":
            src = attr_dict.get("src")
            if src:
                self.script_sources.append(src)
                self._record_candidate_url(src)

        # Check for insecure HTTP resources on HTTPS page
        if self.base_url.startswith("https://"):
            for attr_name in ("src", "href", "action", "data"):
                val = attr_dict.get(attr_name, "")
                if val.lower().startswith("http://"):
                    self.insecure_asset_urls.append(val)

    def _record_candidate_url(self, raw_link: str) -> None:
        """Resolve and record non-empty, non-javascript URLs."""
        clean = raw_link.strip()
        if not clean:
            return

        lower = clean.lower()
        if lower.startswith(("javascript:", "mailto:", "tel:", "data:", "sms:", "#")):
            return

        # Resolve relative links against base_url
        try:
            absolute = urllib.parse.urljoin(self.base_url, clean)
            # Strip fragment
            split = urllib.parse.urlsplit(absolute)
            if split.scheme in ("http", "https"):
                # Strip fragment
                clean_url = urllib.parse.urlunsplit(
                    (split.scheme, split.netloc, split.path, split.query, "")
                )
                self.discovered_urls.add(clean_url)
        except Exception:
            # Resiliently ignore unparseable garbage links
            pass


def extract_links_from_html(html_text: str, base_url: str) -> LinkExtractor:
    """Safely parse HTML and extract discovered link references."""
    parser = LinkExtractor(base_url=base_url)
    with contextlib.suppress(Exception):
        parser.feed(html_text)
    return parser
