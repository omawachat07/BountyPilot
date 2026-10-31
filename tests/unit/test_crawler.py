"""Unit tests for the bounded crawler and endpoint inventory (M3)."""

import httpx

from bountypilot.core.config import CrawlerLimits
from bountypilot.crawler.crawler import BoundedCrawler
from bountypilot.crawler.parser import extract_links_from_html
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.rate_limiter import RateLimiter
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def test_html_parser_link_extraction() -> None:
    """Verify safe extraction of anchor links, form actions, and script sources."""
    html_sample = """
    <!DOCTYPE html>
    <html>
      <head>
        <link rel="stylesheet" href="/assets/style.css">
        <script src="/js/app.js"></script>
        <!-- Malformed and edge case links -->
        <a href="javascript:alert(1)">XSS Attempt</a>
        <a href="#section2">Anchor Fragment</a>
      </head>
      <body>
        <a href="/about">About Us</a>
        <a href="https://example.com/contact?ref=nav">Contact</a>
        <form action="/login" method="POST">
          <input type="text" name="user">
        </form>
        <iframe src="/embedded/frame"></iframe>
      </body>
    </html>
    """
    extractor = extract_links_from_html(html_sample, base_url="https://example.com/home")
    discovered = sorted(extractor.discovered_urls)

    assert "https://example.com/about" in discovered
    assert "https://example.com/contact?ref=nav" in discovered
    assert "https://example.com/login" in discovered
    assert "https://example.com/embedded/frame" in discovered
    assert "https://example.com/assets/style.css" in discovered

    # Ensure javascript: and fragments are not extracted
    assert not any("javascript:" in link for link in discovered)
    assert not any("#section2" in link for link in discovered)

    # Verify form extraction
    assert len(extractor.forms) == 1
    assert extractor.forms[0]["action"] == "/login"
    assert extractor.forms[0]["method"] == "POST"


def test_html_parser_malformed_resilience() -> None:
    """Verify HTML parser does not crash on malformed or truncated HTML."""
    malformed_samples = [
        "<a href='/unclosed",
        "<<<<bad>>>>> <a href='/valid'>test</a> <<<//",
        "<a href=''>empty</a><a href='   '>spaces</a>",
        "",
        "Plain text without HTML tags",
    ]
    for sample in malformed_samples:
        extractor = extract_links_from_html(sample, base_url="https://example.com")
        assert extractor is not None


def test_crawler_deterministic_site_traversal() -> None:
    """Verify crawling across interconnected pages on a deterministic site."""
    mock_site: dict[str, tuple[int, str, str]] = {
        "https://app.example.com/": (
            200,
            "text/html",
            """
            <h1>Home</h1>
            <a href="/about">About</a>
            <a href="/docs/guide">Docs</a>
            <a href="https://external.org/offsite">External Link</a>
            <a href="/files/archive.zip">Download ZIP</a>
            """,
        ),
        "https://app.example.com/about": (
            200,
            "text/html",
            """
            <h1>About</h1>
            <a href="/">Home</a>
            <a href="/team">Team</a>
            """,
        ),
        "https://app.example.com/docs/guide": (
            200,
            "text/html",
            """
            <h1>Docs Guide</h1>
            <a href="/docs/api">API Reference</a>
            """,
        ),
        "https://app.example.com/team": (
            200,
            "text/html",
            "<h1>Team Page</h1>",
        ),
        "https://app.example.com/docs/api": (
            200,
            "application/json",
            '{"status": "ok", "version": "1.0"}',
        ),
    }

    def site_handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str in mock_site:
            status, ct, body = mock_site[url_str]
            return httpx.Response(status, headers={"Content-Type": ct}, text=body)
        return httpx.Response(404, text="Not Found")

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope_guard = ScopeGuard(target_url="https://app.example.com", dns_resolver=mock_dns)
    rate_limiter = RateLimiter(enabled=False)

    with GuardedHttpClient(
        scope_guard=scope_guard,
        rate_limiter=rate_limiter,
        transport=httpx.MockTransport(site_handler),
    ) as client:
        crawler = BoundedCrawler(
            client=client,
            scope_guard=scope_guard,
            limits=CrawlerLimits(max_depth=3, max_pages=10),
        )

        inventory, responses, summary = crawler.crawl("https://app.example.com")

        # Check pages visited
        urls_visited = [e.url for e in inventory]
        assert "https://app.example.com/" in urls_visited
        assert "https://app.example.com/about" in urls_visited
        assert "https://app.example.com/docs/guide" in urls_visited
        assert "https://app.example.com/team" in urls_visited
        assert "https://app.example.com/docs/api" in urls_visited

        # Check that external link was rejected by scope guard
        assert "https://external.org/offsite" not in urls_visited
        assert summary.out_of_scope_rejected >= 1

        # Check that zip binary was skipped
        assert not any("archive.zip" in u for u in urls_visited)
        assert summary.skipped_binaries >= 1

        # Non-HTML API response is cataloged as an endpoint but no links parsed from JSON
        api_ep = next(e for e in inventory if "docs/api" in e.url)
        assert api_ep.content_type == "application/json"
        assert api_ep.discovered_links == []


def test_crawler_depth_limit_enforced() -> None:
    """Verify crawler stops when reaching max_depth."""
    site_pages = {
        "https://app.example.com/": "<a href='/depth1'>depth1</a>",
        "https://app.example.com/depth1": "<a href='/depth2'>depth2</a>",
        "https://app.example.com/depth2": "<a href='/depth3'>depth3</a>",
        "https://app.example.com/depth3": "<a href='/depth4'>depth4</a>",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        body = site_pages.get(url_str, "not found")
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=body)

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://app.example.com", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        # Max depth 1: Should visit root (depth 0) and depth1 (depth 1), but NOT depth2
        crawler = BoundedCrawler(
            client=client,
            scope_guard=scope,
            limits=CrawlerLimits(max_depth=1, max_pages=10),
        )

        inventory, _, summary = crawler.crawl("https://app.example.com")
        visited_urls = [e.url for e in inventory]

        assert "https://app.example.com/" in visited_urls
        assert "https://app.example.com/depth1" in visited_urls
        assert "https://app.example.com/depth2" not in visited_urls
        assert summary.max_depth_reached == 1


def test_crawler_max_pages_limit_enforced() -> None:
    """Verify crawler halts when reaching max_pages count."""

    def handler(_request: httpx.Request) -> httpx.Response:
        # Returns 10 links on every page
        links_html = "".join([f"<a href='/page/{i}'>Page {i}</a>" for i in range(10)])
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=links_html)

    mock_dns = MockDNSResolver({"app.example.com": ["93.184.216.34"]})
    scope = ScopeGuard(target_url="https://app.example.com", dns_resolver=mock_dns)

    with GuardedHttpClient(
        scope_guard=scope,
        rate_limiter=RateLimiter(enabled=False),
        transport=httpx.MockTransport(handler),
    ) as client:
        # Limit to max 3 pages
        crawler = BoundedCrawler(
            client=client,
            scope_guard=scope,
            limits=CrawlerLimits(max_depth=3, max_pages=3),
        )

        inventory, _, summary = crawler.crawl("https://app.example.com")
        assert len(inventory) == 3
        assert summary.total_visited == 3
        assert summary.limit_reached is True
