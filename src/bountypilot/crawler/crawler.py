"""Bounded in-scope web crawler and endpoint inventory generator."""

import time
import urllib.parse
from collections import deque

from bountypilot.core.config import CrawlerLimits
from bountypilot.crawler.js_miner import JSEndpointMiner
from bountypilot.crawler.models import CrawlSummary, EndpointRecord
from bountypilot.crawler.parser import extract_links_from_html
from bountypilot.network.client import GuardedHttpClient
from bountypilot.network.response import GuardedResponse
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.normalizer import normalize_target_url

# Extensions representing binary / media / non-crawlable assets
BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".exe",
    ".bin",
    ".iso",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".wasm",
}


def is_binary_url(url: str) -> bool:
    """Check if URL path ends with a known binary or non-HTML media extension."""
    path = urllib.parse.urlsplit(url).path.lower()
    return any(path.endswith(ext) for ext in BINARY_EXTENSIONS)


class BoundedCrawler:
    """
    Carefully bounded, non-destructive web crawler.

    Restricted to authorized target scope and hard limit budgets.
    """

    def __init__(
        self,
        client: GuardedHttpClient,
        scope_guard: ScopeGuard,
        limits: CrawlerLimits | None = None,
    ) -> None:
        self.client = client
        self.scope_guard = scope_guard
        self.limits = limits or CrawlerLimits()
        self.js_miner = JSEndpointMiner(scope_guard=self.scope_guard)

    def crawl(
        self,
        start_url: str,
    ) -> tuple[list[EndpointRecord], dict[str, GuardedResponse], CrawlSummary]:
        """
        Execute bounded crawl beginning at start_url.

        Returns:
            (inventory, responses_map, summary)
        """
        start_time = time.monotonic()
        norm_start = normalize_target_url(start_url)
        initial_url = norm_start.url

        # Initial check that start URL is strictly in scope
        self.scope_guard.assert_in_scope(initial_url)

        queue: deque[tuple[str, int, str | None]] = deque([(initial_url, 0, None)])
        visited: set[str] = set()
        inventory: list[EndpointRecord] = []
        responses: dict[str, GuardedResponse] = {}

        summary = CrawlSummary()

        while queue and len(visited) < self.limits.max_pages:
            current_url, depth, parent_url = queue.popleft()

            if current_url in visited:
                continue

            if depth > self.limits.max_depth:
                continue

            # Skip binary file URLs from active crawling
            if is_binary_url(current_url):
                summary.skipped_binaries += 1
                continue

            visited.add(current_url)
            summary.total_visited += 1
            if depth > summary.max_depth_reached:
                summary.max_depth_reached = depth

            try:
                resp = self.client.get(current_url)
            except Exception:
                summary.request_failures += 1
                continue

            responses[current_url] = resp

            # If redirected, landing URL may be different
            landing_url = resp.url
            if landing_url != current_url and landing_url not in visited:
                visited.add(landing_url)

            # Check for HTML content before parsing links
            ct = resp.content_type
            is_html = "text/html" in ct or "application/xhtml+xml" in ct

            discovered_links_on_page: list[str] = []
            if is_html and len(resp.text) <= self.limits.max_html_bytes:
                extractor = extract_links_from_html(resp.text, base_url=landing_url)
                summary.total_discovered_links += len(extractor.discovered_urls)

                for candidate_link in sorted(extractor.discovered_urls):
                    discovered_links_on_page.append(candidate_link)

                    # Validate candidate against scope guard
                    decision = self.scope_guard.validate_url(candidate_link)
                    if not decision.is_allowed:
                        summary.out_of_scope_rejected += 1
                        continue

                    # If in scope and within depth limits, enqueue
                    if candidate_link not in visited and (depth + 1) <= self.limits.max_depth:
                        if len(visited) + len(queue) < self.limits.max_pages:
                            queue.append((candidate_link, depth + 1, landing_url))
                        else:
                            summary.limit_reached = True

                # Mine API routes from referenced JavaScript bundles
                if extractor.script_sources and (depth + 1) <= self.limits.max_depth:
                    js_routes = self.js_miner.mine_script_tags(
                        html_text=resp.text,
                        page_url=landing_url,
                        client=self.client,
                        max_scripts=3,
                    )
                    for js_route in js_routes:
                        if js_route not in discovered_links_on_page:
                            discovered_links_on_page.append(js_route)
                        if js_route not in visited and (depth + 1) <= self.limits.max_depth:
                            if len(visited) + len(queue) < self.limits.max_pages:
                                queue.append((js_route, depth + 1, landing_url))
                            else:
                                summary.limit_reached = True

            endpoint = EndpointRecord(
                url=current_url,
                method=resp.method,
                status_code=resp.status_code,
                content_type=ct,
                byte_size=resp.byte_size,
                response_time_ms=resp.response_time_ms,
                headers=resp.headers,
                depth=depth,
                parent_url=parent_url,
                discovered_links=discovered_links_on_page,
            )
            inventory.append(endpoint)

        if len(visited) >= self.limits.max_pages:
            summary.limit_reached = True

        summary.duration_seconds = time.monotonic() - start_time
        return inventory, responses, summary
