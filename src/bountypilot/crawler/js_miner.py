"""JavaScript Endpoint and API Route Discovery Miner (Phase 3)."""

import logging
import re
import urllib.parse

from bountypilot.crawler.parser import extract_links_from_html
from bountypilot.network.client import GuardedHttpClient
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)

# Patterns for extracting REST and API routes embedded in client-side JS bundles
JS_ROUTE_PATTERNS = [
    # Quoted common API paths (e.g. '/api/users', '/rest/admin', '/v1/order')
    r"""['"`](/(?:api|rest|v[0-9]+|graphql|auth|user|admin|order|basket|cart|products|profile|account|settings|search)[a-zA-Z0-9_\-./?=&%]*?)['"`]""",
    # Fetch / Axios / Angular $http requests
    r"""(?:fetch|axios(?:\.get|\.post|\.put|\.delete|\.patch)?|\$http)\s*\(\s*['"`]([a-zA-Z0-9_\-./?=&%]+)['"`]""",
    # Router configurations (e.g. path: '/dashboard')
    r"""(?:path|url|route|endpoint)\s*:\s*['"`](/[a-zA-Z0-9_\-./]+)['"`]""",
]

# Static assets to ignore from route extraction
STATIC_ASSET_EXTENSIONS = (
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".css",
    ".scss",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
)


class JSEndpointMiner:
    """
    Extracts embedded API routes and web endpoints from client-side JavaScript bundles.

    Parses single-page application (SPA) scripts (Angular, React, Vue) to discover
    hidden or unlinked API routes without executing any client-side JavaScript.
    """

    def __init__(self, scope_guard: ScopeGuard | None = None) -> None:
        self.scope_guard = scope_guard
        self._compiled_patterns = [re.compile(p, re.IGNORECASE) for p in JS_ROUTE_PATTERNS]

    def _is_static_asset(self, path: str) -> bool:
        """Check if candidate path points to a static media or source file."""
        clean = path.split("?")[0].lower()
        return clean.endswith(STATIC_ASSET_EXTENSIONS)

    def extract_routes_from_js(self, js_text: str, base_url: str) -> list[str]:
        """
        Analyze JavaScript code text and return discovered unique normalized endpoints.
        """
        if not js_text:
            return []

        discovered: set[str] = set()

        for pattern in self._compiled_patterns:
            matches = pattern.findall(js_text)
            for raw_match in matches:
                candidate = raw_match.strip()
                if not candidate or len(candidate) < 2:
                    continue

                # Filter out pure variable templates or regex artifacts
                if "${" in candidate or "{{" in candidate or "<" in candidate or ">" in candidate:
                    continue

                if self._is_static_asset(candidate):
                    continue

                # Resolve relative endpoint against base_url
                resolved_url = urllib.parse.urljoin(base_url, candidate)

                # Validate with ScopeGuard if configured
                if self.scope_guard is not None:
                    decision = self.scope_guard.validate_url(resolved_url)
                    if not decision.is_allowed:
                        continue

                discovered.add(resolved_url)

        return sorted(discovered)

    def mine_script_tags(
        self,
        html_text: str,
        page_url: str,
        client: GuardedHttpClient,
        max_scripts: int = 5,
    ) -> list[str]:
        """
        Extract script src attributes from HTML, fetch in-scope scripts, and mine them for API routes.
        """
        extractor = extract_links_from_html(html_text, base_url=page_url)
        script_urls = extractor.script_sources[:max_scripts]

        all_discovered_routes: set[str] = set()

        for script_src in script_urls:
            resolved_script_url = urllib.parse.urljoin(page_url, script_src)

            # Assert script is in scope
            if self.scope_guard is not None:
                decision = self.scope_guard.validate_url(resolved_script_url)
                if not decision.is_allowed:
                    continue

            try:
                resp = client.get(resolved_script_url)
                if resp.status_code == 200 and resp.text:
                    routes = self.extract_routes_from_js(resp.text, base_url=page_url)
                    all_discovered_routes.update(routes)
            except Exception as exc:
                logger.debug("Failed to mine script %s: %s", resolved_script_url, exc)

        return sorted(all_discovered_routes)
