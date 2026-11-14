"""Unit tests for JavaScript Endpoint Miner (Phase 3)."""

from bountypilot.crawler.js_miner import JSEndpointMiner
from bountypilot.scope.guard import ScopeGuard
from bountypilot.scope.resolver import MockDNSResolver


def test_js_miner_extracts_api_routes() -> None:
    miner = JSEndpointMiner()
    sample_js = """
    function getProfile(userId) {
        return axios.get('/api/users/profile');
    }
    const adminUrl = "/rest/admin/settings";
    const cartEndpoint = '/v1/order/checkout';
    const imagePath = '/static/images/logo.png';
    const bundleMap = '/dist/app.bundle.js.map';
    fetch('/auth/login');
    """
    base_url = "https://app.example.com/"
    routes = miner.extract_routes_from_js(sample_js, base_url)

    # Discovered routes should be resolved URLs
    assert "https://app.example.com/api/users/profile" in routes
    assert "https://app.example.com/rest/admin/settings" in routes
    assert "https://app.example.com/v1/order/checkout" in routes
    assert "https://app.example.com/auth/login" in routes

    # Static assets (.png, .map) should be filtered out
    assert not any("logo.png" in r for r in routes)
    assert not any("app.bundle.js.map" in r for r in routes)


def test_js_miner_respects_scope_guard() -> None:
    mock_dns = MockDNSResolver(
        {"target.com": ["93.184.216.34"], "evil.external.com": ["198.51.100.1"]}
    )
    scope_guard = ScopeGuard(
        target_url="https://target.com",
        allow_subdomains=False,
        dns_resolver=mock_dns,
    )
    miner = JSEndpointMiner(scope_guard=scope_guard)

    sample_js = """
    const internalApi = "/api/v2/items";
    const thirdParty = "https://evil.external.com/api/leak";
    """
    routes = miner.extract_routes_from_js(sample_js, "https://target.com/")

    assert "https://target.com/api/v2/items" in routes
    assert not any("evil.external.com" in r for r in routes)
