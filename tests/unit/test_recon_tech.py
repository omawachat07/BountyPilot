"""Unit tests for HTTP Technology Fingerprinting (Phase 2)."""

import base64

import mmh3
import pytest

from bountypilot.core.enums import Confidence
from bountypilot.recon.tech import TechnologyFingerprinter


def test_tech_fingerprinter_headers_detection() -> None:
    """Verify technology identification from HTTP Server and X-Powered-By headers."""
    fingerprinter = TechnologyFingerprinter()

    headers = {
        "Server": "Apache/2.4.51 (Unix)",
        "X-Powered-By": "Express",
    }

    fps = fingerprinter.analyze_response(
        url="http://target.local/",
        _status_code=200,
        headers=headers,
        cookies=[],
        body_text="<html><body>Hello</body></html>",
        engagement_id="eng_1",
    )

    names = {f.tech_name: f for f in fps}
    assert "Apache HTTP Server" in names
    assert names["Apache HTTP Server"].version == "2.4.51"
    assert names["Apache HTTP Server"].category == "web_server"
    assert names["Apache HTTP Server"].confidence == Confidence.CONFIRMED

    assert "Express.js" in names
    assert names["Express.js"].category == "framework"


def test_tech_fingerprinter_cookies_detection() -> None:
    """Verify framework and language identification from session cookies."""
    fingerprinter = TechnologyFingerprinter()

    cookies = [
        "connect.sid=s%3A123456789.abcdef; Path=/; HttpOnly",
        "csrftoken=abcdef123456; Path=/; SameSite=Lax",
    ]

    fps = fingerprinter.analyze_response(
        url="http://target.local/",
        _status_code=200,
        headers={},
        cookies=cookies,
        body_text="",
        engagement_id="eng_1",
    )

    names = {f.tech_name for f in fps}
    assert "Express.js" in names
    assert "Django" in names


def test_tech_fingerprinter_body_and_dom_detection() -> None:
    """Verify CMS and SPA framework identification from HTML meta and DOM tags."""
    fingerprinter = TechnologyFingerprinter()

    body = """
    <!DOCTYPE html>
    <html>
      <head>
        <meta name="generator" content="WordPress 6.4.2" />
      </head>
      <body>
        <app-root></app-root>
        <script src="/dist/runtime.js"></script>
      </body>
    </html>
    """

    fps = fingerprinter.analyze_response(
        url="http://target.local/",
        _status_code=200,
        headers={},
        cookies=[],
        body_text=body,
        engagement_id="eng_1",
    )

    names = {f.tech_name: f for f in fps}
    assert "WordPress" in names
    assert names["WordPress"].version == "6.4.2"

    assert "Angular" in names
    assert names["Angular"].confidence == Confidence.CONFIRMED


def test_tech_fingerprinter_favicon_murmurhash() -> None:
    """Verify Favicon MurmurHash3 calculation and signature matching."""
    fingerprinter = TechnologyFingerprinter()

    # Create dummy bytes whose base64 hash matches Spring Boot
    # Or mock mmh3.hash to return the Spring Boot signature 116323821
    fake_favicon = b"spring_boot_ico_payload"
    expected_b64 = base64.encodebytes(fake_favicon)
    actual_hash = mmh3.hash(expected_b64)

    # Test calculation method
    calc = fingerprinter.calculate_favicon_hash(fake_favicon)
    assert calc == actual_hash

    # Test detection when hash matches known Spring Boot signature
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(mmh3, "hash", lambda _b: 116323821)
        fps = fingerprinter.analyze_response(
            url="http://target.local/",
            _status_code=200,
            headers={},
            cookies=[],
            body_text="",
            engagement_id="eng_1",
            favicon_bytes=fake_favicon,
        )

        names = {f.tech_name for f in fps}
        assert "Spring Boot" in names
