"""HTTP Technology Fingerprinting Engine (Phase 2)."""

import base64
import logging
import re
from typing import Any

import mmh3

from bountypilot.core.enums import Confidence
from bountypilot.evidence.redactor import sanitize_text_snippet
from bountypilot.recon.models import TechnologyFingerprint, generate_uuid, utc_now

logger = logging.getLogger(__name__)

# Known Favicon MurmurHash3 Signatures (Shodan format)
KNOWN_FAVICON_HASHES: dict[int, tuple[str, str, Confidence]] = {
    116323821: ("Spring Boot", "framework", Confidence.CONFIRMED),
    81586312: ("Jenkins", "ci_cd", Confidence.CONFIRMED),
    -198811804: ("Django", "framework", Confidence.CONFIRMED),
    1007204480: ("Apache HTTP Server", "web_server", Confidence.HIGH),
    -769830635: ("Nginx", "web_server", Confidence.HIGH),
    -1443471948: ("WordPress", "cms", Confidence.CONFIRMED),
    1278323681: ("GitLab", "devops", Confidence.CONFIRMED),
    -159265147: ("Grafana", "monitoring", Confidence.CONFIRMED),
    -1250325491: ("OWASP Juice Shop", "application", Confidence.CONFIRMED),
}

# Common Header Signatures
HEADER_RULES: list[dict[str, Any]] = [
    {
        "header": "server",
        "regex": r"(?i)apache(?:/([0-9.]+))?",
        "name": "Apache HTTP Server",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)nginx(?:/([0-9.]+))?",
        "name": "Nginx",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)microsoft-iis(?:/([0-9.]+))?",
        "name": "Microsoft IIS",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)cloudflare",
        "name": "Cloudflare",
        "category": "cdn",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)caddy(?:/([0-9.]+))?",
        "name": "Caddy",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)werkzeug(?:/([0-9.]+))?",
        "name": "Werkzeug",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)gunicorn(?:/([0-9.]+))?",
        "name": "Gunicorn",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "server",
        "regex": r"(?i)kestrel",
        "name": "Kestrel",
        "category": "web_server",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "x-powered-by",
        "regex": r"(?i)express",
        "name": "Express.js",
        "category": "framework",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "x-powered-by",
        "regex": r"(?i)php(?:/([0-9.]+))?",
        "name": "PHP",
        "category": "language",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "x-powered-by",
        "regex": r"(?i)asp\.net",
        "name": "ASP.NET",
        "category": "framework",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "x-powered-by",
        "regex": r"(?i)next\.js(?:/([0-9.]+))?",
        "name": "Next.js",
        "category": "framework",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "x-aspnet-version",
        "regex": r"(?i)([0-9.]+)",
        "name": "ASP.NET",
        "category": "framework",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "via",
        "regex": r"(?i)varnish",
        "name": "Varnish",
        "category": "cache",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "header": "via",
        "regex": r"(?i)squid",
        "name": "Squid",
        "category": "proxy",
        "confidence": Confidence.CONFIRMED,
    },
]

# Cookie Signatures
COOKIE_RULES: list[dict[str, Any]] = [
    {
        "name_regex": r"(?i)^connect\.sid$",
        "tech": "Express.js",
        "category": "framework",
        "confidence": Confidence.HIGH,
    },
    {
        "name_regex": r"(?i)^phpsessid$",
        "tech": "PHP",
        "category": "language",
        "confidence": Confidence.HIGH,
    },
    {
        "name_regex": r"(?i)^jsessionid$",
        "tech": "Java Servlet",
        "category": "framework",
        "confidence": Confidence.HIGH,
    },
    {
        "name_regex": r"(?i)^csrftoken$",
        "tech": "Django",
        "category": "framework",
        "confidence": Confidence.MEDIUM,
    },
    {
        "name_regex": r"(?i)^laravel_session$",
        "tech": "Laravel",
        "category": "framework",
        "confidence": Confidence.HIGH,
    },
    {
        "name_regex": r"(?i)^rack\.session$",
        "tech": "Ruby on Rails",
        "category": "framework",
        "confidence": Confidence.HIGH,
    },
    {
        "name_regex": r"(?i)^wp-settings-",
        "tech": "WordPress",
        "category": "cms",
        "confidence": Confidence.CONFIRMED,
    },
]

# HTML Body / DOM Signatures
BODY_RULES: list[dict[str, Any]] = [
    {
        "regex": r"(?i)<meta\s+name=[\"']generator[\"']\s+content=[\"']([^\"']+)[\"']",
        "is_generator": True,
    },
    {
        "regex": r"(?i)<app-root(?:\s|>)",
        "name": "Angular",
        "category": "framework",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "regex": r"(?i)(?:react\.production\.min\.js|data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__)",
        "name": "React",
        "category": "framework",
        "confidence": Confidence.HIGH,
    },
    {
        "regex": r"(?i)(?:vue\.runtime|data-v-[a-f0-9]{6,8})",
        "name": "Vue.js",
        "category": "framework",
        "confidence": Confidence.HIGH,
    },
    {
        "regex": r"(?i)/wp-content/(?:plugins|themes)/",
        "name": "WordPress",
        "category": "cms",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "regex": r"(?i)drupal\.settings",
        "name": "Drupal",
        "category": "cms",
        "confidence": Confidence.CONFIRMED,
    },
    {
        "regex": r"(?i)(?:jquery(?:-([0-9.]+))?\.min\.js)",
        "name": "jQuery",
        "category": "library",
        "confidence": Confidence.HIGH,
    },
]


class TechnologyFingerprinter:
    """
    Fingerprints web application technologies based on real HTTP response evidence.

    Combines:
    1. HTTP response headers (Server, X-Powered-By, etc.)
    2. Session and authentication cookies
    3. HTML body metadata, DOM tags, and script references
    4. Favicon MurmurHash3 calculation
    """

    def calculate_favicon_hash(self, favicon_bytes: bytes) -> int:
        """
        Calculate standard Shodan MurmurHash3 for favicon binary data.
        Algorithm: Base64 encode with line breaks every 76 chars, then compute mmh3.
        """
        b64 = base64.encodebytes(favicon_bytes)
        return int(mmh3.hash(b64))

    def analyze_response(
        self,
        url: str,
        _status_code: int,
        headers: dict[str, str],
        cookies: list[str],
        body_text: str,
        engagement_id: str,
        favicon_bytes: bytes | None = None,
    ) -> list[TechnologyFingerprint]:
        """
        Inspect response components and return deduplicated technology fingerprints.
        """
        fingerprints: list[TechnologyFingerprint] = []
        seen_keys: set[tuple[str, str]] = set()

        def add_finding(
            name: str,
            category: str,
            confidence: Confidence,
            source: str,
            snippet: str,
            version: str | None = None,
        ) -> None:
            key = (name.lower(), category)
            if key not in seen_keys:
                seen_keys.add(key)
                fingerprints.append(
                    TechnologyFingerprint(
                        fingerprint_id=generate_uuid(),
                        engagement_id=engagement_id,
                        url=url,
                        tech_name=name,
                        category=category,
                        version=version,
                        confidence=confidence,
                        evidence_source=source,
                        evidence_snippet=sanitize_text_snippet(snippet),
                        discovered_at=utc_now(),
                    )
                )

        # 1. Header analysis
        for rule in HEADER_RULES:
            header_name = rule["header"]
            pattern = rule["regex"]
            val = headers.get(header_name) or headers.get(header_name.title())
            if val:
                match = re.search(pattern, val)
                if match:
                    version = match.group(1) if match.lastindex and match.lastindex >= 1 else None
                    add_finding(
                        name=rule["name"],
                        category=rule["category"],
                        confidence=rule["confidence"],
                        source=f"header:{header_name}",
                        snippet=f"{header_name}: {val}",
                        version=version,
                    )

        # 2. Cookie analysis
        for cookie_str in cookies:
            cookie_name = cookie_str.split("=")[0].strip()
            for crule in COOKIE_RULES:
                if re.search(crule["name_regex"], cookie_name):
                    add_finding(
                        name=crule["tech"],
                        category=crule["category"],
                        confidence=crule["confidence"],
                        source=f"cookie:{cookie_name}",
                        snippet=f"Set-Cookie: {cookie_str[:80]}",
                    )

        # 3. HTML Body analysis
        if body_text:
            for brule in BODY_RULES:
                if brule.get("is_generator"):
                    gen_matches = re.findall(brule["regex"], body_text)
                    for gen_val in gen_matches:
                        clean_gen = gen_val.strip()
                        # Extract version if present (e.g. "WordPress 6.4.2")
                        parts = clean_gen.split()
                        name = parts[0]
                        version = parts[1] if len(parts) > 1 else None
                        add_finding(
                            name=name,
                            category="cms",
                            confidence=Confidence.CONFIRMED,
                            source="body:meta_generator",
                            snippet=f'<meta name="generator" content="{clean_gen}">',
                            version=version,
                        )
                else:
                    match = re.search(brule["regex"], body_text)
                    if match:
                        snippet = match.group(0)
                        add_finding(
                            name=brule["name"],
                            category=brule["category"],
                            confidence=brule["confidence"],
                            source="body:dom_pattern",
                            snippet=snippet,
                        )

        # 4. Favicon MurmurHash3 analysis
        if favicon_bytes:
            fav_hash = self.calculate_favicon_hash(favicon_bytes)
            if fav_hash in KNOWN_FAVICON_HASHES:
                tech_name, category, conf = KNOWN_FAVICON_HASHES[fav_hash]
                add_finding(
                    name=tech_name,
                    category=category,
                    confidence=conf,
                    source="favicon:murmurhash3",
                    snippet=f"Favicon MurmurHash3: {fav_hash}",
                )

        return fingerprints
