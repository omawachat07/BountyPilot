"""Evidence sanitization and sensitive credential redaction."""

import re

# Headers that typically carry authorization secrets or personal identifiers
SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "apikey",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}


def redact_cookie_string(cookie_val: str) -> str:
    """
    Redact the sensitive cookie value while preserving security attributes.

    Example:
        'session_id=abc123xyz; Path=/; Secure; HttpOnly'
        -> 'session_id=[REDACTED]; Path=/; Secure; HttpOnly'
    """
    parts = cookie_val.split(";")
    if not parts:
        return "[REDACTED]"

    first_part = parts[0].strip()
    if "=" in first_part:
        name, _ = first_part.split("=", 1)
        redacted_name_val = f"{name.strip()}=[REDACTED]"
    else:
        redacted_name_val = "[REDACTED]"

    remaining_attrs = [p.strip() for p in parts[1:] if p.strip()]
    if remaining_attrs:
        return f"{redacted_name_val}; {'; '.join(remaining_attrs)}"
    return redacted_name_val


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """
    Return a copy of headers with sensitive values redacted.

    Security attributes (e.g. Secure, HttpOnly, SameSite) are preserved for auditing.
    """
    sanitized: dict[str, str] = {}
    for key, val in headers.items():
        k_lower = key.lower()
        if k_lower in ("cookie", "set-cookie"):
            sanitized[key] = redact_cookie_string(val)
        elif k_lower in SENSITIVE_HEADER_KEYS or "token" in k_lower or "secret" in k_lower:
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = val
    return sanitized


def sanitize_text_snippet(text: str, max_length: int = 500) -> str:
    """
    Truncate and sanitize arbitrary text snippets for evidence capture.

    Strips control characters (except newline/tab) and bounds length.
    """
    if not text:
        return ""

    # Remove non-printable control characters
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    if len(cleaned) > max_length:
        return cleaned[:max_length] + "... [TRUNCATED]"
    return cleaned
