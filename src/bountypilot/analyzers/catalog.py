"""Authoritative OWASP Top 10 (2021) and WSTG v4.2 Security Catalog."""

RULE_SECURITY_MAPPINGS: dict[str, dict[str, str]] = {
    # Sensitive Files & Repositories (WSTG-CONF-04)
    "SENSITIVE_GIT_EXPOSED": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-538",
    },
    "SENSITIVE_ENV_EXPOSED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-552",
    },
    "SENSITIVE_BACKUP_EXPOSED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-530",
    },
    "SENSITIVE_CONFIG_EXPOSED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-200",
    },
    # Authentication & Cleartext Transport (WSTG-CRYP-03, WSTG-INFO-05)
    "AUTH_CLEARTEXT_LOGIN_FORM": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-319",
    },
    "AUTH_BASIC_OVER_CLEARTEXT": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-319",
    },
    "AUTH_CREDENTIALS_IN_URL": {
        "owasp": "A07:2021-Identification and Authentication Failures",
        "wstg": "WSTG-INFO-05",
        "cwe": "CWE-598",
    },
    "FORM_INSECURE_ACTION_HTTP": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-319",
    },
    "FORM_INSECURE_ACTION": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-319",
    },
    "FORM_CLEARTEXT_PASSWORD": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-319",
    },
    "FORM_PASSWORD_OVER_HTTP": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-319",
    },
    "FORM_MISSING_APPARENT_CSRF": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-SESS-05",
        "cwe": "CWE-352",
    },
    # Security Headers (WSTG-CONF-07)
    "SEC_HDR_NO_CSP": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-693",
    },
    "HEADER_MISSING_CSP": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-693",
    },
    "SEC_HDR_NO_HSTS": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-319",
    },
    "HEADER_MISSING_HSTS": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-319",
    },
    "SEC_HDR_NO_CLICKJACKING_DEFENSE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-1021",
    },
    "SEC_HDR_NO_XFO": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-1021",
    },
    "HEADER_MISSING_XFO": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-1021",
    },
    "SEC_HDR_NO_XCTO": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-16",
    },
    "HEADER_MISSING_XCTO": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-16",
    },
    "SEC_HDR_NO_REFERRER": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-116",
    },
    "SEC_HDR_NO_REFERRER_POLICY": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-116",
    },
    "HEADER_MISSING_RP": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-116",
    },
    "SEC_HDR_NO_PERMISSIONS": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-16",
    },
    "HEADER_MISSING_PP": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-07",
        "cwe": "CWE-16",
    },
    # Cookies Security (WSTG-SESS-02)
    "COOKIE_MISSING_SECURE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-SESS-02",
        "cwe": "CWE-614",
    },
    "COOKIE_MISSING_HTTPONLY": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-SESS-02",
        "cwe": "CWE-1004",
    },
    "COOKIE_MISSING_SAMESITE": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-SESS-02",
        "cwe": "CWE-1275",
    },
    "COOKIE_INSECURE_SAMESITE": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-SESS-02",
        "cwe": "CWE-1275",
    },
    # CORS (WSTG-CONF-08)
    "CORS_NULL_ORIGIN_ALLOWED": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-08",
        "cwe": "CWE-942",
    },
    "CORS_NULL_ORIGIN": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-08",
        "cwe": "CWE-942",
    },
    "CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-08",
        "cwe": "CWE-942",
    },
    "CORS_ORIGIN_REFLECTION_ANONYMOUS": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-08",
        "cwe": "CWE-942",
    },
    "CORS_WILDCARD_WITH_CREDENTIALS": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-08",
        "cwe": "CWE-942",
    },
    "CORS_WILDCARD_CREDENTIALS": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-08",
        "cwe": "CWE-942",
    },
    # Directory Listing (WSTG-CONF-04)
    "DIR_LISTING_ENABLED": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-548",
    },
    "DIRECTORY_LISTING": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-548",
    },
    "DIRECTORY_LISTING_EXPOSED": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-CONF-04",
        "cwe": "CWE-548",
    },
    # Information Disclosure & Stack Traces (WSTG-INFO-02, WSTG-INFO-05)
    "DISCLOSURE_SERVER_BANNER": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-INFO-02",
        "cwe": "CWE-200",
    },
    "DISCLOSURE_STACK_TRACE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-INFO-05",
        "cwe": "CWE-209",
    },
    "INFO_SERVER_HEADER": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-INFO-02",
        "cwe": "CWE-200",
    },
    "INFO_BANNER_DISCLOSURE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-INFO-02",
        "cwe": "CWE-200",
    },
    "INFO_VERSION_DISCLOSURE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-INFO-02",
        "cwe": "CWE-200",
    },
    "INFO_ROBOTS_TXT_DISCLOSURE": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-INFO-05",
        "cwe": "CWE-200",
    },
    # TLS & Transport Security (WSTG-CRYP-01)
    "TLS_CLEARTEXT_HTTP": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-01",
        "cwe": "CWE-319",
    },
    "TLS_CLEARTEXT": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-01",
        "cwe": "CWE-319",
    },
    "TRANS_CLEARTEXT_HTTP": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-01",
        "cwe": "CWE-319",
    },
    "MIXED_CONTENT_ACTIVE": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-311",
    },
    "MIXED_CONTENT_PASSIVE": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-311",
    },
    "MIXED_CONTENT_DETECTED": {
        "owasp": "A02:2021-Cryptographic Failures",
        "wstg": "WSTG-CRYP-03",
        "cwe": "CWE-311",
    },
    # Insecure Methods & Cache (WSTG-CONF-06, WSTG-ATHN-06)
    "HTTP_METHOD_TRACE_ADVERTISED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-06",
        "cwe": "CWE-16",
    },
    "METHOD_INSECURE_PERMITTED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-06",
        "cwe": "CWE-16",
    },
    "METHODS_INSECURE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CONF-06",
        "cwe": "CWE-16",
    },
    "CACHE_SENSITIVE_NO_STORE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-ATHN-06",
        "cwe": "CWE-524",
    },
    "CACHE_SENSITIVE_ENDPOINT": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-ATHN-06",
        "cwe": "CWE-524",
    },
    "UPGRADE_NO_HTTPS_REDIRECT": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CRYP-01",
        "cwe": "CWE-319",
    },
    "HTTP_NO_HTTPS_UPGRADE": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-CRYP-01",
        "cwe": "CWE-319",
    },
    # Input Validation & URL Manipulation (WSTG-INPV)
    "INPUT_PATH_TRAVERSAL_INDICATOR": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-INPV-12",
        "cwe": "CWE-22",
    },
    "INPUT_PRIVILEGED_PARAMETER_EXPOSED": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-ATHZ-02",
        "cwe": "CWE-639",
    },
    "INPUT_UNHANDLED_EXCEPTION_ON_REQUEST": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-ERRH-01",
        "cwe": "CWE-209",
    },
    # Injection Indicators (WSTG-INPV)
    "INJ_SQL_ERROR_INDICATOR": {
        "owasp": "A03:2021-Injection",
        "wstg": "WSTG-INPV-05",
        "cwe": "CWE-89",
    },
    "INJ_COMMAND_ERROR_INDICATOR": {
        "owasp": "A03:2021-Injection",
        "wstg": "WSTG-INPV-12",
        "cwe": "CWE-78",
    },
    "INJ_REFLECTED_XSS_INDICATOR": {
        "owasp": "A03:2021-Injection",
        "wstg": "WSTG-INPV-01",
        "cwe": "CWE-79",
    },
    "INJ_SSRF_PARAMETER_INDICATOR": {
        "owasp": "A10:2021-Server-Side Request Forgery (SSRF)",
        "wstg": "WSTG-INPV-19",
        "cwe": "CWE-918",
    },
    # API Security (WSTG-APIT, WSTG-INFO)
    "API_OPENAPI_SPEC_EXPOSED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-INFO-08",
        "cwe": "CWE-200",
    },
    "API_GRAPHQL_ENDPOINT_IDENTIFIED": {
        "owasp": "A05:2021-Security Misconfiguration",
        "wstg": "WSTG-APIT-01",
        "cwe": "CWE-16",
    },
    "API_UNAUTHENTICATED_SENSITIVE_ROUTE": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-ATHZ-01",
        "cwe": "CWE-306",
    },
    "API_MISSING_RATE_LIMIT_HEADERS": {
        "owasp": "A04:2021-Insecure Design",
        "wstg": "WSTG-APIT-02",
        "cwe": "CWE-770",
    },
    # Authentication & Access Control (WSTG-ATHZ, WSTG-INFO)
    "AUTH_CREDENTIALS_IN_QUERY_STRING": {
        "owasp": "A07:2021-Identification and Authentication Failures",
        "wstg": "WSTG-INFO-05",
        "cwe": "CWE-598",
    },
    "AUTH_IDOR_PATH_INDICATOR": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-ATHZ-04",
        "cwe": "CWE-639",
    },
    "AUTH_IDOR_PARAMETER_INDICATOR": {
        "owasp": "A01:2021-Broken Access Control",
        "wstg": "WSTG-ATHZ-04",
        "cwe": "CWE-639",
    },
    # Business Logic Security (WSTG-BUSL)
    "LOGIC_PRICE_PARAMETER_EXPOSED": {
        "owasp": "A04:2021-Insecure Design",
        "wstg": "WSTG-BUSL-01",
        "cwe": "CWE-472",
    },
    "LOGIC_QUANTITY_PARAMETER_DETECTED": {
        "owasp": "A04:2021-Insecure Design",
        "wstg": "WSTG-BUSL-02",
        "cwe": "CWE-1284",
    },
    "LOGIC_STATE_PARAMETER_EXPOSED": {
        "owasp": "A04:2021-Insecure Design",
        "wstg": "WSTG-BUSL-03",
        "cwe": "CWE-840",
    },
    # AI and LLM Application Security (OWASP Top 10 for LLM)
    "BP-LLM-001": {
        "owasp": "LLM01:2025-Prompt Injection",
        "wstg": "WSTG-INPV-01",
        "cwe": "CWE-20",
    },
    "BP-LLM-002": {
        "owasp": "LLM06:2025-Sensitive Information Disclosure",
        "wstg": "WSTG-INFO-05",
        "cwe": "CWE-200",
    },
    "BP-LLM-003": {
        "owasp": "LLM02:2025-Insecure Output Handling",
        "wstg": "WSTG-INPV-02",
        "cwe": "CWE-79",
    },
    "BP-LLM-004": {
        "owasp": "LLM08:2025-Excessive Agency",
        "wstg": "WSTG-ATHZ-02",
        "cwe": "CWE-285",
    },
}


def enrich_finding_metadata(
    rule_id: str, existing_owasp: str | None, existing_wstg: str | None, existing_cwe: str | None
) -> tuple[str | None, str | None, str | None]:
    """Return enriched (owasp_category, wstg_id, cwe_id) using the catalog."""
    mapping = RULE_SECURITY_MAPPINGS.get(rule_id, {})
    owasp = existing_owasp or mapping.get("owasp")
    wstg = existing_wstg or mapping.get("wstg")
    cwe = existing_cwe or mapping.get("cwe")
    return owasp, wstg, cwe
