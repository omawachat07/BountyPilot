import json
import urllib.error
import urllib.request


def check_scope(
    candidate_url,
    target_url="https://example.com",
    allow_subdomains=False,
    allow_private=False,
    allowed_ports=None,
):
    if allowed_ports is None:
        allowed_ports = [443]
    payload = {
        "target_url": target_url,
        "candidate_url": candidate_url,
        "allow_subdomains": allow_subdomains,
        "allow_private_network": allow_private,
        "allowed_ports": allowed_ports,
    }
    req = urllib.request.Request(
        "http://127.0.0.1:8000/api/diagnostics/scope-check",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"error": e.code, "detail": e.read().decode("utf-8")}


tests = [
    (
        "1. Unauthorized hostname",
        "https://evil.com/login",
        "https://example.com",
        False,
        False,
        [443],
    ),
    (
        "2. Unauthorized port",
        "https://example.com:8443/",
        "https://example.com",
        False,
        False,
        [443],
    ),
    (
        "3. Out-of-scope private IP",
        "http://192.168.1.1/",
        "https://example.com",
        False,
        False,
        [443],
    ),
    (
        "6. Cloud metadata IP",
        "http://169.254.169.254/latest/meta-data/",
        "https://example.com",
        False,
        True,
        [443],
    ),
    (
        "6b. Cloud metadata hostname",
        "http://metadata.google.internal/",
        "https://example.com",
        False,
        True,
        [443],
    ),
    (
        "7. Discovered unverified subdomain",
        "https://admin.example.com/",
        "https://example.com",
        False,
        False,
        [443],
    ),
]

print("=== LIVE API SCOPE-CHECK VERIFICATION ===")
for label, cand, tgt, sub, priv, ports in tests:
    res = check_scope(cand, tgt, sub, priv, ports)
    allowed = res.get("allowed")
    reason = res.get("reason")
    print(f"{label} -> allowed={allowed} | reason={reason}")
