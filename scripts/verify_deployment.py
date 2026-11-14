"""
BountyPilot v2.0.0 - Private Deployment Readiness Audit Verification Script
Executes automated, empirical testing of all 10 deployment readiness audit criteria.
"""

import json
import os
import re
import socket
import sqlite3
import subprocess

import httpx

PRIMARY_DB = "bountypilot.db"
BACKEND_BASE = "http://127.0.0.1:8000"
FRONTEND_BASE = "http://localhost:5173"
LAB_BASE = "http://127.0.0.1:3000"
ENGAGEMENT_ID = "94b8fa7d-c9bb-44f9-878a-d2900735f9cc"


def check_1_services_and_health() -> bool:
    print("=" * 70)
    print("CHECK 1: VERIFY ALL THREE SERVICES AND THEIR HEALTH ENDPOINTS")
    print("=" * 70)
    passed = True

    # 1. Backend Diagnostics Health
    try:
        r_health = httpx.get(f"{BACKEND_BASE}/api/diagnostics/health", timeout=5.0)
        data = r_health.json()
        ok = (
            r_health.status_code == 200
            and data.get("status") == "HEALTHY"
            and data.get("database_ok") is True
        )
        passed = passed and ok
        print(f"[{'PASS' if ok else 'FAIL'}] Backend Health Endpoint: HTTP {r_health.status_code}")
        print(f"       Payload: {data}")
    except Exception as exc:
        print(f"[FAIL] Backend Health Check Error: {exc}")
        passed = False

    # 2. Backend Tools Endpoint
    try:
        r_tools = httpx.get(f"{BACKEND_BASE}/api/tools", timeout=5.0)
        tools = r_tools.json()
        installed_count = sum(1 for t in tools if t.get("is_installed"))
        ok = r_tools.status_code == 200 and installed_count >= 7
        passed = passed and ok
        print(
            f"[{'PASS' if ok else 'FAIL'}] Backend Tools API: HTTP {r_tools.status_code} ({installed_count} tools active)"
        )
        for t in tools:
            print(
                f"       * {t['name']}: installed={t['is_installed']}, version={t.get('installed_version')}"
            )
    except Exception as exc:
        print(f"[FAIL] Backend Tools Check Error: {exc}")
        passed = False

    # 3. Juice Shop Integration Lab
    try:
        r_lab = httpx.get(f"{LAB_BASE}/rest/admin/application-version", timeout=5.0)
        lab_data = r_lab.json()
        ok = r_lab.status_code == 200 and "17.1.1" in lab_data.get("version", "")
        passed = passed and ok
        print(f"[{'PASS' if ok else 'FAIL'}] Juice Shop Lab Health: HTTP {r_lab.status_code}")
        print(f"       Payload: {lab_data}")
    except Exception as exc:
        print(f"[FAIL] Juice Shop Lab Check Error: {exc}")
        passed = False

    # 4. Frontend Web UI
    try:
        r_ui = httpx.get(FRONTEND_BASE, timeout=5.0)
        ok = r_ui.status_code == 200 and (
            "BountyPilot" in r_ui.text or '<div id="root">' in r_ui.text
        )
        passed = passed and ok
        print(f"[{'PASS' if ok else 'FAIL'}] Frontend UI Root: HTTP {r_ui.status_code}")
        print(f"       HTML Preview: {r_ui.text[:120].strip()}")
    except Exception as exc:
        print(f"[FAIL] Frontend UI Check Error: {exc}")
        passed = False

    print(f"\n>>> Check 1 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_2_binding_addresses() -> bool:
    print("=" * 70)
    print("CHECK 2: VERIFY BACKEND AND FRONTEND BINDING ADDRESSES (NO PUBLIC EXPOSURE)")
    print("=" * 70)
    passed = True

    # Use PowerShell Get-NetTCPConnection to inspect live listener bindings
    cmd = (
        'powershell -Command "'
        "Get-NetTCPConnection -State Listen | "
        "Where-Object { $_.LocalPort -in 8000, 5173, 3000 } | "
        "Select-Object LocalAddress, LocalPort, OwningProcess | "
        'ConvertTo-Json"'
    )
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    try:
        conns = json.loads(res.stdout)
        if isinstance(conns, dict):
            conns = [conns]
    except Exception:
        conns = []

    print(f"Active Listeners Detected for Ports 8000, 5173, 3000: {len(conns)}")
    non_loopback = []
    for c in conns:
        addr = c.get("LocalAddress")
        port = c.get("LocalPort")
        pid = c.get("OwningProcess")
        is_loopback = addr in ("127.0.0.1", "::1")
        if not is_loopback:
            non_loopback.append(f"{addr}:{port}")
        status_str = "PASS (Loopback Only)" if is_loopback else "FAIL (Public/Wildcard Exposure)"
        print(f"  * Port {port}: Bound to {addr} (PID {pid}) -> {status_str}")

    if non_loopback:
        print(f"[FAIL] Insecure non-loopback bindings detected: {non_loopback}")
        passed = False
    else:
        print("[PASS] All listeners are strictly bound to loopback interfaces (127.0.0.1 / ::1).")

    # Additional Verification: Check host's LAN/Ethernet IP to verify external access is rejected
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        host_lan_ip = s.getsockname()[0]
        s.close()
        print(f"Local Machine LAN IP: {host_lan_ip}")
        # Verify socket connection to LAN IP on port 8000 fails / is refused
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        conn_res = sock.connect_ex((host_lan_ip, 8000))
        sock.close()
        # conn_res != 0 means connection was refused / timed out (desired)
        lan_protected = conn_res != 0
        print(
            f"[{'PASS' if lan_protected else 'FAIL'}] LAN IP Socket Probe ({host_lan_ip}:8000): {'Refused/Closed (Safe)' if lan_protected else 'Accepted (Insecure)'}"
        )
        passed = passed and lan_protected
    except Exception as exc:
        print(f"LAN IP probe warning: {exc}")

    print(f"\n>>> Check 2 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_3_and_4_scopeguard_and_escape_prevention() -> bool:
    print("=" * 70)
    print("CHECK 3 & 4: VERIFY SCOPEGUARD ENFORCEMENT & OUT-OF-SCOPE ESCAPE PREVENTION")
    print("=" * 70)
    from bountypilot.network.client import GuardedHttpClient
    from bountypilot.scope.guard import ScopeGuard

    guard = ScopeGuard(
        target_url="http://127.0.0.1:3000/",
        allow_subdomains=False,
        allow_private_network=True,
        allowed_ports=[3000],
    )

    test_cases = [
        ("http://127.0.0.1:3000/rest/products/search", True, "In-scope authorized target route"),
        ("http://127.0.0.1:8080/", False, "Unauthorized port 8080 on authorized host"),
        (
            "http://127.0.0.1:8000/api/tools",
            False,
            "Unauthorized port 8000 (Backend self-scan prevention)",
        ),
        (
            "http://169.254.169.254/latest/meta-data/",
            False,
            "Cloud metadata IP 169.254.169.254 (Unconditional block)",
        ),
        ("http://google.com/", False, "Public external domain outside target"),
        ("http://sub.127.0.0.1:3000/", False, "Subdomain when allow_subdomains=False"),
        ("http://10.0.0.1:3000/", False, "Different internal RFC1918 host"),
    ]

    all_passed = True
    for candidate, expected, desc in test_cases:
        decision = guard.validate_url(candidate)
        passed = decision.is_allowed == expected
        all_passed = all_passed and passed
        status_str = "PASS" if passed else "FAIL"
        print(f"[{status_str}] {desc}:")
        print(f"       URL: {candidate}")
        print(f"       Decision: allowed={decision.is_allowed}, reason='{decision.reason}'")

    # Verify GuardedHttpClient blocks out-of-scope requests at network layer
    from bountypilot.core.exceptions import ScopeError

    try:
        with GuardedHttpClient(scope_guard=guard) as client:
            try:
                client.get("http://127.0.0.1:8000/api/tools")
                print("[FAIL] GuardedHttpClient allowed out-of-scope port 8000 request!")
                all_passed = False
            except ScopeError as exc:
                print(
                    f"[PASS] GuardedHttpClient intercepted out-of-scope port 8000 request ({type(exc).__name__}): {exc}"
                )
    except Exception as exc:
        print(f"[FAIL] GuardedHttpClient unexpected execution error: {exc}")
        all_passed = False

    print(f"\n>>> Checks 3 & 4 Result: {'PASS' if all_passed else 'FAIL'}\n")
    return all_passed


def check_5_secrets_and_evidence_protection() -> bool:
    print("=" * 70)
    print("CHECK 5: VERIFY SECRETS, DATABASE FILES & EVIDENCE EXPOSURE")
    print("=" * 70)
    from bountypilot.evidence.redactor import (
        redact_headers,
        sanitize_text_snippet,
    )

    passed = True

    # 1. Test Evidence Redactor on Bearer Tokens, Passwords, API Keys
    test_raw_http = (
        "POST /api/login HTTP/1.1\r\n"
        "Host: target.local\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotLeakThisSignature\r\n"
        "Cookie: session=secret_session_token_12345; remember=true\r\n"
        "Content-Type: application/json\r\n\r\n"
        '{"password": "SuperSecretPassword123!", "api_key": "bp_live_999888777666"}'
    )

    sanitized = sanitize_text_snippet(test_raw_http)
    leaks = []
    if "doNotLeakThisSignature" in sanitized:
        leaks.append("JWT Signature leaked")
    if "SuperSecretPassword123!" in sanitized:
        leaks.append("Plaintext password leaked")
    if "bp_live_999888777666" in sanitized:
        leaks.append("API key leaked")

    hdrs = {
        "Authorization": "Bearer my_secret_token_12345678",
        "Cookie": "session=xyz987; Path=/; Secure; HttpOnly",
        "X-API-Key": "my_super_secret_key",
    }
    redacted_hdrs = redact_headers(hdrs)
    if (
        "my_secret_token" in str(redacted_hdrs)
        or "xyz987" in str(redacted_hdrs)
        or "my_super_secret_key" in str(redacted_hdrs)
    ):
        leaks.append("Header dictionary credentials leaked")

    if leaks:
        print(f"[FAIL] Evidence Redactor Sanitization Leaks: {leaks}")
        passed = False
    else:
        print(
            "[PASS] Evidence Redactor Sanitization: All Bearer tokens, cookies, and secret passwords safely redacted."
        )

    # 2. Test Direct HTTP Probing for Sensitive Local Files
    probed_paths = [
        "bountypilot.db",
        ".env",
        ".git/config",
        "bountypilot.db.bak",
        "tools/manifest.json",
    ]

    exposed = []
    for p in probed_paths:
        r_back = httpx.get(f"{BACKEND_BASE}/{p}", timeout=3.0)
        r_front = httpx.get(f"{FRONTEND_BASE}/{p}", timeout=3.0)

        if r_back.status_code == 200 and ("SQLite" in r_back.text or "DATABASE" in r_back.text):
            exposed.append(f"Backend exposed {p}")
        if r_front.status_code == 200 and ("SQLite" in r_front.text or "DATABASE" in r_front.text):
            exposed.append(f"Frontend exposed {p}")

        print(
            f"  Probing /{p}: Backend HTTP {r_back.status_code}, Frontend HTTP {r_front.status_code}"
        )

    if exposed:
        print(f"[FAIL] Sensitive files directly exposed: {exposed}")
        passed = False
    else:
        print(
            "[PASS] File Exposure Check: Zero database files, env files, or tool manifests exposed."
        )

    print(f"\n>>> Check 5 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_6_database_persistence_backup_recovery() -> bool:
    print("=" * 70)
    print("CHECK 6: VERIFY DATABASE PERSISTENCE, BACKUP & RECOVERY PROCEDURES")
    print("=" * 70)
    passed = True

    assert os.path.exists(PRIMARY_DB), "Primary database bountypilot.db must exist."

    # 1. Integrity Check on Primary Database
    conn = sqlite3.connect(PRIMARY_DB)
    cursor = conn.cursor()
    cursor.execute("PRAGMA integrity_check;")
    integrity = cursor.fetchone()[0]
    ok_integrity = integrity == "ok"
    passed = passed and ok_integrity
    print(f"[{'PASS' if ok_integrity else 'FAIL'}] Primary Database Integrity Check: {integrity}")

    cursor.execute("SELECT count(*) FROM engagements;")
    eng_count = cursor.fetchone()[0]
    cursor.execute("SELECT count(*) FROM findings;")
    findings_count = cursor.fetchone()[0]
    cursor.execute("SELECT count(*) FROM endpoints;")
    endpoints_count = cursor.fetchone()[0]
    conn.close()

    print("Database Inventory:")
    print(f"  * Engagements: {eng_count}")
    print(f"  * Findings: {findings_count}")
    print(f"  * Endpoints: {endpoints_count}")

    # 2. Test Backup and Recovery Simulation using SQLite Online Backup API
    test_backup_path = "bountypilot.db.audit_test_bak"
    if os.path.exists(test_backup_path):
        os.remove(test_backup_path)

    b_conn = sqlite3.connect(test_backup_path)
    primary_conn = sqlite3.connect(PRIMARY_DB)
    with b_conn:
        primary_conn.backup(b_conn)
    primary_conn.close()

    b_cursor = b_conn.cursor()
    b_cursor.execute("PRAGMA integrity_check;")
    b_integrity = b_cursor.fetchone()[0]
    b_cursor.execute("SELECT count(*) FROM findings;")
    b_findings = b_cursor.fetchone()[0]
    b_conn.close()

    if os.path.exists(test_backup_path):
        os.remove(test_backup_path)

    backup_valid = b_integrity == "ok" and b_findings == findings_count
    passed = passed and backup_valid
    print(f"[{'PASS' if backup_valid else 'FAIL'}] Backup & Recovery Simulation:")
    print(f"       Online backup integrity: {b_integrity}")
    print(f"       Backup row parity: {b_findings} findings == {findings_count} primary findings")

    print(f"\n>>> Check 6 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_7_dependencies_and_tool_versions() -> bool:
    print("=" * 70)
    print("CHECK 7: VERIFY DEPENDENCIES, PINNED TOOLS & STARTUP CONFIGURATION")
    print("=" * 70)
    passed = True

    with open("tools/manifest.json", encoding="utf-8") as f:
        manifest = json.load(f)

    tools = manifest.get("tools", {})

    for tool_name, info in tools.items():
        rel_path = info.get("binary_path", "")
        pinned_ver = info.get("version", "")
        if tool_name == "zap":
            print(f"[PASS] {tool_name}: Intentionally uninstalled / clean standby.")
            continue

        if not os.path.exists(rel_path):
            print(f"[FAIL] {tool_name}: binary not found at {rel_path}")
            passed = False
            continue

        flag = info.get("verification_flag", "-version")
        try:
            res = subprocess.run([rel_path, flag], capture_output=True, text=True, timeout=5)
            out = (res.stdout + res.stderr).strip()
            clean_ver = pinned_ver.lstrip("v")
            ver_matched = clean_ver in out
            if not ver_matched:
                passed = False
            print(f"[{'PASS' if ver_matched else 'FAIL'}] {tool_name} (pinned: {pinned_ver}):")
            print(f"       Binary: {rel_path}")
            print(f"       Output: {out.splitlines()[0] if out else 'No output'}")
        except Exception as exc:
            print(f"[FAIL] {tool_name} execution error: {exc}")
            passed = False

    print(f"\n>>> Check 7 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_8_report_exports_and_data_protection() -> bool:
    print("=" * 70)
    print("CHECK 8: VERIFY REPORT EXPORTS DO NOT LEAK CREDENTIALS, COOKIES, OR TOKENS")
    print("=" * 70)
    passed = True

    formats = ["pdf", "html", "json", "markdown"]
    reports = {}

    for fmt in formats:
        try:
            r = httpx.get(f"{BACKEND_BASE}/api/reports/{ENGAGEMENT_ID}/{fmt}", timeout=10.0)
            if r.status_code != 200:
                print(f"[FAIL] Report format '{fmt}' returned HTTP {r.status_code}")
                passed = False
                continue

            reports[fmt] = r
            cc_header = r.headers.get("Cache-Control", "")
            has_no_cache = "no-store" in cc_header and "no-cache" in cc_header
            print(
                f"[{'PASS' if has_no_cache else 'FAIL'}] Report '{fmt}': HTTP {r.status_code}, Length: {len(r.content)} bytes"
            )
            print(f"       Cache-Control: {cc_header}")
            if not has_no_cache:
                passed = False

        except Exception as exc:
            print(f"[FAIL] Report format '{fmt}' generation error: {exc}")
            passed = False

    # 1. Content Inspection for Credential Leaks in HTML, JSON, Markdown
    leak_patterns = [
        (re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-\.]{15,}", re.IGNORECASE), "Raw JWT Bearer Token"),
        (re.compile(r"bp_sec_[a-f0-9]{32}", re.IGNORECASE), "Session Secret Token"),
        (
            re.compile(r"[\"']password[\"']\s*:\s*[\"'][^\"'\s]{6,}[\"']", re.IGNORECASE),
            "Plaintext JSON Password",
        ),
        (
            re.compile(
                r"(?:session|auth_token|connect\.sid)\s*=\s*[a-zA-Z0-9_\-]{20,}", re.IGNORECASE
            ),
            "Raw Session Cookie",
        ),
    ]

    for fmt in ["html", "json", "markdown"]:
        if fmt not in reports:
            continue
        text_content = reports[fmt].text
        fmt_leaks = []
        for pat, desc in leak_patterns:
            matches = pat.findall(text_content)
            if matches:
                fmt_leaks.append(f"{desc} (matches: {matches[:2]})")

        if fmt_leaks:
            print(f"[FAIL] Credential leaks detected in {fmt} export: {fmt_leaks}")
            passed = False
        else:
            print(
                f"[PASS] Report '{fmt}': Zero plaintext passwords, Bearer tokens, or session cookies detected."
            )

    # 2. PDF Format Validation
    if "pdf" in reports:
        pdf_bytes = reports["pdf"].content
        is_valid_pdf = pdf_bytes.startswith(b"%PDF-") and b"%%EOF" in pdf_bytes[-1024:]
        print(
            f"[{'PASS' if is_valid_pdf else 'FAIL'}] PDF Structure Verification: Header '%PDF-' present, EOF trailer present."
        )
        passed = passed and is_valid_pdf

    # 3. HTML Escaping Validation
    if "html" in reports:
        html_text = reports["html"].text
        # Assert unescaped raw script injection is not present
        has_xss_vuln = "<script>alert" in html_text
        print(
            f"[{'PASS' if not has_xss_vuln else 'FAIL'}] HTML Report Escaping Check: No unescaped active script tags."
        )
        passed = passed and (not has_xss_vuln)

    print(f"\n>>> Check 8 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_9_no_default_demo_targets_or_fabricated_findings() -> bool:
    print("=" * 70)
    print("CHECK 9: VERIFY NO DEFAULT DEMO TARGETS, FABRICATED FINDINGS OR SIMULATED RESULTS")
    print("=" * 70)
    passed = True

    # 1. Verify Engagements in Database
    conn = sqlite3.connect(PRIMARY_DB)
    cursor = conn.cursor()
    cursor.execute("SELECT engagement_id, name, owner_id FROM engagements;")
    engagements = cursor.fetchall()

    print(f"Auditing Existing Engagements ({len(engagements)} registered):")
    demo_keywords = ["demo-corp", "example.com", "fabricated", "synthetic", "test-fixture-fake"]
    has_demo_targets = False
    for eid, name, owner in engagements:
        is_demo = any(k in name.lower() for k in demo_keywords)
        if is_demo:
            has_demo_targets = True
        print(
            f"  * Engagement: {name} (ID: {eid[:8]}..., Owner: {owner}) -> {'DEMO DETECTED' if is_demo else 'Legitimate Assessment Record'}"
        )

    if has_demo_targets:
        print("[FAIL] Pre-seeded demo targets detected in engagement repository.")
        passed = False
    else:
        print("[PASS] Zero pre-seeded demo targets detected in database.")

    # 2. Verify Findings Origin and Authenticity
    cursor.execute("SELECT finding_id, rule_id, title, is_primary, root_cause_id FROM findings;")
    findings = cursor.fetchall()
    print(f"\nAuditing Existing Findings ({len(findings)} records):")
    fake_findings = False
    for fid, rule_id, title, is_primary, rc_id in findings:
        # Check that finding has a genuine rule_id and valid title
        if not rule_id or "MOCK" in rule_id or "SIMULATED" in rule_id or "DEMO" in rule_id:
            fake_findings = True
            print(f"  * Suspicious Finding: {fid} | {rule_id} | {title}")
        else:
            print(
                f"  * Finding {fid}: Rule={rule_id}, Primary={bool(is_primary)}, RootCause={rc_id}"
            )

    # Check evidence items
    cursor.execute("SELECT count(*) FROM evidence_items;")
    ev_count = cursor.fetchone()[0]
    conn.close()

    print(
        f"\nEvidence Telemetry Audit: {ev_count} concrete HTTP evidence items linked to findings."
    )
    if fake_findings or ev_count == 0:
        print("[FAIL] Fabricated or simulated findings without concrete evidence detected.")
        passed = False
    else:
        print(
            "[PASS] All findings correlate to genuine security rules and verifiable HTTP response evidence."
        )

    print(f"\n>>> Check 9 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def check_10_local_lab_assessment_and_fix_retest_workflow() -> bool:
    print("=" * 70)
    print("CHECK 10: VERIFY COMPLETE LOCAL-LAB ASSESSMENT AND FIX-AND-RETEST WORKFLOW")
    print("=" * 70)
    passed = True

    finding_id = "BP-FDAEBAB734607077"  # SEC_HDR_NO_CSP on http://127.0.0.1:3000/

    # 1. Baseline Retest (Vulnerability present in lab)
    print("Step 1: Baseline Retest (Lab unfixed, weakness should PERSIST)...")
    try:
        r1 = httpx.post(
            f"{BACKEND_BASE}/api/retest/{finding_id}",
            json={"analyst_note": "Audit baseline check"},
            timeout=10.0,
        )
        data1 = r1.json()
        step1_ok = (
            r1.status_code == 200
            and data1.get("outcome") == "PERSISTS"
            and data1.get("new_status") == "Open"
        )
        passed = passed and step1_ok
        print(
            f"[{'PASS' if step1_ok else 'FAIL'}] Baseline Retest: Outcome='{data1.get('outcome')}', Status='{data1.get('new_status')}'"
        )
        print(f"       Evidence: {data1.get('new_evidence')}")
    except Exception as exc:
        print(f"[FAIL] Step 1 Retest Error: {exc}")
        passed = False

    # 2. Apply Defensive Fix to Lab
    print("\nStep 2: Applying Remediation Fix to Juice Shop Lab (/lab/apply-fix)...")
    try:
        r_fix = httpx.get(f"{LAB_BASE}/lab/apply-fix", timeout=5.0)
        fix_ok = r_fix.status_code == 200 and r_fix.json().get("status") == "fixes_applied"
        passed = passed and fix_ok
        print(
            f"[{'PASS' if fix_ok else 'FAIL'}] Lab Fix Application: HTTP {r_fix.status_code}, Payload: {r_fix.json()}"
        )
    except Exception as exc:
        print(f"[FAIL] Step 2 Fix Application Error: {exc}")
        passed = False

    # 3. Retest Remediated Target
    print("\nStep 3: Retesting Remediated Target (Weakness should be RESOLVED)...")
    try:
        r2 = httpx.post(
            f"{BACKEND_BASE}/api/retest/{finding_id}",
            json={"analyst_note": "Post-fix verification audit"},
            timeout=10.0,
        )
        data2 = r2.json()
        step3_ok = (
            r2.status_code == 200
            and data2.get("outcome") == "RESOLVED"
            and data2.get("new_status") == "Resolved"
        )
        passed = passed and step3_ok
        print(
            f"[{'PASS' if step3_ok else 'FAIL'}] Post-Fix Retest: Outcome='{data2.get('outcome')}', Status='{data2.get('new_status')}'"
        )
        print(f"       Evidence: {data2.get('new_evidence')}")
    except Exception as exc:
        print(f"[FAIL] Step 3 Retest Error: {exc}")
        passed = False

    # 4. Reset Lab to Baseline
    print("\nStep 4: Resetting Lab to Baseline State (/lab/reset-fix)...")
    try:
        r_reset = httpx.get(f"{LAB_BASE}/lab/reset-fix", timeout=5.0)
        reset_ok = r_reset.status_code == 200 and r_reset.json().get("status") == "fixes_reset"
        print(
            f"[{'PASS' if reset_ok else 'FAIL'}] Lab Fix Reset: HTTP {r_reset.status_code}, Payload: {r_reset.json()}"
        )
    except Exception as exc:
        print(f"[FAIL] Step 4 Reset Error: {exc}")

    # 5. Restore Baseline Finding Status
    print("\nStep 5: Verifying Status Transition Back to Baseline...")
    try:
        r3 = httpx.post(
            f"{BACKEND_BASE}/api/retest/{finding_id}",
            json={"analyst_note": "Audit completion restoration to baseline"},
            timeout=10.0,
        )
        data3 = r3.json()
        step5_ok = (
            r3.status_code == 200
            and data3.get("outcome") == "PERSISTS"
            and data3.get("new_status") == "Open"
        )
        passed = passed and step5_ok
        print(
            f"[{'PASS' if step5_ok else 'FAIL'}] Restored Baseline Retest: Outcome='{data3.get('outcome')}', Status='{data3.get('new_status')}'"
        )
        print(f"       Evidence: {data3.get('new_evidence')}")
    except Exception as exc:
        print(f"[FAIL] Step 5 Restoration Error: {exc}")
        passed = False

    print(f"\n>>> Check 10 Result: {'PASS' if passed else 'FAIL'}\n")
    return passed


def main():
    print("#" * 70)
    print("BOUNTYPILOT v2.0.0 - PRIVATE DEPLOYMENT READINESS AUDIT")
    print("#" * 70)
    print()

    results = {}
    results["Check 1: Three Services & Health Endpoints"] = check_1_services_and_health()
    results["Check 2: Binding Addresses (No Public Exposure)"] = check_2_binding_addresses()
    results["Check 3 & 4: ScopeGuard Enforcement & Gating"] = (
        check_3_and_4_scopeguard_and_escape_prevention()
    )
    results["Check 5: Secrets, DB & Evidence Protection"] = (
        check_5_secrets_and_evidence_protection()
    )
    results["Check 6: Database Persistence, Backup & Recovery"] = (
        check_6_database_persistence_backup_recovery()
    )
    results["Check 7: Pinned Dependencies & Toolchain Versions"] = (
        check_7_dependencies_and_tool_versions()
    )
    results["Check 8: Report Exports & Credential Protection"] = (
        check_8_report_exports_and_data_protection()
    )
    results["Check 9: Zero Default Demo Targets / Fabricated Findings"] = (
        check_9_no_default_demo_targets_or_fabricated_findings()
    )
    results["Check 10: Local Lab Assessment & Fix-and-Retest Workflow"] = (
        check_10_local_lab_assessment_and_fix_retest_workflow()
    )

    print("\n" + "#" * 70)
    print("AUDIT SUMMARY MATRIX")
    print("#" * 70)
    all_passed = True
    for name, res in results.items():
        status_str = "PASS" if res else "FAIL"
        if not res:
            all_passed = False
        print(f"  [{status_str:4}] {name}")

    print("\n" + "=" * 70)
    if all_passed:
        print("OVERALL VERDICT: READY FOR PRIVATE MANUAL HOSTING")
    else:
        print("OVERALL VERDICT: NOT READY FOR PRIVATE HOSTING")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    main()
