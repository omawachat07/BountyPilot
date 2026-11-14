"""Automated installation script for Batch 1 tools and Nuclei templates."""

import json
import logging
import sys
import time

from bountypilot.tools.manager import PINNED_TOOLS, ToolchainManager

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("Batch1Installer")


def install_batch1() -> None:
    mgr = ToolchainManager()
    tools = ["subfinder", "dnsx", "httpx", "katana", "nuclei"]
    results = []

    print("=================================================================")
    print("  BountyPilot — Installing Operational Toolchain Batch 1")
    print("=================================================================")

    for tool_name in tools:
        t0 = time.time()
        tool_def = PINNED_TOOLS[tool_name]
        print(f"\n[+] Installing {tool_def.display_name} ({tool_def.pinned_version}) ...")
        print(f"    Source: {tool_def.download_url}")
        print(f"    Expected SHA-256: {tool_def.sha256_checksum}")
        try:
            res = mgr.install_tool(tool_name, confirm=True)
            elapsed = time.time() - t0
            print(f"    [SUCCESS] Installed in {elapsed:.1f}s -> {res['path']}")
            print(f"    Verified SHA-256: {res['sha256']}")
            print(f"    Detected Version: {res['version']}")
            results.append(res)
        except Exception as e:
            print(f"    [FAILED] {tool_name}: {e}")
            logger.exception("Failed installing %s", tool_name)
            sys.exit(1)

    # Install Nuclei Templates
    t0 = time.time()
    print("\n[+] Installing Nuclei Templates (v10.5.2, Commit 5442582) ...")
    try:
        t_res = mgr.install_nuclei_templates(confirm=True)
        elapsed = time.time() - t0
        print(f"    [SUCCESS] Installed in {elapsed:.1f}s -> {t_res['path']}")
        print(f"    Verified SHA-256: {t_res['sha256']}")
        results.append(t_res)
    except Exception as e:
        print(f"    [FAILED] Nuclei templates: {e}")
        logger.exception("Failed installing templates")
        sys.exit(1)

    print("\n=================================================================")
    print("  Batch 1 Installation Complete!")
    print("=================================================================")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    install_batch1()
