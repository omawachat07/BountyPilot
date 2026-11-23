#!/usr/bin/env python3
"""BountyPilot Platform Launcher.

Manages prerequisite verification, local-first binding checks,
backend FastAPI daemon, Vite frontend dev server, and optional Juice Shop lab.
Provides graceful shutdown and clean terminal reporting.
"""

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
DB_PATH = PROJECT_ROOT / "bountypilot.db"


def print_banner() -> None:
    banner = r"""
  =============================================================
     BountyPilot v2.0.0 -- Defensive Web Security Platform
  =============================================================
    """
    print(banner)


def is_port_available(port: int, host: str = "127.0.0.1") -> bool:
    """Check if a specific TCP port is available on the local interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def find_available_port(start_port: int, host: str = "127.0.0.1", max_attempts: int = 50) -> int:
    """Find the first available TCP port starting from start_port."""
    for p in range(start_port, start_port + max_attempts):
        if is_port_available(p, host):
            return p
    return start_port


def check_prerequisites() -> None:
    """Verify system prerequisites: Python version, Node.js, and directory structure."""
    print("[1/4] Checking environment prerequisites...")

    py_ver = sys.version_info
    print(f"      Python: {py_ver.major}.{py_ver.minor}.{py_ver.micro} (AMD64)")
    if py_ver.major < 3 or (py_ver.major == 3 and py_ver.minor < 11):
        print("[-] ERROR: Python 3.11 or higher is required.")
        sys.exit(1)

    node_path = shutil.which("node")
    if not node_path:
        print("[-] ERROR: Node.js is not found in PATH. Please install Node.js 18+.")
        sys.exit(1)

    npm_path = shutil.which("npm")
    if not npm_path:
        print("[-] ERROR: npm is not found in PATH.")
        sys.exit(1)

    node_modules = FRONTEND_DIR / "node_modules"
    if not node_modules.exists():
        print("      Installing frontend dependencies (npm install)...")
        res = subprocess.run([npm_path, "install"], cwd=FRONTEND_DIR, shell=True)
        if res.returncode != 0:
            print("[-] ERROR: Failed to install frontend dependencies.")
            sys.exit(1)

    print("      [+] Python and Node.js prerequisites satisfied.")


def check_database() -> None:
    """Verify SQLite database accessibility and schema state."""
    print("[2/4] Initializing local SQLite database...")
    try:
        from bountypilot.storage.database import Database
        from bountypilot.storage.repository import Repository

        db = Database(str(DB_PATH))
        db.init_schema()
        repo = Repository(db)
        engs = repo.list_engagements()
        db.close()
        print(
            f"      [+] Storage initialized cleanly at {DB_PATH.name} ({len(engs)} engagements loaded)."
        )
    except Exception as exc:
        print(f"[-] ERROR initializing database: {exc}")
        sys.exit(1)


def launch_services(
    backend_port: int | None = None,
    frontend_port: int | None = None,
    lab_port: int = 3000,
    start_lab: bool = True,
) -> None:
    """Launch backend, frontend, and test lab bound strictly to 127.0.0.1."""
    print("[3/4] Resolving service binding ports...")

    # Determine backend port
    if backend_port is not None:
        actual_backend_port = backend_port
    else:
        actual_backend_port = 8000 if is_port_available(8000) else find_available_port(8080)

    # Determine frontend port
    if frontend_port is not None:
        actual_frontend_port = frontend_port
    else:
        actual_frontend_port = 5173 if is_port_available(5173) else find_available_port(5174)

    print(f"      Backend port  : {actual_backend_port}")
    print(f"      Frontend port : {actual_frontend_port}")

    print("[4/4] Starting BountyPilot daemons...")

    # 1. FastAPI Backend Daemon
    py_exe = sys.executable
    backend_cmd = [
        py_exe,
        "-m",
        "uvicorn",
        "bountypilot.api.app:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(actual_backend_port),
        "--log-level",
        "warning",
    ]

    backend_env = dict(
        os.environ,
        PYTHONPATH=str(PROJECT_ROOT / "src"),
        BOUNTYPILOT_DB=str(DB_PATH),
    )

    backend_proc = subprocess.Popen(
        backend_cmd,
        cwd=PROJECT_ROOT,
        env=backend_env,
    )

    # 2. Vite Frontend Dev Server
    npm_path = shutil.which("npm") or "npm"
    frontend_cmd = f'"{npm_path}" run dev -- --host 127.0.0.1 --port {actual_frontend_port}'

    frontend_env = dict(
        os.environ,
        VITE_BACKEND_PORT=str(actual_backend_port),
        VITE_PORT=str(actual_frontend_port),
    )

    frontend_proc = subprocess.Popen(
        frontend_cmd,
        cwd=FRONTEND_DIR,
        env=frontend_env,
        shell=True,
    )

    # 3. Optional Juice Shop Lab Server
    lab_proc = None
    if start_lab:
        if is_port_available(lab_port):
            lab_script = PROJECT_ROOT / "scripts" / "juice_shop_lab.py"
            if lab_script.exists():
                lab_proc = subprocess.Popen(
                    [py_exe, str(lab_script)],
                    cwd=PROJECT_ROOT,
                )
                print(f"      [+] Local Juice Shop Lab started on port {lab_port}.")
        else:
            print(f"      [i] Port {lab_port} already in use; skipping internal lab launcher.")

    # Wait for backend to respond
    time.sleep(1.5)

    print("\n  =============================================================")
    print(f"  [>] BountyPilot Workbench UI : http://127.0.0.1:{actual_frontend_port}")
    print(f"  [+] REST API & Embedded SPA : http://127.0.0.1:{actual_backend_port}")
    print(f"  [*] Interactive API Docs    : http://127.0.0.1:{actual_backend_port}/docs")
    if lab_proc:
        print(f"  [~] Juice Shop Test Lab     : http://127.0.0.1:{lab_port}")
    print("  =============================================================")
    print("  Press Ctrl+C to terminate all services cleanly.\n")

    def handle_exit(_signum: int, _frame: object) -> None:
        print("\n[*] Shutting down BountyPilot services...")
        for p in [frontend_proc, backend_proc, lab_proc]:
            if p:
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
        print("[+] All BountyPilot services stopped. Goodbye.")
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)
    signal.signal(signal.SIGTERM, handle_exit)

    try:
        while True:
            time.sleep(1)
            if backend_proc.poll() is not None:
                print("[-] Backend process terminated unexpectedly.")
                break
            if frontend_proc.poll() is not None:
                print("[-] Frontend process terminated unexpectedly.")
                break
    except KeyboardInterrupt:
        handle_exit(0, None)


def main() -> None:
    parser = argparse.ArgumentParser(description="BountyPilot Local Platform Launcher")
    parser.add_argument(
        "--backend-port",
        type=int,
        default=None,
        help="Port for FastAPI backend (default: 8000 or 8080)",
    )
    parser.add_argument(
        "--frontend-port",
        type=int,
        default=None,
        help="Port for Vite frontend dev server (default: 5173 or 5174)",
    )
    parser.add_argument(
        "--lab-port",
        type=int,
        default=3000,
        help="Port for Juice Shop simulation lab (default: 3000)",
    )
    parser.add_argument(
        "--no-lab", action="store_true", help="Do not start local Juice Shop test lab"
    )

    args = parser.parse_args()

    print_banner()
    check_prerequisites()
    check_database()
    launch_services(
        backend_port=args.backend_port,
        frontend_port=args.frontend_port,
        lab_port=args.lab_port,
        start_lab=not args.no_lab,
    )


if __name__ == "__main__":
    main()
