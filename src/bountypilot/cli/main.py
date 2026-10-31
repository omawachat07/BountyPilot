"""BountyPilot command-line interface entry point."""

import argparse
import sys

from bountypilot import __version__
from bountypilot.core.config import BountyPilotConfig


def build_parser() -> argparse.ArgumentParser:
    """Construct command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="bountypilot",
        description="BountyPilot - Defensive Web Application Security Assessment Platform",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"BountyPilot v{__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # version subcommand
    subparsers.add_parser("version", help="Display application version and safety defaults")

    # config subcommand
    subparsers.add_parser("config", help="Display current security bounds and configuration")

    return parser


def handle_version() -> int:
    """Print application version and execution mode."""
    print(f"BountyPilot v{__version__}")
    print("Mode: Defensive Web Security Testing (Offline-first, bounded network engine)")
    print("Safety Policy: Non-destructive, GET/HEAD/OPTIONS only, strict scope enforcement")
    return 0


def handle_config() -> int:
    """Print active configuration parameters and safety limits."""
    config = BountyPilotConfig()
    print("BountyPilot Active Safety Configuration:")
    print(f"  - Max Requests/Engagement : {config.network.max_requests_per_engagement}")
    print(f"  - Request Rate Target     : {config.network.requests_per_second} req/sec")
    print(f"  - Connection Timeout      : {config.network.connection_timeout_seconds}s")
    print(f"  - Read Timeout            : {config.network.read_timeout_seconds}s")
    print(f"  - Max Response Size       : {config.network.max_response_bytes} bytes")
    print(f"  - Max Redirect Hops       : {config.network.max_redirects}")
    print(f"  - Enforce TLS Verify      : {config.network.verify_tls}")
    print(f"  - Max Crawl Depth         : {config.crawler.max_depth}")
    print(f"  - Max Discovered Pages    : {config.crawler.max_pages}")
    print(f"  - Private Network Opt-in  : {config.allow_private_network}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Main CLI execution loop."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        return handle_version()
    elif args.command == "config":
        return handle_config()
    else:
        # Default action when run without arguments or with --help
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
