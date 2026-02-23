import argparse
import asyncio

from config import DEFAULT_PORTS, ScanConfig
from data.db import Database
from scanner.engine import ScannerEngine
from scanner.targets import load_targets


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Aegis-Agent async security research tool")
    parser.add_argument(
        "--targets",
        help="Path to file containing newline-separated IPs/hosts to scan",
    )
    parser.add_argument(
        "--ports",
        help="Comma-separated list of ports to scan (default: AI agent ports)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        help="Maximum concurrent connections",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        help="Per-request timeout in seconds",
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help="Generate responsible disclosure markdown for pending findings",
    )
    parser.add_argument(
        "--contact-email",
        default="your-email@domain.com",
        help="Contact email to embed in disclosure messages",
    )
    parser.add_argument(
        "--research-id",
        default="001",
        help="Research identifier embedded in the user-agent and disclosures",
    )
    return parser.parse_args()


def build_config(args: argparse.Namespace) -> ScanConfig:
    parsed_ports = DEFAULT_PORTS
    if args.ports:
        parsed_ports = tuple(int(p.strip()) for p in args.ports.split(",") if p.strip()) or DEFAULT_PORTS
    return ScanConfig(
        ports=parsed_ports,
        connection_limit=args.concurrency or ScanConfig.connection_limit,
        timeout=args.timeout or ScanConfig.timeout,
        user_agent=f"AegisAgent-Research-Bot (contact: {args.contact_email}; research-id: {args.research_id})",
    )


async def run(args: argparse.Namespace) -> None:
    config = build_config(args)
    targets = load_targets(args.targets)

    if not targets and not args.notify:
        print("No targets provided and notify not requested. Supply --targets or --notify.")
        return

    if targets:
        engine = ScannerEngine(config, Database(config.db_path))
        results = await engine.scan(targets)
        successes = [r for r in results if r.ok]
        print(f"Completed {len(results)} probes across {len(targets)} hosts. {len(successes)} responded.")

    if args.notify:
        from notifier.runner import generate_notifications

        db = Database(config.db_path)
        messages = await generate_notifications(db, contact_email=args.contact_email, research_id=args.research_id)
        for message in messages:
            print("\n--- Disclosure Draft ---\n")
            print(message)
        if not messages:
            print("No pending findings to notify.")


def main() -> None:
    args = parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
