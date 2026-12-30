import argparse
import os
import sys
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.realtime_monitor import RealTimeMonitor
from src.tracer import load_watchlist


def main():
    load_dotenv(ROOT_DIR / ".env")

    parser = argparse.ArgumentParser(description="Real-Time Ethereum Transaction Monitor")
    parser.add_argument(
        "--addresses",
        help="Comma-separated addresses to watch (defaults to watchlists/high_risk_addresses.json)",
    )
    parser.add_argument("--alert-eth", type=float, default=5.0, help="Alert threshold in ETH (default: 5.0)")
    parser.add_argument("--velocity-max", type=int, default=3, help="Per-sender TX burst threshold (default: 3)")
    parser.add_argument("--velocity-window", type=int, default=600, help="Velocity window in seconds (default: 600)")
    parser.add_argument("--interval", type=int, default=15, help="Poll interval in seconds (default: 15)")
    parser.add_argument("--lookback-blocks", type=int, default=50, help="Blocks to look back at startup (default: 50)")
    parser.add_argument("--no-internal", action="store_true", help="Disable internal TX lookup on 0.0 ETH calls")
    parser.add_argument("--cycles", type=int, default=None, help="Optional max polling cycles (default: infinite)")
    args = parser.parse_args()

    api_key = os.getenv("ETHERSCAN_API_KEY", "")
    webhook_url = os.getenv("ALERT_WEBHOOK_URL")
    watchlist = load_watchlist(ROOT_DIR / "watchlists" / "high_risk_addresses.json")

    if args.addresses:
        targets = [a.strip() for a in args.addresses.split(",") if a.strip()]
    else:
        targets = list(watchlist.keys())

    monitor = RealTimeMonitor(
        api_key=api_key,
        addresses=targets,
        watchlist=watchlist,
        alert_eth_threshold=args.alert_eth,
        velocity_window_sec=args.velocity_window,
        velocity_max_tx=args.velocity_max,
        resolve_internal=not args.no_internal,
        webhook_url=webhook_url,
    )
    monitor.run(
        poll_interval_sec=args.interval,
        lookback_blocks=args.lookback_blocks,
        max_cycles=args.cycles,
    )


if __name__ == "__main__":
    main()