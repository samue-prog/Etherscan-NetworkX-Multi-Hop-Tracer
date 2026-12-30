import argparse
import os
import sys
from pathlib import Path
from dotenv import load_dotenv

# Ensure repo root is on sys.path when running directly
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.heuristics import flag_heuristics
from src.tracer import OnChainTracer, load_watchlist
from src.visualizer import export_interactive_graph


def main():
    load_dotenv(ROOT_DIR / ".env")

    parser = argparse.ArgumentParser(description="Etherscan Multi-Hop Forensic Tracer")
    parser.add_argument("--address", required=True, help="Seed Ethereum address (0x...)")
    parser.add_argument("--hops", type=int, default=2, help="Maximum hop depth (default: 2)")
    parser.add_argument("--min-eth", type=float, default=0.05, help="Minimum ETH filter (default: 0.05)")
    parser.add_argument("--max-tx", type=int, default=15, help="Max outgoing TXs per node (default: 15)")
    parser.add_argument("--case-name", default="eth_trace", help="Prefix for output files")
    args = parser.parse_args()

    api_key = os.getenv("ETHERSCAN_API_KEY", "")
    watchlist = load_watchlist(ROOT_DIR / "watchlists" / "high_risk_addresses.json")

    tracer = OnChainTracer(api_key=api_key, watchlist=watchlist)
    graph = tracer.trace_outgoing(
        seed_address=args.address,
        max_hops=args.hops,
        min_eth_value=args.min_eth,
        max_tx_per_node=args.max_tx,
    )

    audit_path = ROOT_DIR / "outputs" / "audit_trails" / f"{args.case_name}_audit_trail.csv"
    heuristics_path = ROOT_DIR / "outputs" / "heuristics" / f"{args.case_name}_heuristics.csv"
    graph_path = ROOT_DIR / "outputs" / "graphs" / f"{args.case_name}_graph.html"

    audit_path.parent.mkdir(parents=True, exist_ok=True)
    heuristics_path.parent.mkdir(parents=True, exist_ok=True)

    df_audit = tracer.get_audit_dataframe()
    df_audit.to_csv(audit_path, index=False)

    df_heuristics = flag_heuristics(graph, watchlist=watchlist)
    df_heuristics.to_csv(heuristics_path, index=False)

    export_interactive_graph(graph, output_html=graph_path, watchlist=watchlist)

    print(f"[+] Nodes traced : {graph.number_of_nodes()}")
    print(f"[+] Edges traced : {graph.number_of_edges()}")
    print(f"[+] Audit CSV    : {audit_path}")
    print(f"[+] Heuristics   : {heuristics_path}")
    print(f"[+] Graph HTML   : {graph_path}")


if __name__ == "__main__":
    main()