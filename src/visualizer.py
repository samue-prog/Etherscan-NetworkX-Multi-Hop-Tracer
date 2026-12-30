from pathlib import Path
from typing import Dict
import networkx as nx
from pyvis.network import Network


def export_interactive_graph(
    graph: nx.DiGraph,
    output_html: str | Path,
    watchlist: Dict[str, dict] | None = None,
) -> Path:
    """Export traced NetworkX graph to an interactive PyVis HTML visualization."""
    watchlist = watchlist or {}
    out_path = Path(output_html)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    net = Network(
        height="750px",
        width="100%",
        directed=True,
        bgcolor="#111827",
        font_color="white",
    )

    for node, attrs in graph.nodes(data=True):
        hop = attrs.get("hop", 0)
        label_tag = attrs.get("label", "Unattributed")

        if node in watchlist:
            color = "#ef4444"  # Red: Watchlist Hit
        elif hop == 0:
            color = "#3b82f6"  # Blue: Seed Address
        else:
            color = "#10b981"  # Green: Traced Counterparty

        short_addr = f"{node[:6]}...{node[-4:]}" if len(node) > 12 else node
        net.add_node(
            node,
            label=short_addr,
            title=f"Address: {node}\nHop: {hop}\nTag: {label_tag}",
            color=color,
        )

    for u, v, data in graph.edges(data=True):
        net.add_edge(
            u,
            v,
            label=f"{data.get('total_eth', 0):.2f} ETH",
            title=f"TX Count: {data.get('tx_count', 1)} | Last TX: {data.get('last_tx', 'N/A')}",
        )

    net.save_graph(str(out_path))
    return out_path