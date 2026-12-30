from typing import Dict
import networkx as nx
import pandas as pd


def flag_heuristics(graph: nx.DiGraph, watchlist: Dict[str, dict] | None = None) -> pd.DataFrame:
    """Apply structural AML/forensic heuristics and watchlist matching to traced graph."""
    watchlist = watchlist or {}
    findings = []

    for node, attrs in graph.nodes(data=True):
        in_deg = graph.in_degree(node)
        out_deg = graph.out_degree(node)
        heuristics = []

        meta = watchlist.get(node, {})
        if meta:
            heuristics.append(f"WATCHLIST_HIT:{meta.get('tag', 'UNKNOWN')}")

        if in_deg == 1 and out_deg == 1:
            heuristics.append("PASSTHROUGH_CANDIDATE")
        if in_deg >= 1 and out_deg >= 3:
            heuristics.append("FAN_OUT_DISTRIBUTION")
        if in_deg >= 3 and out_deg <= 1:
            heuristics.append("CONSOLIDATION_NODE")

        if heuristics:
            findings.append(
                {
                    "address": node,
                    "hop": attrs.get("hop"),
                    "in_degree": in_deg,
                    "out_degree": out_deg,
                    "watchlist_tag": meta.get("tag", "None"),
                    "risk_level": meta.get("risk_level", "STRUCTURAL"),
                    "heuristics": ", ".join(heuristics),
                }
            )

    columns = [
        "address",
        "hop",
        "in_degree",
        "out_degree",
        "watchlist_tag",
        "risk_level",
        "heuristics",
    ]
    return pd.DataFrame(findings, columns=columns)