import sys
from pathlib import Path
import networkx as nx

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.heuristics import flag_heuristics


def test_flag_heuristics_detects_structural_and_watchlist():
    g = nx.DiGraph()
    seed = "0xseed"
    pass_node = "0xpass"
    fan_out = "0xfan"
    sanctioned = "0xbad"

    g.add_node(seed, hop=0)
    g.add_node(pass_node, hop=1)
    g.add_node(fan_out, hop=2)
    g.add_node(sanctioned, hop=3)

    # Passthrough: 1 in, 1 out
    g.add_edge(seed, pass_node)
    g.add_edge(pass_node, fan_out)

    # Fan-out: 1 in, 3 out
    g.add_edge(fan_out, sanctioned)
    g.add_edge(fan_out, "0xdest1")
    g.add_edge(fan_out, "0xdest2")

    watchlist = {
        sanctioned: {"tag": "OFAC_Test", "risk_level": "CRITICAL"}
    }

    df = flag_heuristics(g, watchlist=watchlist)
    results = dict(zip(df["address"], df["heuristics"]))

    assert "PASSTHROUGH_CANDIDATE" in results[pass_node]
    assert "FAN_OUT_DISTRIBUTION" in results[fan_out]
    assert "WATCHLIST_HIT:OFAC_Test" in results[sanctioned]