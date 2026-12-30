import json
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import networkx as nx
import pandas as pd
import requests

ETHERSCAN_V2_URL = "https://api.etherscan.io/v2/api"
DEFAULT_CHAIN_ID = 1  # Ethereum Mainnet


def load_watchlist(watchlist_path: str | Path) -> Dict[str, dict]:
    """Load public high-risk/sanctioned address watchlist keyed by lowercase address."""
    path = Path(watchlist_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        raw = json.load(f)
    return {addr.lower(): meta for addr, meta in raw.items()}


class OnChainTracer:
    def __init__(
        self,
        api_key: str,
        watchlist: Dict[str, dict] | None = None,
        chain_id: int = DEFAULT_CHAIN_ID,
        rate_limit_sec: float = 0.25,
    ):
        if not api_key:
            raise ValueError("Missing ETHERSCAN_API_KEY. Set it in .env or environment variables.")
        self.api_key = api_key
        self.watchlist = watchlist or {}
        self.chain_id = chain_id
        self.rate_limit_sec = rate_limit_sec
        self.graph = nx.DiGraph()
        self.audit_records: List[dict] = []

    def _get_transactions(self, address: str, action: str = "txlist", offset: int = 200) -> list:
        """Fetch transactions from Etherscan API v2."""
        params = {
            "chainid": self.chain_id,
            "module": "account",
            "action": action,
            "address": address,
            "startblock": 0,
            "endblock": 99999999,
            "page": 1,
            "offset": offset,
            "sort": "desc",
            "apikey": self.api_key,
        }
        time.sleep(self.rate_limit_sec)
        resp = requests.get(ETHERSCAN_V2_URL, params=params, timeout=15)
        resp.raise_for_status()
        payload = resp.json()

        if payload.get("status") == "1" and isinstance(payload.get("result"), list):
            return payload["result"]

        msg = payload.get("message", "")
        if msg != "No transactions found":
            print(f"[!] Etherscan API notice for {address[:10]}...: {msg} | {payload.get('result')}")
        return []

    def trace_outgoing(
        self,
        seed_address: str,
        max_hops: int = 2,
        min_eth_value: float = 0.01,
        max_tx_per_node: int = 15,
    ) -> nx.DiGraph:
        """Breadth-first trace of outgoing ETH flows starting from seed_address."""
        seed = seed_address.lower()
        visited = set()
        queue = deque([(seed, 0)])

        seed_meta = self.watchlist.get(seed, {})
        self.graph.add_node(
            seed,
            hop=0,
            label=seed_meta.get("tag", "Seed_Address"),
            risk_level=seed_meta.get("risk_level", "SEED"),
        )

        while queue:
            current_addr, hop = queue.popleft()
            if current_addr in visited or hop >= max_hops:
                continue
            visited.add(current_addr)

            txs = self._get_transactions(current_addr, action="txlist", offset=200)
            outgoing_count = 0

            for tx in txs:
                if tx.get("isError") == "1":
                    continue

                sender = (tx.get("from") or "").lower()
                receiver = (tx.get("to") or "").lower()
                if sender != current_addr or not receiver:
                    continue

                value_eth = int(tx.get("value", 0)) / 1e18
                if value_eth < min_eth_value:
                    continue

                ts_utc = datetime.fromtimestamp(
                    int(tx["timeStamp"]), tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC")

                recv_meta = self.watchlist.get(receiver, {})
                risk_tag = recv_meta.get("tag", "Unattributed")
                risk_level = recv_meta.get("risk_level", "UNRATED")

                if receiver not in self.graph:
                    self.graph.add_node(
                        receiver,
                        hop=hop + 1,
                        label=risk_tag,
                        risk_level=risk_level,
                    )

                if self.graph.has_edge(sender, receiver):
                    self.graph[sender][receiver]["total_eth"] += value_eth
                    self.graph[sender][receiver]["tx_count"] += 1
                    self.graph[sender][receiver]["last_tx"] = tx["hash"]
                else:
                    self.graph.add_edge(
                        sender,
                        receiver,
                        total_eth=value_eth,
                        tx_count=1,
                        last_tx=tx["hash"],
                    )

                self.audit_records.append(
                    {
                        "hop": hop + 1,
                        "timestamp_utc": ts_utc,
                        "block_number": int(tx["blockNumber"]),
                        "tx_hash": tx["hash"],
                        "from_address": sender,
                        "to_address": receiver,
                        "value_eth": round(value_eth, 6),
                        "to_risk_tag": risk_tag,
                        "risk_level": risk_level,
                    }
                )

                outgoing_count += 1
                if receiver not in visited and hop + 1 < max_hops:
                    queue.append((receiver, hop + 1))

                if outgoing_count >= max_tx_per_node:
                    break

        return self.graph

    def get_audit_dataframe(self) -> pd.DataFrame:
        """Return forensic audit trail as a Pandas DataFrame."""
        columns = [
            "hop",
            "timestamp_utc",
            "block_number",
            "tx_hash",
            "from_address",
            "to_address",
            "value_eth",
            "to_risk_tag",
            "risk_level",
        ]
        if not self.audit_records:
            return pd.DataFrame(columns=columns)
        return pd.DataFrame(self.audit_records, columns=columns)