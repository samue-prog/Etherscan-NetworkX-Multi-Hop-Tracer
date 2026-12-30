import json
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set

import requests

ETHERSCAN_V2_URL = "https://api.etherscan.io/v2/api"


class RealTimeMonitor:
    def __init__(
        self,
        api_key: str,
        addresses: List[str],
        watchlist: Dict[str, dict] | None = None,
        chain_id: int = 1,
        alert_eth_threshold: float = 5.0,
        velocity_window_sec: int = 600,
        velocity_max_tx: int = 3,
        resolve_internal: bool = True,
        alert_log_path: str | Path = "outputs/alerts/realtime_alerts.jsonl",
        webhook_url: str | None = None,
    ):
        if not api_key:
            raise ValueError("Missing ETHERSCAN_API_KEY.")
        self.api_key = api_key
        self.addresses = [a.lower() for a in addresses]
        self.watchlist = watchlist or {}
        self.chain_id = chain_id
        self.alert_eth_threshold = alert_eth_threshold
        self.velocity_window_sec = velocity_window_sec
        self.velocity_max_tx = velocity_max_tx
        self.resolve_internal = resolve_internal
        self.alert_log_path = Path(alert_log_path)
        self.alert_log_path.parent.mkdir(parents=True, exist_ok=True)
        self.webhook_url = webhook_url

        self.seen_tx_hashes: Set[str] = set()
        # Per-sender rolling timestamps to prevent shared-router false positives
        self.tx_timestamps: Dict[str, deque] = defaultdict(deque)
        self.last_block_by_addr: Dict[str, int] = {}

    def get_latest_block(self) -> int:
        """Fetch current Ethereum head block number via Etherscan API v2."""
        params = {
            "chainid": self.chain_id,
            "module": "proxy",
            "action": "eth_blockNumber",
            "apikey": self.api_key,
        }
        resp = requests.get(ETHERSCAN_V2_URL, params=params, timeout=15)
        resp.raise_for_status()
        result = resp.json().get("result", "0x0")
        return int(result, 16)

    def _fetch_since_block(self, address: str, start_block: int) -> list:
        """Fetch transactions for address from start_block onward."""
        params = {
            "chainid": self.chain_id,
            "module": "account",
            "action": "txlist",
            "address": address,
            "startblock": start_block,
            "endblock": 99999999,
            "page": 1,
            "offset": 100,
            "sort": "asc",
            "apikey": self.api_key,
        }
        time.sleep(0.25)
        resp = requests.get(ETHERSCAN_V2_URL, params=params, timeout=15)
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("status") == "1" and isinstance(payload.get("result"), list):
            return payload["result"]
        return []

    def _fetch_internal_transfers(self, tx_hash: str) -> List[dict]:
        """Resolve internal ETH transfers for 0.0 ETH smart-contract calls (e.g., mixer withdrawals)."""
        params = {
            "chainid": self.chain_id,
            "module": "account",
            "action": "txlistinternal",
            "txhash": tx_hash,
            "apikey": self.api_key,
        }
        time.sleep(0.25)
        resp = requests.get(ETHERSCAN_V2_URL, params=params, timeout=15)
        resp.raise_for_status()
        payload = resp.json()

        internals = []
        if payload.get("status") == "1" and isinstance(payload.get("result"), list):
            for itx in payload["result"]:
                if itx.get("isError") == "1":
                    continue
                val_eth = int(itx.get("value", 0)) / 1e18
                if val_eth > 0:
                    internals.append(
                        {
                            "from": (itx.get("from") or "").lower(),
                            "to": (itx.get("to") or "").lower(),
                            "value_eth": round(val_eth, 6),
                        }
                    )
        return internals

    @staticmethod
    def parse_method_name(tx: dict) -> str:
        """Extract clean smart contract function name or fallback to methodId/native_transfer."""
        fn = (tx.get("functionName") or "").strip()
        if fn:
            return fn.split("(")[0].strip()
        method_id = (tx.get("methodId") or "").strip()
        if method_id and method_id != "0x":
            return method_id
        return "native_transfer"

    def _evaluate_rules(self, tx: dict, internal_txs: List[dict] | None = None) -> List[str]:
        """Evaluate real-time AML/TMS rules against outer and internal transaction data."""
        reasons = []
        internal_txs = internal_txs or []
        sender = (tx.get("from") or "").lower()
        receiver = (tx.get("to") or "").lower()
        value_eth = int(tx.get("value", 0)) / 1e18
        tx_ts = int(tx.get("timeStamp", time.time()))
        method_name = self.parse_method_name(tx)

        # Rule 1: Watchlist Counterparty Screening (outer + internal recipients)
        for role, party in [("FROM", sender), ("TO", receiver)]:
            if party in self.watchlist:
                tag = self.watchlist[party].get("tag", "WATCHLIST")
                reasons.append(f"WATCHLIST_HIT_{role}:{tag}")

        for itx in internal_txs:
            itx_to = itx.get("to", "")
            if itx_to in self.watchlist:
                tag = self.watchlist[itx_to].get("tag", "WATCHLIST")
                reasons.append(f"WATCHLIST_HIT_INTERNAL_TO:{tag}")

        # Rule 2: High-Value Transfer Threshold (outer ETH or hidden internal ETH payout)
        internal_total_eth = sum(i.get("value_eth", 0.0) for i in internal_txs)
        if value_eth >= self.alert_eth_threshold:
            reasons.append(f"HIGH_VALUE_TX(>={self.alert_eth_threshold} ETH)")
        elif internal_total_eth >= self.alert_eth_threshold:
            reasons.append(f"HIGH_VALUE_INTERNAL_PAYOUT({internal_total_eth:.2f} ETH)")

        # Rule 3: Hidden Internal Payout / Withdrawal Detection on 0.0 ETH calls
        if value_eth == 0 and internal_txs:
            reasons.append(f"INTERNAL_ETH_PAYOUT({method_name}:{internal_total_eth:.4f} ETH)")

        # Rule 4: Per-Sender Rolling Velocity Burst Detection
        if sender:
            window = self.tx_timestamps[sender]
            window.append(tx_ts)
            while window and (tx_ts - window[0]) > self.velocity_window_sec:
                window.popleft()
            if len(window) >= self.velocity_max_tx:
                reasons.append(f"SENDER_VELOCITY_BURST({len(window)}_TX_IN_{self.velocity_window_sec}s)")

        return reasons

    def _emit_alert(self, alert: dict) -> None:
        """Print structured alert to console, append to JSONL audit log, and optionally notify webhook."""
        print(
            f"\n[ALERT] {alert['timestamp_utc']} | Block {alert['block_number']} | "
            f"{alert['value_eth']} ETH | Method: {alert['method']}\n"
            f"        Flow  : {alert['from'][:10]}... -> {alert['to'][:10]}...\n"
            f"        Rules : {', '.join(alert['reasons'])}\n"
            f"        TX    : https://etherscan.io/tx/{alert['tx_hash']}"
        )
        for itx in alert.get("internal_transfers", []):
            print(
                f"        Internal Payout: {itx['from'][:10]}... -> {itx['to']} "
                f"({itx['value_eth']} ETH)"
            )

        with self.alert_log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(alert) + "\n")

        if self.webhook_url:
            try:
                requests.post(
                    self.webhook_url,
                    json={"text": f"On-Chain Alert: {alert['value_eth']} ETH | {alert['method']} | {alert['reasons']} | {alert['tx_hash']}"},
                    timeout=5,
                )
            except requests.RequestException:
                pass

    def poll_once(self) -> int:
        """Run one polling cycle across all monitored addresses."""
        alerts_triggered = 0
        for addr in self.addresses:
            start_blk = self.last_block_by_addr.get(addr, 0)
            txs = self._fetch_since_block(addr, start_blk)

            for tx in txs:
                tx_hash = tx.get("hash")
                if not tx_hash or tx_hash in self.seen_tx_hashes:
                    continue
                self.seen_tx_hashes.add(tx_hash)

                blk_num = int(tx.get("blockNumber", 0))
                if blk_num >= self.last_block_by_addr.get(addr, 0):
                    self.last_block_by_addr[addr] = blk_num + 1

                if tx.get("isError") == "1":
                    continue

                sender = (tx.get("from") or "").lower()
                receiver = (tx.get("to") or "").lower()
                value_eth = round(int(tx.get("value", 0)) / 1e18, 6)

                # Resolve internal payouts when a 0.0 ETH call touches a monitored/watchlist contract
                internal_txs = []
                if self.resolve_internal and value_eth == 0.0 and (sender in self.watchlist or receiver in self.watchlist):
                    internal_txs = self._fetch_internal_transfers(tx_hash)

                reasons = self._evaluate_rules(tx, internal_txs=internal_txs)
                if reasons:
                    ts_utc = datetime.fromtimestamp(
                        int(tx["timeStamp"]), tz=timezone.utc
                    ).strftime("%Y-%m-%d %H:%M:%S UTC")

                    alert = {
                        "timestamp_utc": ts_utc,
                        "monitored_address": addr,
                        "block_number": blk_num,
                        "tx_hash": tx_hash,
                        "method": self.parse_method_name(tx),
                        "from": sender,
                        "to": receiver,
                        "value_eth": value_eth,
                        "internal_transfers": internal_txs,
                        "reasons": reasons,
                    }
                    self._emit_alert(alert)
                    alerts_triggered += 1

        return alerts_triggered

    def run(self, poll_interval_sec: int = 15, lookback_blocks: int = 20, max_cycles: int | None = None) -> None:
        """Start continuous real-time monitoring loop."""
        head_block = self.get_latest_block()
        initial_start = max(0, head_block - lookback_blocks)
        for addr in self.addresses:
            self.last_block_by_addr[addr] = initial_start

        print(f"[*] Real-Time On-Chain Monitor Started (Head Block: {head_block})")
        print(f"[*] Monitoring {len(self.addresses)} address(es) from block {initial_start} every {poll_interval_sec}s...")
        print("[*] Press Ctrl+C to stop.\n")

        cycle = 0
        try:
            while max_cycles is None or cycle < max_cycles:
                cycle += 1
                now_str = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
                count = self.poll_once()
                print(f"[{now_str}] Cycle {cycle} complete — {count} alert(s) triggered.")
                if max_cycles is None or cycle < max_cycles:
                    time.sleep(poll_interval_sec)
        except KeyboardInterrupt:
            print("\n[*] Monitor stopped cleanly by investigator.")