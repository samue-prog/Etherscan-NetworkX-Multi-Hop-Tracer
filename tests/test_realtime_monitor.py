import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.realtime_monitor import RealTimeMonitor


def test_per_sender_velocity_and_internal_payout(tmp_path):
    router = "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"
    watchlist = {
        router: {"tag": "Tornado_Cash_Router", "risk_level": "HIGH"}
    }
    monitor = RealTimeMonitor(
        api_key="dummy_key",
        addresses=[router],
        watchlist=watchlist,
        alert_eth_threshold=5.0,
        velocity_window_sec=600,
        velocity_max_tx=3,
        alert_log_path=tmp_path / "alerts.jsonl",
    )

    # Two different senders hitting the same router should NOT cross-contaminate burst counts
    tx_user_a = {
        "from": "0xusera",
        "to": router,
        "value": "0",
        "timeStamp": "1700000000",
        "functionName": "withdraw(bytes _proof, bytes32 _root)",
    }
    tx_user_b = {
        "from": "0xuserb",
        "to": router,
        "value": "0",
        "timeStamp": "1700000010",
        "functionName": "withdraw(bytes _proof, bytes32 _root)",
    }

    reasons_a1 = monitor._evaluate_rules(tx_user_a, internal_txs=[{"from": router, "to": "0xrecipient1", "value_eth": 10.0}])
    reasons_b1 = monitor._evaluate_rules(tx_user_b)

    assert "WATCHLIST_HIT_TO:Tornado_Cash_Router" in reasons_a1
    assert "HIGH_VALUE_INTERNAL_PAYOUT(10.00 ETH)" in reasons_a1
    assert "INTERNAL_ETH_PAYOUT(withdraw:10.0000 ETH)" in reasons_a1
    assert not any("VELOCITY_BURST" in r for r in reasons_a1)
    assert not any("VELOCITY_BURST" in r for r in reasons_b1)

    # Third TX from User A within 600s SHOULD trigger per-sender burst
    monitor._evaluate_rules({**tx_user_a, "timeStamp": "1700000020"})
    reasons_a3 = monitor._evaluate_rules({**tx_user_a, "timeStamp": "1700000030"})
    assert "SENDER_VELOCITY_BURST(3_TX_IN_600s)" in reasons_a3