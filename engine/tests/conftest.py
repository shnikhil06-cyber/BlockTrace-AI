import hashlib
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

ENGINE_DIR = Path(__file__).resolve().parent.parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))


def make_test_datasets(n_normal: int = 30, include_anomalies: bool = True, seed: int = 42):
    rng = random.Random(seed)
    base = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    tx_rows = []
    net_rows = []

    for i in range(n_normal):
        tid = hashlib.sha256(f"norm_{seed}_{i}".encode()).hexdigest()
        t_block = base + timedelta(minutes=i * 5)
        tx_rows.append({
            "tx_id": tid,
            "timestamp": t_block.isoformat(),
            "block_height": 840000 + i,
            "sender_addresses": f"bc1q_s_{i % 6}",
            "receiver_addresses": f"bc1q_r_{i % 8}|bc1q_s_{i % 6}",
            "amount_btc": round(rng.uniform(0.05, 2.0), 5),
            "fee_btc": 0.00004,
            "size_vbytes": 220,
            "input_count": 1,
            "output_count": 2,
            "is_rbf": False,
            "scenario_tag": "normal",
        })
        t_seen = t_block - timedelta(seconds=90)
        for j in range(3):
            net_rows.append({
                "tx_id": tid,
                "timestamp_observed": (t_seen + timedelta(milliseconds=j * 220)).isoformat(),
                "ip_address": f"198.51.100.{(i + j) % 20 + 1}",
                "asn": "AS15169",
                "country": "US",
                "event_type": "inv_broadcast" if j == 0 else "peer_relay",
                "latency_ms": 35.0 + j * 10.0,
            })

    if include_anomalies:
        # Ransomware fan-out
        tid_fan = hashlib.sha256(f"fan_{seed}".encode()).hexdigest()
        t_fan = base + timedelta(hours=3)
        tx_rows.append({
            "tx_id": tid_fan,
            "timestamp": t_fan.isoformat(),
            "block_height": 840100,
            "sender_addresses": "1DarkRansom01",
            "receiver_addresses": "|".join(f"1Mule_{k}" for k in range(18)),
            "amount_btc": 42.5,
            "fee_btc": 0.0025,
            "size_vbytes": 750,
            "input_count": 1,
            "output_count": 18,
            "is_rbf": True,
            "scenario_tag": "ransomware_fanout",
        })
        for j in range(4):
            net_rows.append({
                "tx_id": tid_fan,
                "timestamp_observed": (t_fan - timedelta(seconds=120) + timedelta(milliseconds=j * 6)).isoformat(),
                "ip_address": f"185.220.101.{j + 1}",
                "asn": "AS200052",
                "country": "DE",
                "event_type": "inv_broadcast" if j == 0 else "peer_relay",
                "latency_ms": 220.0,
            })

        # Sequential peeling chain (2 hops)
        for step, (s_addr, r_addr) in enumerate([
            ("1PeelStart", "1PeelMid|1PeelCashout1"),
            ("1PeelMid", "1PeelEnd|1PeelCashout2"),
        ]):
            tid_p = hashlib.sha256(f"peel_{seed}_{step}".encode()).hexdigest()
            t_p = base + timedelta(hours=4, minutes=step * 10)
            tx_rows.append({
                "tx_id": tid_p,
                "timestamp": t_p.isoformat(),
                "block_height": 840105 + step,
                "sender_addresses": s_addr,
                "receiver_addresses": r_addr,
                "amount_btc": 35.0 - step * 3.0,
                "fee_btc": 0.0012,
                "size_vbytes": 224,
                "input_count": 1,
                "output_count": 2,
                "is_rbf": True,
                "scenario_tag": "peeling_chain",
            })
            net_rows.append({
                "tx_id": tid_p,
                "timestamp_observed": (t_p - timedelta(seconds=60)).isoformat(),
                "ip_address": "185.220.102.9",
                "asn": "AS60729",
                "country": "NL",
                "event_type": "inv_broadcast",
                "latency_ms": 250.0,
            })

    df_tx_raw = pd.DataFrame(tx_rows)
    df_net_raw = pd.DataFrame(net_rows)
    import io
    from blocktrace.ingestion import parse_transactions, parse_network_logs
    df_tx = parse_transactions(io.StringIO(df_tx_raw.to_csv(index=False)), file_type="csv")
    df_tx["scenario_tag"] = df_tx_raw["scenario_tag"].values
    df_net = parse_network_logs(io.StringIO(df_net_raw.to_csv(index=False)), file_type="csv")
    return df_tx, df_net
