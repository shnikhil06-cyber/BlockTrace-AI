"""
Generates realistic 1,000-transaction and 120-transaction forensic sample CSV kits
in `data/samples/` for upload testing and 1-click benchmarking.
"""

import hashlib
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd


BENIGN_SENDERS = [f"bc1q{hashlib.sha256(f'benign_s_{i}'.encode()).hexdigest()[:38]}" for i in range(150)]
BENIGN_RECEIVERS = [f"bc1q{hashlib.sha256(f'benign_r_{i}'.encode()).hexdigest()[:38]}" for i in range(200)]
WHALE_WALLETS = [f"3Whale{hashlib.sha256(f'whale_{i}'.encode()).hexdigest()[:28]}" for i in range(15)]
MIXER_WALLETS = [f"1Mixer{hashlib.sha256(f'mixer_{i}'.encode()).hexdigest()[:28]}" for i in range(25)]
DARKNET_WALLETS = [f"1Dark{hashlib.sha256(f'dark_{i}'.encode()).hexdigest()[:29]}" for i in range(20)]

BENIGN_ASNS = [
    ("AS13335", "US"), ("AS15169", "US"), ("AS16509", "US"), ("AS8075", "US"),
    ("AS3320", "DE"), ("AS12322", "FR"), ("AS25160", "JP"), ("AS4713", "JP"),
    ("AS2856", "GB"), ("AS6830", "NL"), ("AS13030", "CH"), ("AS55836", "SG"),
]

TOR_EXIT_ASNS = [
    ("AS9009", "DE"),
    ("AS200052", "SC"),
    ("AS60729", "NL"),
    ("AS202425", "RU"),
]

USER_AGENTS = [
    "/Satoshi:26.0.0/",
    "/Satoshi:25.1.0/",
    "/BitcoinCore:27.0.0/",
    "/Satoshi:24.0.1/",
]


def _make_ip(seed: int, is_tor: bool = False) -> str:
    if is_tor:
        return f"185.220.{100 + (seed % 30)}.{seed % 250 + 1}"
    return f"{(seed * 17) % 200 + 20}.{(seed * 31) % 250 + 1}.{(seed * 7) % 250 + 1}.{seed % 250 + 1}"


def generate_dataset(count: int = 1000, seed: int = 42) -> tuple[pd.DataFrame, pd.DataFrame]:
    rng = random.Random(seed)
    base_time = datetime(2026, 4, 1, 10, 0, 0, tzinfo=timezone.utc)
    transactions = []
    network_logs = []
    net_log_id = 1

    # Maintain sequential peeling chain links
    peel_prev = WHALE_WALLETS[0]

    for i in range(1, count + 1):
        tx_time = base_time + timedelta(minutes=i * 4 + rng.randint(0, 180))
        block_height = 840000 + (i // 7)
        frac = i / count

        if frac <= 0.78:
            senders = [rng.choice(BENIGN_SENDERS)]
            receivers = [rng.choice(BENIGN_RECEIVERS), rng.choice(BENIGN_SENDERS)]
            amount = round(rng.uniform(0.015, 3.85), 6)
            size_vbytes = rng.randint(140, 260)
            fee_rate = round(rng.uniform(12.0, 38.0), 1)
            fee_btc = round((fee_rate * size_vbytes) / 1e8, 8)
            is_rbf = rng.random() < 0.25
            is_tor = False
            asn_pool = BENIGN_ASNS
            hop_count = rng.randint(2, 4)
        elif frac <= 0.84:
            n_in = rng.randint(6, 12)
            n_out = rng.randint(6, 12)
            senders = rng.sample(BENIGN_SENDERS + MIXER_WALLETS, n_in)
            denom = rng.choice([0.05, 0.1, 0.5])
            receivers = [rng.choice(MIXER_WALLETS) for _ in range(n_out)]
            amount = round(denom * n_out, 6)
            size_vbytes = 100 + n_in * 68 + n_out * 31
            fee_rate = round(rng.uniform(55.0, 120.0), 1)
            fee_btc = round((fee_rate * size_vbytes) / 1e8, 8)
            is_rbf = True
            is_tor = rng.random() < 0.6
            asn_pool = TOR_EXIT_ASNS if is_tor else BENIGN_ASNS
            hop_count = rng.randint(3, 5)
        elif frac <= 0.89:
            n_in = rng.randint(10, 20)
            senders = rng.sample(BENIGN_SENDERS, n_in)
            receivers = [rng.choice(WHALE_WALLETS)]
            amount = round(rng.uniform(12.0, 65.0), 4)
            size_vbytes = 80 + n_in * 68 + 34
            fee_rate = round(rng.uniform(70.0, 160.0), 1)
            fee_btc = round((fee_rate * size_vbytes) / 1e8, 8)
            is_rbf = False
            is_tor = rng.random() < 0.4
            asn_pool = TOR_EXIT_ASNS if is_tor else BENIGN_ASNS
            hop_count = rng.randint(2, 4)
        elif frac <= 0.94:
            next_peel = f"1Peel{hashlib.sha256(f'peel_{i}'.encode()).hexdigest()[:28]}"
            senders = [peel_prev]
            peel_amt = round(rng.uniform(0.2, 1.8), 4)
            change_amt = round(rng.uniform(35.0, 150.0), 4)
            receivers = [rng.choice(BENIGN_RECEIVERS), next_peel]
            peel_prev = next_peel
            amount = round(peel_amt + change_amt, 4)
            size_vbytes = 224
            fee_rate = round(rng.uniform(25.0, 60.0), 1)
            fee_btc = round((fee_rate * size_vbytes) / 1e8, 8)
            is_rbf = True
            is_tor = True
            asn_pool = TOR_EXIT_ASNS
            hop_count = rng.randint(2, 3)
        elif frac <= 0.975:
            senders = [rng.choice(DARKNET_WALLETS)]
            n_out = rng.randint(8, 18)
            receivers = rng.sample(BENIGN_RECEIVERS, n_out)
            amount = round(0.00000546 * n_out, 8)
            size_vbytes = 68 + n_out * 34
            fee_rate = round(rng.uniform(110.0, 240.0), 1)
            fee_btc = round((fee_rate * size_vbytes) / 1e8, 8)
            is_rbf = False
            is_tor = True
            asn_pool = TOR_EXIT_ASNS
            hop_count = rng.randint(3, 5)
        else:
            senders = [rng.choice(DARKNET_WALLETS)]
            receivers = [rng.choice(DARKNET_WALLETS), rng.choice(MIXER_WALLETS)]
            amount = round(rng.uniform(4.5, 38.0), 4)
            size_vbytes = rng.randint(220, 480)
            fee_rate = round(rng.uniform(85.0, 210.0), 1)
            fee_btc = round((fee_rate * size_vbytes) / 1e8, 8)
            is_rbf = True
            is_tor = True
            asn_pool = TOR_EXIT_ASNS
            hop_count = rng.randint(3, 5)

        tx_id = hashlib.sha256(f"blocktrace_tx_{count}_{i}_{amount}".encode()).hexdigest()

        transactions.append({
            "tx_id": tx_id,
            "timestamp": tx_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "block_height": block_height,
            "sender_addresses": "|".join(senders),
            "receiver_addresses": "|".join(receivers),
            "amount_btc": amount,
            "fee_btc": fee_btc,
            "fee_rate_sat_vb": fee_rate,
            "size_vbytes": size_vbytes,
            "input_count": len(senders),
            "output_count": len(receivers),
            "locktime": 0 if not is_rbf else block_height - 1,
            "is_rbf": is_rbf,
        })

        mempool_delay_sec = rng.randint(25, 360) if frac <= 0.78 else rng.randint(80, 620)
        first_seen_time = tx_time - timedelta(seconds=mempool_delay_sec)

        for hop in range(hop_count):
            hop_asn, hop_country = rng.choice(asn_pool) if hop == 0 else rng.choice(BENIGN_ASNS)
            hop_ip = _make_ip(i * 13 + hop * 97, is_tor=(hop == 0 and is_tor))
            hop_delta_ms = 0 if hop == 0 else (hop * rng.randint(85, 240) + rng.randint(5, 45))
            hop_latency = round(
                rng.uniform(180.0, 420.0) if (hop == 0 and is_tor) else rng.uniform(15.0, 85.0),
                1,
            )
            event_type = "inv_broadcast" if hop == 0 else ("peer_relay" if hop < hop_count - 1 else "mempool_accept")

            network_logs.append({
                "log_id": f"net_{net_log_id:06d}",
                "tx_id": tx_id,
                "timestamp_observed": (first_seen_time + timedelta(milliseconds=hop_delta_ms)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC",
                "ip_address": hop_ip,
                "port": 8333,
                "event_type": event_type,
                "latency_ms": hop_latency,
                "country": hop_country,
                "asn": hop_asn,
                "user_agent": rng.choice(USER_AGENTS),
                "is_tor": bool(hop == 0 and is_tor),
                "is_vpn": bool(hop == 0 and frac > 0.975),
            })
            net_log_id += 1

    return pd.DataFrame(transactions), pd.DataFrame(network_logs)


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "data" / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)

    df_tx_1000, df_net_1000 = generate_dataset(1000, seed=42)
    df_tx_1000.to_csv(out_dir / "transactions_1000.csv", index=False)
    df_net_1000.to_csv(out_dir / "network_logs_1000.csv", index=False)

    df_tx_120, df_net_120 = generate_dataset(120, seed=99)
    df_tx_120.to_csv(out_dir / "sample_transactions_120.csv", index=False)
    df_net_120.to_csv(out_dir / "sample_network_logs_120.csv", index=False)

    print(f"Generated {len(df_tx_1000)} txs & {len(df_net_1000)} network logs in {out_dir}")


if __name__ == "__main__":
    main()
