"""
Forensic Analysis Entrypoint for BlockTrace AI.
Reads JSON configuration & raw CSV/JSON evidence from stdin, runs the full
ingestion -> validation -> correlation -> feature extraction -> Isolation Forest
-> SHAP explainability -> NetworkX graph -> analytics pipeline, and emits JSON on stdout.
"""

import io
import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

# Ensure engine directory is importable regardless of cwd
ENGINE_DIR = Path(__file__).resolve().parent
if str(ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ENGINE_DIR))

from blocktrace.analytics import build_analytics_bundle
from blocktrace.correlation import CorrelationEngine, OriginTracer
from blocktrace.graph import ForensicGraphBuilder, GraphAnalyzer
from blocktrace.ingestion import parse_network_logs, parse_transactions, validate_forensic_data
from blocktrace.ml import AnomalyDetector, ForensicExplainer, extract_forensic_features


DATA_DIR = ENGINE_DIR.parent / "data" / "samples"


def _build_synthetic_demo() -> tuple[str, str]:
    """Generates a deterministic 120-transaction synthetic demo dataset with P2P logs."""
    import hashlib

    rng = np.random.default_rng(42)
    base = pd.Timestamp("2026-10-20T09:00:00Z")
    txs: list[dict[str, Any]] = []
    logs: list[dict[str, Any]] = []

    benign_asns = [("AS13335", "US"), ("AS15169", "US"), ("AS3320", "DE"), ("AS25160", "JP"), ("AS2856", "GB"), ("AS6830", "NL")]
    tor_asns = [("AS200052", "SC"), ("AS60729", "NL"), ("AS9009", "DE"), ("AS202425", "RU")]

    for i in range(120):
        is_peel = 104 <= i < 110
        is_fanout = 110 <= i < 115
        is_coinjoin = 115 <= i < 118
        is_dust = i >= 118
        anomaly = i >= 104

        tid = hashlib.sha256(f"blocktrace-demo-tx-{i}".encode()).hexdigest()
        t_block = base + pd.Timedelta(seconds=i * 150)

        if is_peel:
            amt = float(rng.uniform(24.0, 48.0))
            fee_sats = int(rng.integers(25000, 65000))
            in_cnt, out_cnt = 1, 2
            sender = f"bc1q_peel_vault_{i - 104:02d}"
            receiver = f"bc1q_peel_vault_{i - 103:02d}|bc1q_exit_cashout_{i:02d}"
            is_tor = True
        elif is_fanout:
            amt = float(rng.uniform(15.0, 42.0))
            fee_sats = int(rng.integers(60000, 110000))
            in_cnt, out_cnt = 1, 24
            sender = "1DarkRansomVault001"
            receiver = "|".join(f"bc1q_mule_{i}_{k:02d}" for k in range(5))
            is_tor = True
        elif is_coinjoin:
            amt = 2.5
            fee_sats = int(rng.integers(32000, 58000))
            in_cnt, out_cnt = 8, 8
            sender = "|".join(f"1MixIn_{i}_{k}" for k in range(4))
            receiver = "|".join(f"1MixOut_{i}_{k}" for k in range(4))
            is_tor = True
        elif is_dust:
            amt = 0.00006
            fee_sats = int(rng.integers(45000, 80000))
            in_cnt, out_cnt = 1, 10
            sender = "1DustTracker001"
            receiver = "|".join(f"bc1q_victim_{i}_{k}" for k in range(4))
            is_tor = True
        else:
            amt = float(rng.uniform(0.02, 2.8))
            fee_sats = int(rng.integers(1200, 4800))
            in_cnt, out_cnt = int(rng.integers(1, 3)), 2
            sender = f"bc1q_wallet_{i // 3:03d}"
            receiver = f"bc1q_wallet_{(i // 3) + 1:03d}"
            is_tor = False

        txs.append({
            "tx_id": tid,
            "timestamp": t_block.isoformat(),
            "block_height": 845000 + (i // 5),
            "amount_btc": round(amt, 8),
            "fee_sats": fee_sats,
            "size_bytes": 250 if in_cnt == 1 and out_cnt <= 2 else 220 + in_cnt * 68 + out_cnt * 32,
            "input_count": in_cnt,
            "output_count": out_cnt,
            "sender": sender,
            "receiver": receiver,
            "is_rbf": anomaly,
        })

        # Mempool propagation precedes block inclusion
        first_seen = t_block - pd.Timedelta(seconds=int(rng.integers(45, 240)))
        for j in range(3):
            asn, cc = tor_asns[i % len(tor_asns)] if (j == 0 and is_tor) else benign_asns[(i + j) % len(benign_asns)]
            ip = f"185.220.{100 + (i % 20)}.{(i + j) % 240 + 1}" if (j == 0 and is_tor) else f"198.51.{(i % 200) + 1}.{(j + 1) * 11}"
            delta_ms = 0 if j == 0 else j * (8 if anomaly else 320)
            logs.append({
                "tx_id": tid,
                "peer_ip": ip,
                "seen_ts": (first_seen + pd.Timedelta(milliseconds=delta_ms)).isoformat(),
                "asn": asn,
                "country": cc,
                "event_type": "inv_broadcast" if j == 0 else "peer_relay",
                "latency_ms": float(rng.uniform(190, 380) if (j == 0 and is_tor) else rng.uniform(18, 75)),
                "is_tor": bool(j == 0 and is_tor),
                "is_vpn": bool(j == 0 and is_fanout),
            })

    return json.dumps(txs), json.dumps(logs)


def run_pipeline(payload: dict[str, Any]) -> dict[str, Any]:
    mode = payload.get("mode", "upload")
    contamination = float(payload.get("contamination", 0.08))
    contamination = min(max(contamination, 0.01), 0.30)

    if mode == "demo" or payload.get("demo"):
        tx_text, net_text = _build_synthetic_demo()
        tx_fmt, net_fmt = "json", "json"
    elif mode == "benchmark":
        tx_path = DATA_DIR / "transactions_1000.csv"
        net_path = DATA_DIR / "network_logs_1000.csv"
        if not tx_path.exists():
            raise ValueError("Benchmark dataset not found on disk.")
        tx_text = tx_path.read_text(encoding="utf-8")
        net_text = net_path.read_text(encoding="utf-8") if net_path.exists() else ""
        tx_fmt, net_fmt = "csv", "csv"
    else:
        tx_text = str(payload.get("transactions") or "")
        net_text = str(payload.get("networkLogs") or "")
        tx_fmt = str(payload.get("format") or "auto")
        net_fmt = str(payload.get("networkFormat") or tx_fmt or "auto")

    if not tx_text.strip():
        raise ValueError("Transactions: no data supplied.")

    df_tx = parse_transactions(io.StringIO(tx_text), file_type=tx_fmt)
    if len(df_tx) < 2:
        raise ValueError("At least 2 valid transactions are required for anomaly analysis.")

    df_net = None
    if net_text.strip():
        df_net = parse_network_logs(io.StringIO(net_text), file_type=net_fmt)

    quality = validate_forensic_data(df_tx, df_net)
    if not quality.is_valid:
        raise ValueError("; ".join(quality.errors))

    correlator = CorrelationEngine()
    df_corr = correlator.correlate(df_tx, df_net)
    corr_summary = correlator.compute_summary(df_corr, df_net)

    X, meta = extract_forensic_features(df_corr)
    detector = AnomalyDetector(contamination=contamination, n_estimators=150, random_state=42)
    scored_df = detector.fit_predict(X, meta)

    explainer = ForensicExplainer(detector.model, list(X.columns))
    explanations = explainer.explain_dataset(X, scored_df)
    exp_by_tx = {e["txId"]: e for e in explanations}

    # Trace propagation origins in batch for correlated transactions
    tracer = OriginTracer()
    correlated_tx_ids = scored_df[scored_df["network_correlated"]]["tx_id"].tolist()
    traces_by_tx = tracer.trace_batch(correlated_tx_ids, df_net)

    # Build NetworkX graph & analyze topology
    graph_builder = ForensicGraphBuilder()
    G = graph_builder.build_graph(scored_df, df_net, max_txs=120)
    graph_payload = GraphAnalyzer().serialize(G)

    # Build analytics bundle
    analytics_payload = build_analytics_bundle(scored_df)

    # Serialize scored transactions
    feature_cols = list(X.columns)
    tx_records: list[dict[str, Any]] = []
    for _, row in scored_df.iterrows():
        tx_id = str(row["tx_id"])
        pos = int(row["_feature_row_pos"]) if "_feature_row_pos" in row else 0
        x_row = X.iloc[pos] if 0 <= pos < len(X) else X.iloc[0]
        exp = exp_by_tx.get(tx_id, {})
        senders = row.get("sender_addresses", []) or []
        receivers = row.get("receiver_addresses", []) or []

        tx_records.append({
            "txId": tx_id,
            "rank": int(row["risk_rank"]),
            "timestamp": row["timestamp"].isoformat() if pd.notna(row["timestamp"]) else "",
            "blockHeight": int(row.get("block_height", 0)),
            "amountBtc": round(float(row["amount_btc"]), 8),
            "feeBtc": round(float(row["fee_btc"]), 8),
            "feeRateSatVb": round(float(row["fee_rate_sat_vb"]), 2),
            "sizeVbytes": int(row.get("size_vbytes", 220)),
            "inputCount": int(row["input_count"]),
            "outputCount": int(row["output_count"]),
            "isRbf": bool(row.get("is_rbf", False)),
            "senderAddresses": [str(s) for s in senders],
            "receiverAddresses": [str(r) for r in receivers],
            "sender": str(senders[0]) if senders else "",
            "receiver": str(receivers[0]) if receivers else "",
            "riskScore": float(row["anomaly_score"]),
            "rawScore": round(float(row.get("raw_anomaly_score", 0.0)), 5),
            "riskTier": str(row["risk_tier"]),
            "anomalous": bool(row["is_anomaly"]),
            "pattern": str(row["forensic_pattern"]),
            "networkCorrelated": bool(row["network_correlated"]),
            "observedNodeCount": int(row["observed_node_count"]),
            "firstSeenTimestamp": row["first_seen_timestamp"].isoformat() if pd.notna(row["first_seen_timestamp"]) else "",
            "confirmationDelaySec": float(row["confirmation_delay_sec"]),
            "propagationSpreadMs": float(row["propagation_spread_ms"]),
            "meanLatencyMs": float(row["mean_latency_ms"]),
            "earliestIp": str(row["earliest_ip"]),
            "earliestNodeId": str(row["earliest_node_id"]),
            "earliestAsn": str(row["earliest_asn"]),
            "earliestCountry": str(row["earliest_country"]),
            "earliestEvent": str(row["earliest_event"]),
            "isTorProxy": bool(row["is_tor_proxy_origin"]),
            "isBulletproof": bool(row["is_bulletproof_origin"]),
            "burstVelocity": float(row["burst_velocity"]),
            "correlationStatus": str(row["correlation_status"]),
            "relayIps": [str(x) for x in (row.get("relay_ips") or [])],
            "relayAsns": [str(x) for x in (row.get("relay_asns") or [])],
            "relayCountries": [str(x) for x in (row.get("relay_countries") or [])],
            "factors": exp.get("topDrivers", []),
            "narrativeBullets": exp.get("narrativeBullets", []),
            "summaryText": exp.get("summaryText", ""),
            "featureVector": {col: round(float(x_row[col]), 4) for col in feature_cols},
            "originTrace": traces_by_tx.get(tx_id),
        })

    critical_count = int((scored_df["risk_tier"] == "CRITICAL").sum())
    high_count = int((scored_df["risk_tier"] == "HIGH").sum())
    medium_count = int((scored_df["risk_tier"] == "MEDIUM").sum())
    low_count = int((scored_df["risk_tier"] == "LOW").sum())
    normal_count = int((scored_df["risk_tier"] == "NORMAL").sum())
    anomalies_count = int(scored_df["is_anomaly"].sum())
    suspicious_vol = float(scored_df[scored_df["risk_tier"].isin(["CRITICAL", "HIGH"])]["amount_btc"].sum())
    total_vol = float(scored_df["amount_btc"].sum())

    warnings = list(quality.warnings)
    warnings.extend([
        "Risk scores are relative to this dataset using Isolation Forest, not calibrated probabilities or proof of crime.",
        "First-seen P2P peers are network observations, not definitive proof of transaction origination.",
        "SHAP contributions reflect Isolation Forest path-length shifts relative to the dataset baseline.",
    ])

    return {
        "analyzedAt": pd.Timestamp.now(tz="UTC").isoformat(),
        "transactionCount": len(tx_records),
        "anomalyCount": anomalies_count,
        "telemetry": {
            "totalTxs": corr_summary.total_txs,
            "matchedTxs": corr_summary.matched_txs,
            "unmatchedTxs": corr_summary.unmatched_txs,
            "correlationRatePct": corr_summary.correlation_rate_pct,
            "totalNetworkLogs": corr_summary.total_network_logs,
            "uniqueOriginIps": corr_summary.unique_origin_ips,
            "uniqueCountries": corr_summary.unique_countries,
            "torProxyBroadcasts": corr_summary.tor_proxy_broadcasts,
            "bulletproofBroadcasts": corr_summary.bulletproof_broadcasts,
            "avgPropagationSpreadMs": corr_summary.avg_propagation_spread_ms,
            "avgConfirmationDelaySec": corr_summary.avg_confirmation_delay_sec,
            "criticalCount": critical_count,
            "highCount": high_count,
            "mediumCount": medium_count,
            "lowCount": low_count,
            "normalCount": normal_count,
            "anomaliesCount": anomalies_count,
            "suspiciousVolumeBtc": round(suspicious_vol, 4),
            "totalVolumeBtc": round(total_vol, 4),
            "contamination": contamination,
        },
        "validation": quality.to_dict(),
        "transactions": tx_records,
        "graph": graph_payload,
        "analytics": analytics_payload,
        "warnings": warnings,
    }


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        result = run_pipeline(payload)
        sys.stdout.write(json.dumps(result))
        return 0
    except ValueError as exc:
        sys.stderr.write(json.dumps({"error": str(exc), "kind": "input"}))
        return 2
    except Exception as exc:
        sys.stderr.write(json.dumps({"error": f"Analysis engine failure: {exc}", "trace": traceback.format_exc()}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
