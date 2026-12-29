"""
Advanced Analytics Payloads for BlockTrace-AI.
Computes pure-JSON data structures for wallet risk profiling, temporal heatmaps,
behavioral fingerprint radar, fee distributions, pattern sunburst, propagation scatter,
global geo origins, and acyclic Sankey BTC flows.
"""

from typing import Any, Optional

import numpy as np
import pandas as pd

from blocktrace.correlation.cluster import NetworkClusterer


COUNTRY_CODES: dict[str, tuple[str, float, float]] = {
    "US": ("United States", 37.09, -95.71),
    "DE": ("Germany", 51.17, 10.45),
    "NL": ("Netherlands", 52.13, 5.29),
    "SG": ("Singapore", 1.35, 103.82),
    "JP": ("Japan", 36.20, 138.25),
    "CH": ("Switzerland", 46.82, 8.23),
    "IS": ("Iceland", 64.96, -19.02),
    "SE": ("Sweden", 60.13, 18.64),
    "CA": ("Canada", 56.13, -106.35),
    "GB": ("United Kingdom", 55.38, -3.44),
    "RU": ("Russia", 61.52, 105.32),
    "RO": ("Romania", 45.94, 24.97),
    "CN": ("China", 35.86, 104.19),
    "FR": ("France", 46.23, 2.21),
    "AU": ("Australia", -25.27, 133.78),
    "UA": ("Ukraine", 48.38, 31.17),
    "IR": ("Iran", 32.43, 53.69),
    "SC": ("Seychelles", -4.68, 55.49),
    "UNKNOWN": ("Unknown", 0.0, 0.0),
}


def build_wallet_risk_profiles(scored_df: pd.DataFrame, top_n: int = 100) -> list[dict[str, Any]]:
    """Aggregates per-address risk across all sender/receiver appearances."""
    records: list[dict[str, Any]] = []
    for _, row in scored_df.iterrows():
        tx_id = str(row["tx_id"])
        score = float(row.get("anomaly_score", 0.0))
        tier = str(row.get("risk_tier", "NORMAL"))
        pattern = str(row.get("forensic_pattern", "BENIGN_PROFILE"))
        amt = float(row.get("amount_btc", 0.0))

        for addr in row.get("sender_addresses", []) or []:
            if addr:
                records.append({
                    "address": str(addr),
                    "role": "sender",
                    "tx_id": tx_id,
                    "anomaly_score": score,
                    "risk_tier": tier,
                    "pattern": pattern,
                    "amount_btc": amt,
                })
        for addr in row.get("receiver_addresses", []) or []:
            if addr:
                records.append({
                    "address": str(addr),
                    "role": "receiver",
                    "tx_id": tx_id,
                    "anomaly_score": score,
                    "risk_tier": tier,
                    "pattern": pattern,
                    "amount_btc": amt,
                })

    if not records:
        return []

    df_rec = pd.DataFrame(records)
    df_rec["is_flagged"] = df_rec["risk_tier"].isin(["CRITICAL", "HIGH"])

    profile = df_rec.groupby("address").agg(
        tx_count=("tx_id", "nunique"),
        flagged_txs=("is_flagged", "sum"),
        total_btc=("amount_btc", "sum"),
        max_risk_score=("anomaly_score", "max"),
        mean_risk_score=("anomaly_score", "mean"),
        sender_count=("role", lambda x: int((x == "sender").sum())),
        receiver_count=("role", lambda x: int((x == "receiver").sum())),
    ).reset_index()

    tier_map = df_rec.groupby("address")["risk_tier"].agg(lambda x: x.value_counts().idxmax()).reset_index()
    tier_map.columns = ["address", "dominant_tier"]
    pattern_map = df_rec.groupby("address")["pattern"].agg(lambda x: x.value_counts().idxmax()).reset_index()
    pattern_map.columns = ["address", "dominant_pattern"]

    profile = profile.merge(tier_map, on="address").merge(pattern_map, on="address")
    profile = profile.sort_values("max_risk_score", ascending=False).reset_index(drop=True)
    profile["risk_rank"] = np.arange(1, len(profile) + 1)

    return [
        {
            "address": str(r["address"]),
            "txCount": int(r["tx_count"]),
            "flaggedTxs": int(r["flagged_txs"]),
            "totalBtc": round(float(r["total_btc"]), 4),
            "maxRiskScore": round(float(r["max_risk_score"]), 1),
            "meanRiskScore": round(float(r["mean_risk_score"]), 1),
            "senderCount": int(r["sender_count"]),
            "receiverCount": int(r["receiver_count"]),
            "dominantTier": str(r["dominant_tier"]),
            "dominantPattern": str(r["dominant_pattern"]),
            "riskRank": int(r["risk_rank"]),
        }
        for _, r in profile.head(top_n).iterrows()
    ]


def build_temporal_heatmap(scored_df: pd.DataFrame) -> dict[str, Any]:
    """Computes transaction counts grouped by Risk Tier × UTC Hour of Day."""
    tiers = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NORMAL"]
    if scored_df.empty or "timestamp" not in scored_df.columns:
        return {"tiers": tiers, "hours": list(range(24)), "matrix": [[0] * 24 for _ in tiers]}

    df = scored_df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["timestamp"])
    df["hour"] = df["timestamp"].dt.hour

    grouped = df.groupby(["risk_tier", "hour"]).size().reset_index(name="count")
    pivot = grouped.pivot(index="risk_tier", columns="hour", values="count").fillna(0)
    pivot = pivot.reindex(tiers, fill_value=0)
    for h in range(24):
        if h not in pivot.columns:
            pivot[h] = 0
    pivot = pivot[sorted(pivot.columns)]

    return {
        "tiers": tiers,
        "hours": list(range(24)),
        "matrix": [[int(pivot.loc[t, h]) for h in range(24)] for t in tiers],
    }


def build_radar_comparison(scored_df: pd.DataFrame) -> list[dict[str, Any]]:
    """Computes normalized 6-axis behavioral radar comparing CRITICAL/HIGH vs NORMAL."""
    metrics = [
        ("Fee Density (sat/vB)", "fee_rate_sat_vb"),
        ("Output Fan-out", "output_count"),
        ("Volume (BTC)", "amount_btc"),
        ("P2P Observers", "observed_node_count"),
        ("Propagation (ms)", "propagation_spread_ms"),
        ("Confirm Delay (s)", "confirmation_delay_sec"),
    ]

    susp = scored_df[scored_df["risk_tier"].isin(["CRITICAL", "HIGH"])]
    norm = scored_df[scored_df["risk_tier"] == "NORMAL"]
    if susp.empty or norm.empty:
        return []

    rows: list[dict[str, Any]] = []
    for label, col in metrics:
        sv = float(susp[col].mean()) if col in susp.columns and pd.notna(susp[col].mean()) else 0.0
        nv = float(norm[col].mean()) if col in norm.columns and pd.notna(norm[col].mean()) else 0.0
        scale = max(sv, nv, 0.001)
        rows.append({
            "metric": label,
            "suspiciousNorm": round(sv / scale, 3),
            "normalNorm": round(nv / scale, 3),
            "suspiciousRaw": round(sv, 2),
            "normalRaw": round(nv, 2),
        })
    return rows


def build_fee_distribution(scored_df: pd.DataFrame, bins: int = 16) -> list[dict[str, Any]]:
    """Computes binned fee-rate probability density comparing suspicious vs normal."""
    if scored_df.empty or "fee_rate_sat_vb" not in scored_df.columns:
        return []

    rates = scored_df["fee_rate_sat_vb"].astype(float).clip(lower=0.0)
    max_rate = max(float(rates.max()), 10.0)
    edges = np.linspace(0.0, max_rate * 1.01, bins + 1)

    susp = scored_df[scored_df["risk_tier"].isin(["CRITICAL", "HIGH", "MEDIUM"])]["fee_rate_sat_vb"].astype(float)
    norm = scored_df[scored_df["risk_tier"] == "NORMAL"]["fee_rate_sat_vb"].astype(float)

    susp_counts, _ = np.histogram(susp, bins=edges) if not susp.empty else (np.zeros(bins, dtype=int), edges)
    norm_counts, _ = np.histogram(norm, bins=edges) if not norm.empty else (np.zeros(bins, dtype=int), edges)

    susp_tot = max(int(susp_counts.sum()), 1)
    norm_tot = max(int(norm_counts.sum()), 1)

    result: list[dict[str, Any]] = []
    for i in range(bins):
        result.append({
            "binLabel": f"{int(edges[i])}–{int(edges[i + 1])}",
            "binStart": round(float(edges[i]), 1),
            "binEnd": round(float(edges[i + 1]), 1),
            "suspiciousCount": int(susp_counts[i]),
            "normalCount": int(norm_counts[i]),
            "suspiciousPct": round(float(susp_counts[i]) / susp_tot * 100.0, 1),
            "normalPct": round(float(norm_counts[i]) / norm_tot * 100.0, 1),
        })
    return result


def build_pattern_distribution(scored_df: pd.DataFrame) -> list[dict[str, Any]]:
    """Groups transaction counts and BTC volume by Risk Tier and Forensic Pattern."""
    if scored_df.empty:
        return []

    tier_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NORMAL"]
    agg = (
        scored_df.groupby(["risk_tier", "forensic_pattern"])
        .agg(count=("tx_id", "count"), total_btc=("amount_btc", "sum"))
        .reset_index()
    )

    out: list[dict[str, Any]] = []
    for tier in tier_order:
        sub = agg[agg["risk_tier"] == tier]
        if sub.empty:
            continue
        out.append({
            "tier": tier,
            "count": int(sub["count"].sum()),
            "totalBtc": round(float(sub["total_btc"].sum()), 4),
            "patterns": [
                {
                    "pattern": str(r["forensic_pattern"]),
                    "count": int(r["count"]),
                    "totalBtc": round(float(r["total_btc"]), 4),
                }
                for _, r in sub.sort_values("count", ascending=False).iterrows()
            ],
        })
    return out


def build_propagation_scatter(scored_df: pd.DataFrame, max_points: int = 500) -> list[dict[str, Any]]:
    """Extracts propagation spread vs risk score scatter points for correlated transactions."""
    corr = scored_df[scored_df["network_correlated"]]
    if corr.empty:
        return []
    # Prioritize highest risk transactions plus evenly sampled baseline points
    top = corr.head(max_points)
    return [
        {
            "txId": str(r["tx_id"]),
            "spreadMs": round(float(r["propagation_spread_ms"]), 1),
            "riskScore": round(float(r["anomaly_score"]), 1),
            "amountBtc": round(float(r["amount_btc"]), 4),
            "riskTier": str(r["risk_tier"]),
            "pattern": str(r["forensic_pattern"]),
            "earliestIp": str(r["earliest_ip"]),
            "earliestCountry": str(r["earliest_country"]),
        }
        for _, r in top.iterrows()
    ]


def build_geo_origins(scored_df: pd.DataFrame) -> list[dict[str, Any]]:
    """Aggregates country-level P2P first-seen origin telemetry with world coordinates."""
    corr = scored_df[scored_df["network_correlated"]]
    if corr.empty or "earliest_country" not in corr.columns:
        return []

    agg = (
        corr.groupby("earliest_country")
        .agg(
            tx_count=("tx_id", "count"),
            avg_score=("anomaly_score", "mean"),
            max_score=("anomaly_score", "max"),
            total_btc=("amount_btc", "sum"),
            has_critical=("risk_tier", lambda x: bool((x == "CRITICAL").any())),
        )
        .reset_index()
    )

    out: list[dict[str, Any]] = []
    for _, r in agg.iterrows():
        cc = str(r["earliest_country"]).upper()
        name, lat, lon = COUNTRY_CODES.get(cc, COUNTRY_CODES["UNKNOWN"])
        if lat == 0.0 and lon == 0.0:
            continue
        out.append({
            "countryCode": cc,
            "countryName": name,
            "lat": lat,
            "lon": lon,
            "txCount": int(r["tx_count"]),
            "avgScore": round(float(r["avg_score"]), 1),
            "maxScore": round(float(r["max_score"]), 1),
            "totalBtc": round(float(r["total_btc"]), 4),
            "hasCritical": bool(r["has_critical"]),
        })
    out.sort(key=lambda x: (x["avgScore"], x["txCount"]), reverse=True)
    return out


def build_sankey_flow(scored_df: pd.DataFrame, max_txs: int = 20) -> dict[str, Any]:
    """
    Constructs an acyclic Sender -> Transaction -> Receiver BTC flow structure
    for top suspicious transactions (using separate `in::` and `out::` namespaces).
    """
    top_txs = scored_df.head(max_txs)
    node_map: dict[str, int] = {}
    nodes: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []

    def get_or_add(key: str, label: str, kind: str, tier: Optional[str] = None) -> int:
        if key not in node_map:
            node_map[key] = len(nodes)
            nodes.append({"id": key, "label": label, "kind": kind, "tier": tier})
        return node_map[key]

    for _, row in top_txs.iterrows():
        tx_id = str(row["tx_id"])
        tier = str(row.get("risk_tier", "NORMAL"))
        amt = float(row.get("amount_btc", 0.01))
        tx_idx = get_or_add(f"tx::{tx_id}", f"TX:{tx_id[:8]}…", "transaction", tier)

        senders = row.get("sender_addresses", []) or []
        receivers = row.get("receiver_addresses", []) or []

        for addr in senders[:2]:
            addr_s = str(addr)
            s_idx = get_or_add(f"in::{addr_s}", f"{addr_s[:8]}…", "sender")
            val = max(round(amt / max(len(senders), 1), 4), 0.0001)
            links.append({"source": s_idx, "target": tx_idx, "value": val, "txId": tx_id, "tier": tier})

        for addr in receivers[:2]:
            addr_s = str(addr)
            r_idx = get_or_add(f"out::{addr_s}", f"{addr_s[:8]}…", "receiver")
            val = max(round(amt / max(len(receivers), 1), 4), 0.0001)
            links.append({"source": tx_idx, "target": r_idx, "value": val, "txId": tx_id, "tier": tier})

    return {"nodes": nodes, "links": links}


def build_analytics_bundle(scored_df: pd.DataFrame) -> dict[str, Any]:
    """Builds all analytics payloads in a single pass."""
    clusterer = NetworkClusterer()
    return {
        "walletProfiles": build_wallet_risk_profiles(scored_df),
        "temporalHeatmap": build_temporal_heatmap(scored_df),
        "radarComparison": build_radar_comparison(scored_df),
        "feeDistribution": build_fee_distribution(scored_df),
        "patternDistribution": build_pattern_distribution(scored_df),
        "propagationScatter": build_propagation_scatter(scored_df),
        "geoOrigins": build_geo_origins(scored_df),
        "sankeyFlow": build_sankey_flow(scored_df),
        "ipClusters": clusterer.cluster_by_origin_ip(scored_df)[:50],
        "asnClusters": clusterer.cluster_by_asn(scored_df)[:50],
    }
