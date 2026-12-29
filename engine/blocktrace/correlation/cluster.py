"""
Network Clustering and Relationship Mapping for BlockTrace-AI.
Groups transactions sharing common first-seen IPs or ASNs.
"""

from typing import Any

import pandas as pd


class NetworkClusterer:
    """Identifies clusters of transactions connected by P2P network observations."""

    def cluster_by_origin_ip(self, correlated_df: pd.DataFrame) -> list[dict[str, Any]]:
        """Groups transactions by their earliest observed relay IP address."""
        if correlated_df.empty or "network_correlated" not in correlated_df.columns:
            return []

        valid = correlated_df[
            (correlated_df["network_correlated"])
            & (correlated_df["earliest_ip"] != "N/A")
        ]

        clusters: list[dict[str, Any]] = []
        for ip, group in valid.groupby("earliest_ip"):
            total_btc = float(group["amount_btc"].sum())
            tx_ids = group["tx_id"].tolist()
            earliest_country = str(group.iloc[0]["earliest_country"])
            earliest_asn = str(group.iloc[0]["earliest_asn"])
            is_tor = bool(group["is_tor_proxy_origin"].any())
            is_bp = bool(group["is_bulletproof_origin"].any())

            clusters.append({
                "clusterType": "ORIGIN_IP",
                "clusterKey": str(ip),
                "txCount": len(group),
                "totalAmountBtc": round(total_btc, 4),
                "maxRiskScore": round(float(group["anomaly_score"].max()), 1) if "anomaly_score" in group else 0.0,
                "country": earliest_country,
                "asn": earliest_asn,
                "isAnonymizer": is_tor or is_bp,
                "riskFlag": "HIGH" if (is_tor or is_bp or len(group) > 4) else "LOW",
                "txIds": tx_ids[:25],
            })

        clusters.sort(key=lambda x: (x["isAnonymizer"], x["txCount"], x["totalAmountBtc"]), reverse=True)
        return clusters

    def cluster_by_asn(self, correlated_df: pd.DataFrame) -> list[dict[str, Any]]:
        """Groups transactions by Autonomous System Number (ASN)."""
        if correlated_df.empty or "network_correlated" not in correlated_df.columns:
            return []

        valid = correlated_df[
            (correlated_df["network_correlated"])
            & (correlated_df["earliest_asn"] != "N/A")
        ]

        clusters: list[dict[str, Any]] = []
        for asn, group in valid.groupby("earliest_asn"):
            clusters.append({
                "clusterType": "ASN",
                "clusterKey": str(asn),
                "txCount": len(group),
                "totalAmountBtc": round(float(group["amount_btc"].sum()), 4),
                "maxRiskScore": round(float(group["anomaly_score"].max()), 1) if "anomaly_score" in group else 0.0,
                "uniqueIps": int(group["earliest_ip"].nunique()),
                "countries": sorted(group["earliest_country"].astype(str).unique().tolist()),
                "txIds": group["tx_id"].tolist()[:25],
            })

        clusters.sort(key=lambda x: x["txCount"], reverse=True)
        return clusters
