"""
Data Quality and Validation for Blockchain Records and Network Logs.
Provides forensic integrity checks, cross-source linkage metrics, and schema verification.
"""

from dataclasses import dataclass, field
from typing import Any, Optional

import pandas as pd

from blocktrace.ingestion.parsers import build_prefix_remap, normalize_tx_id


@dataclass
class DataQualityReport:
    is_valid: bool
    tx_count: int = 0
    net_log_count: int = 0
    unique_tx_ids_tx: int = 0
    unique_tx_ids_net: int = 0
    matched_tx_ids: int = 0
    coverage_percentage: float = 0.0
    unique_senders: int = 0
    unique_receivers: int = 0
    unique_ips: int = 0
    unique_asns: int = 0
    unique_nodes: int = 0
    temporal_span_hours: float = 0.0
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "isValid": self.is_valid,
            "txCount": self.tx_count,
            "netLogCount": self.net_log_count,
            "uniqueTxIdsTx": self.unique_tx_ids_tx,
            "uniqueTxIdsNet": self.unique_tx_ids_net,
            "matchedTxIds": self.matched_tx_ids,
            "coveragePercentage": round(self.coverage_percentage, 2),
            "uniqueSenders": self.unique_senders,
            "uniqueReceivers": self.unique_receivers,
            "uniqueIps": self.unique_ips,
            "uniqueAsns": self.unique_asns,
            "uniqueNodes": self.unique_nodes,
            "temporalSpanHours": round(self.temporal_span_hours, 2),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }


def validate_forensic_data(
    df_tx: pd.DataFrame,
    df_net: Optional[pd.DataFrame] = None,
) -> DataQualityReport:
    """Validates ingested transaction records and optional network logs."""
    warnings: list[str] = []
    errors: list[str] = []

    if df_tx is None or df_tx.empty:
        return DataQualityReport(is_valid=False, errors=["Transaction dataset is empty or missing."])

    if "tx_id" not in df_tx.columns:
        errors.append("Transactions table missing mandatory column 'tx_id'.")

    tx_count = len(df_tx)
    unique_tx_ids_tx = int(df_tx["tx_id"].nunique())
    if unique_tx_ids_tx < tx_count:
        warnings.append(f"Found {tx_count - unique_tx_ids_tx} duplicate transaction IDs in blockchain dataset.")

    all_senders = {
        addr
        for senders in df_tx.get("sender_addresses", [])
        if isinstance(senders, (list, tuple))
        for addr in senders
    }
    all_receivers = {
        addr
        for receivers in df_tx.get("receiver_addresses", [])
        if isinstance(receivers, (list, tuple))
        for addr in receivers
    }

    span_hours = 0.0
    if "timestamp" in df_tx.columns and not df_tx["timestamp"].empty:
        min_t = df_tx["timestamp"].min()
        max_t = df_tx["timestamp"].max()
        if pd.notna(min_t) and pd.notna(max_t):
            span_hours = max(float((max_t - min_t).total_seconds() / 3600.0), 0.0)

    net_log_count = 0
    unique_tx_ids_net = 0
    matched_tx_ids = 0
    coverage_pct = 0.0
    unique_ips = 0
    unique_asns = 0
    unique_nodes = 0

    if df_net is not None and not df_net.empty:
        net_log_count = len(df_net)
        if "tx_id" not in df_net.columns:
            errors.append("Network logs missing mandatory column 'tx_id'.")
        else:
            tx_norm = df_tx["tx_id"].apply(normalize_tx_id)
            net_norm = df_net["tx_id"].apply(normalize_tx_id)
            unique_tx_ids_net = int(net_norm.nunique())
            tx_set = set(tx_norm)
            net_set = set(net_norm)
            matched = tx_set.intersection(net_set)
            matched_tx_ids = len(matched)

            if matched_tx_ids < len(tx_set) and len(net_set - tx_set) > 0:
                remap = build_prefix_remap(net_set, tx_set)
                matched_tx_ids = len(matched.union(remap.values()))

            coverage_pct = (matched_tx_ids / max(unique_tx_ids_tx, 1)) * 100.0
            if coverage_pct < 50.0:
                warnings.append(
                    f"Low network correlation coverage: only {coverage_pct:.1f}% of transactions match P2P logs."
                )

            unmatched_net = len(net_set - tx_set)
            if unmatched_net > 0 and coverage_pct < 100.0:
                warnings.append(
                    f"{unmatched_net} network observation transaction IDs were not present in the blockchain dataset."
                )

            if "ip_address" in df_net.columns:
                unique_ips = int(df_net["ip_address"].nunique())
            if "asn" in df_net.columns:
                unique_asns = int(df_net["asn"].nunique())
            if "node_id" in df_net.columns:
                unique_nodes = int(df_net["node_id"].nunique())
    else:
        warnings.append("No network observation logs provided. Analysis relies solely on on-chain transaction features.")

    return DataQualityReport(
        is_valid=len(errors) == 0,
        tx_count=tx_count,
        net_log_count=net_log_count,
        unique_tx_ids_tx=unique_tx_ids_tx,
        unique_tx_ids_net=unique_tx_ids_net,
        matched_tx_ids=matched_tx_ids,
        coverage_percentage=coverage_pct,
        unique_senders=len(all_senders),
        unique_receivers=len(all_receivers),
        unique_ips=unique_ips,
        unique_asns=unique_asns,
        unique_nodes=unique_nodes,
        temporal_span_hours=span_hours,
        warnings=warnings,
        errors=errors,
    )
