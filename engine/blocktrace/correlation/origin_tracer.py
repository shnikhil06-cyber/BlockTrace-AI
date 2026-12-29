"""
Broadcast Origin Tracer for BlockTrace-AI.
Reconstructs hop-by-hop P2P network propagation timelines and computes origin confidence scores.
"""

from typing import Any, Optional

import pandas as pd

from blocktrace.ingestion.parsers import build_prefix_remap, normalize_tx_id


def _build_trace_from_group(tx_id: str, logs: pd.DataFrame) -> dict[str, Any]:
    """Constructs a propagation timeline dictionary from a sorted tx log group."""
    work = logs.copy()
    work["timestamp_observed"] = pd.to_datetime(work["timestamp_observed"], format="mixed", utc=True, errors="coerce")
    sorted_logs = work.sort_values(by="timestamp_observed")
    earliest = sorted_logs.iloc[0]
    total_observers = len(sorted_logs)
    t0 = earliest["timestamp_observed"]

    timeline: list[dict[str, Any]] = []
    for idx, (_, row) in enumerate(sorted_logs.iterrows()):
        delta_ms = max((row["timestamp_observed"] - t0).total_seconds() * 1000.0, 0.0)
        lat_raw = float(row.get("latency_ms", 0.0))
        timeline.append({
            "hopOrder": idx + 1,
            "timestamp": row["timestamp_observed"].isoformat(),
            "deltaMs": round(delta_ms, 1),
            "nodeId": str(row.get("node_id", "N/A")),
            "ipAddress": str(row.get("ip_address", "127.0.0.1")),
            "country": str(row.get("country", "UNKNOWN")),
            "asn": str(row.get("asn", "UNKNOWN")),
            "eventType": str(row.get("event_type", "peer_relay")),
            "latencyMs": round(lat_raw if pd.notna(lat_raw) else 0.0, 1),
            "userAgent": str(row.get("user_agent", "Unknown")),
        })

    confidence = 40.0
    if str(earliest.get("event_type", "")).lower() == "inv_broadcast":
        confidence += 25.0
    if total_observers >= 4:
        confidence += 15.0
    if total_observers > 1:
        second_t = sorted_logs.iloc[1]["timestamp_observed"]
        gap_ms = (second_t - t0).total_seconds() * 1000.0
        if gap_ms > 30.0:
            confidence += 20.0
    confidence = min(round(confidence, 1), 98.0)

    return {
        "status": "ORIGIN_IDENTIFIED",
        "txId": tx_id,
        "originNodeId": str(earliest.get("node_id", "N/A")),
        "originIp": str(earliest.get("ip_address", "N/A")),
        "originAsn": str(earliest.get("asn", "UNKNOWN")),
        "originCountry": str(earliest.get("country", "UNKNOWN")),
        "originEvent": str(earliest.get("event_type", "inv_broadcast")),
        "userAgent": str(earliest.get("user_agent", "Unknown")),
        "firstObservedUtc": t0.isoformat(),
        "totalObservers": total_observers,
        "originConfidencePct": confidence,
        "totalPropagationDurationMs": timeline[-1]["deltaMs"] if timeline else 0.0,
        "timeline": timeline,
    }


class OriginTracer:
    """Forensic origin tracer reconstructing transaction propagation across P2P relays."""

    def trace_transaction_origin(
        self,
        tx_id: str,
        df_net: Optional[pd.DataFrame],
    ) -> dict[str, Any]:
        """Analyzes network logs for a single transaction to trace first-seen relay hops."""
        if df_net is None or df_net.empty:
            return {"status": "NO_NETWORK_DATA", "txId": tx_id}

        target_norm = normalize_tx_id(tx_id)
        net_norm = df_net["tx_id"].apply(normalize_tx_id)
        mask = net_norm == target_norm

        if not mask.any() and len(target_norm) >= 8:
            remap = build_prefix_remap(net_norm.unique(), [target_norm])
            if remap:
                mask = net_norm.isin(remap.keys())

        logs = df_net[mask]
        if logs.empty:
            return {"status": "TX_NOT_FOUND_IN_NETWORK_LOGS", "txId": tx_id}

        return _build_trace_from_group(tx_id, logs)

    def trace_batch(
        self,
        tx_ids: list[str],
        df_net: Optional[pd.DataFrame],
    ) -> dict[str, dict[str, Any]]:
        """Batch-computes propagation timelines for correlated transactions in O(N) time."""
        if df_net is None or df_net.empty or not tx_ids:
            return {}

        df_clean = df_net.copy()
        df_clean["tx_id"] = df_clean["tx_id"].apply(normalize_tx_id)
        norm_targets = [normalize_tx_id(t) for t in tx_ids]

        remap = build_prefix_remap(df_clean["tx_id"].unique(), norm_targets)
        if remap:
            df_clean["tx_id"] = df_clean["tx_id"].replace(remap)

        grouped = {tid: grp for tid, grp in df_clean.groupby("tx_id")}
        traces: dict[str, dict[str, Any]] = {}
        for tid in norm_targets:
            grp = grouped.get(tid)
            if grp is not None and not grp.empty:
                traces[tid] = _build_trace_from_group(tid, grp)
        return traces
