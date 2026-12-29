"""
Explainable AI (XAI) for BlockTrace-AI Forensic Alerts using SHAP.
Uses batched TreeExplainer evaluation with `_feature_row_pos` alignment.
"""

from typing import Any, Optional

import numpy as np
import pandas as pd
import shap


FEATURE_LABELS: dict[str, str] = {
    "amount_btc": "Transaction Volume (BTC)",
    "log_amount": "Log Volume Scale",
    "fee_btc": "Absolute Miner Fee (BTC)",
    "fee_rate_sat_vb": "Fee Density (sat/vB)",
    "fee_to_amount_ratio": "Fee-to-Principal Ratio",
    "input_count": "Input Count (Fan-in)",
    "output_count": "Output Count (Fan-out)",
    "io_ratio": "Fan-out / Fan-in Disparity",
    "is_round_amount": "Equalized/Round Value Pattern",
    "is_rbf": "Replace-By-Fee Flag",
    "observed_node_count": "P2P Observing Nodes",
    "propagation_spread_ms": "P2P Propagation Spread (ms)",
    "log_propagation_spread": "Log Propagation Latency",
    "confirmation_delay_sec": "Confirmation Delay (s)",
    "mean_latency_ms": "Average Node Relay Latency (ms)",
    "burst_velocity": "Broadcast Burst Velocity (tx/s)",
    "is_tor_proxy": "Tor / Anonymizer Origin Flag",
    "is_bulletproof": "Bulletproof / VPN ASN Flag",
    "unique_relay_ips_count": "Distinct Relay IPs",
    "unique_relay_asns_count": "Distinct Autonomous Systems (ASNs)",
}


class ForensicExplainer:
    """Computes SHAP feature attributions and narrative evidence rationale."""

    def __init__(self, model: Any, feature_names: list[str]):
        self.model = model
        self.feature_names = feature_names
        self.explainer: Optional[shap.TreeExplainer] = None
        if model is not None:
            try:
                self.explainer = shap.TreeExplainer(model)
            except Exception:
                self.explainer = None

    def _build_explanation_record(
        self,
        X_row: pd.Series,
        meta_row: pd.Series,
        shap_vals: np.ndarray,
    ) -> dict[str, Any]:
        impacts: list[dict[str, Any]] = []
        for feat_name, shap_val in zip(self.feature_names, shap_vals):
            raw_val = float(X_row.get(feat_name, 0.0))
            sv = float(shap_val)
            impacts.append({
                "feature": feat_name,
                "label": FEATURE_LABELS.get(feat_name, feat_name),
                "value": raw_val,
                "contribution": sv,
                "absImpact": abs(sv),
                "direction": "risk" if sv < 0 else "baseline",
            })

        impacts.sort(key=lambda x: x["absImpact"], reverse=True)
        top_drivers = impacts[:5]

        score = float(meta_row.get("anomaly_score", 50.0))
        tier = str(meta_row.get("risk_tier", "NORMAL"))
        pattern = str(meta_row.get("forensic_pattern", "BENIGN_PROFILE"))
        tx_id = str(meta_row.get("tx_id", "Unknown"))

        narrative_bullets: list[str] = []
        if tier in ("CRITICAL", "HIGH", "MEDIUM"):
            if pattern == "DUSTING_ATTACK":
                narrative_bullets.append(
                    f"Dusting fingerprint: micro-principal ({float(X_row.get('amount_btc', 0)):.8f} BTC) split across {int(X_row.get('output_count', 0))} targets to deanonymize UTXO clusters."
                )
            elif pattern == "RANSOMWARE_FANOUT":
                narrative_bullets.append(
                    f"Rapid fan-out detected: {int(X_row.get('input_count', 1))} input(s) split into {int(X_row.get('output_count', 0))} outputs, consistent with automated distribution."
                )
            elif pattern == "COINJOIN_MIXER":
                narrative_bullets.append(
                    f"CoinJoin / Tumbler signature: {int(X_row.get('input_count', 0))} inputs unified into {int(X_row.get('output_count', 0))} outputs, obfuscating UTXO provenance."
                )
            elif pattern == "UTXO_CONSOLIDATION_SWEEP":
                narrative_bullets.append(
                    f"High fan-in UTXO sweep: {int(X_row.get('input_count', 0))} fragmented inputs consolidated into {int(X_row.get('output_count', 1))} destination address(es)."
                )
            elif pattern == "PEELING_CHAIN":
                narrative_bullets.append(
                    "Peeling chain flow: single-input dual-output structure siphoning funds while passing high-value residual change forward."
                )
            elif pattern == "BULLETPROOF_RELAY_BURST":
                narrative_bullets.append(
                    f"First-seen relay observed on elevated-risk ASN ({meta_row.get('earliest_asn')}) via IP {meta_row.get('earliest_ip')}."
                )
            elif pattern == "HIGH_FEE_SURGE":
                narrative_bullets.append(
                    f"Urgent priority fee surge ({float(X_row.get('fee_rate_sat_vb', 0)):.1f} sat/vB) far above baseline block demand."
                )
            elif pattern == "WHALE_TRANSFER_ANOMALY":
                narrative_bullets.append(
                    f"High-magnitude principal movement ({float(X_row.get('amount_btc', 0)):.4f} BTC) far above dataset baseline volume."
                )

            if float(X_row.get("fee_rate_sat_vb", 0)) > 100 and pattern != "HIGH_FEE_SURGE":
                narrative_bullets.append(
                    f"Elevated fee density: {float(X_row.get('fee_rate_sat_vb', 0)):.1f} sat/vB paid for priority inclusion."
                )
            if float(X_row.get("is_tor_proxy", 0)) == 1.0 or bool(meta_row.get("is_tor_proxy_origin", False)):
                narrative_bullets.append(
                    f"First-seen P2P relay matches Tor exit / anonymizer infrastructure ({meta_row.get('earliest_ip')})."
                )
            if bool(meta_row.get("network_correlated", False)) and float(X_row.get("propagation_spread_ms", 0)) < 50:
                narrative_bullets.append(
                    f"Sub-50ms synchronized global network broadcast spread ({float(X_row.get('propagation_spread_ms', 0)):.1f} ms)."
                )

            if not narrative_bullets and top_drivers:
                top_1 = top_drivers[0]
                top_2 = top_drivers[1] if len(top_drivers) > 1 else top_1
                narrative_bullets.append(
                    f"Multivariate deviation driven by {top_1['label']} (val: {top_1['value']:.2f}) and {top_2['label']} (val: {top_2['value']:.2f})."
                )
        else:
            narrative_bullets.append(
                "Transaction aligns with baseline fee density, output structure, and peer relay patterns in this dataset."
            )

        summary_text = (
            f"Alert Level: {tier} (Relative Risk Index: {score:.1f}/100) — Pattern: {pattern.replace('_', ' ')}. "
            + " ".join(narrative_bullets)
        )

        return {
            "txId": tx_id,
            "riskScore": score,
            "riskTier": tier,
            "pattern": pattern,
            "topDrivers": top_drivers,
            "narrativeBullets": narrative_bullets,
            "summaryText": summary_text,
        }

    def explain_dataset(
        self,
        X: pd.DataFrame,
        scored_df: pd.DataFrame,
    ) -> list[dict[str, Any]]:
        """Batch-computes SHAP attributions aligned back to sorted scored_df via `_feature_row_pos`."""
        if scored_df.empty:
            return []

        if "_feature_row_pos" in scored_df.columns:
            positions = scored_df["_feature_row_pos"].astype(int).tolist()
            X_aligned = X.iloc[positions].reset_index(drop=True)
        else:
            X_aligned = X.iloc[: len(scored_df)].reset_index(drop=True)

        shap_matrix = np.zeros((len(scored_df), len(self.feature_names)))
        if self.explainer is not None:
            try:
                raw_shap = self.explainer.shap_values(X_aligned[self.feature_names])
                if isinstance(raw_shap, list):
                    shap_matrix = np.asarray(raw_shap[0])
                elif isinstance(raw_shap, np.ndarray):
                    shap_matrix = raw_shap if raw_shap.ndim > 1 else raw_shap.reshape(1, -1)
            except Exception:
                pass

        return [
            self._build_explanation_record(X_aligned.iloc[idx], scored_df.iloc[idx], shap_matrix[idx])
            for idx in range(len(scored_df))
        ]
