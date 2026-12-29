"""
Isolation Forest Anomaly Detector for BlockTrace-AI.
Normalizes raw Isolation Forest scores into a relative 0-100 Forensic Risk Index
and preserves `_feature_row_pos` for 1-to-1 SHAP alignment after risk sorting.
"""

from typing import Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


class AnomalyDetector:
    """Anomaly Detection model leveraging Isolation Forest on joint blockchain-network features."""

    def __init__(
        self,
        contamination: float = 0.08,
        n_estimators: int = 150,
        random_state: int = 42,
    ):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.model: Optional[IsolationForest] = None
        self.feature_names: list[str] = []

    def fit_predict(self, X: pd.DataFrame, meta_df: pd.DataFrame) -> pd.DataFrame:
        """Fits Isolation Forest on X and returns sorted meta_df with risk scores and pattern tags."""
        self.feature_names = list(X.columns)

        if len(X) < 2:
            results = meta_df.copy()
            results["_feature_row_pos"] = np.arange(len(results))
            results["raw_anomaly_score"] = 0.0
            results["anomaly_score"] = 10.0
            results["is_anomaly"] = False
            results["risk_tier"] = "NORMAL"
            results["forensic_pattern"] = "BENIGN_PROFILE"
            results["risk_rank"] = np.arange(1, len(results) + 1)
            return results

        effective_contamination = min(max(self.contamination, 0.01), 0.45)
        if len(X) * effective_contamination < 1:
            effective_contamination = 1.0 / len(X)

        self.model = IsolationForest(
            contamination=effective_contamination,
            n_estimators=self.n_estimators,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self.model.fit(X)

        raw_scores = self.model.decision_function(X)
        pred_labels = self.model.predict(X)

        min_s = float(raw_scores.min())
        max_s = float(raw_scores.max())
        if max_s > min_s:
            normalized = (max_s - raw_scores) / (max_s - min_s)
        else:
            normalized = np.zeros_like(raw_scores)

        risk_scores = np.round(normalized * 100.0, 1)

        results = meta_df.copy()
        results["_feature_row_pos"] = np.arange(len(results))
        results["raw_anomaly_score"] = raw_scores
        results["anomaly_score"] = risk_scores
        results["is_anomaly"] = pred_labels == -1

        def _get_tier(score: float) -> str:
            if score >= 80.0:
                return "CRITICAL"
            if score >= 65.0:
                return "HIGH"
            if score >= 50.0:
                return "MEDIUM"
            if score >= 35.0:
                return "LOW"
            return "NORMAL"

        results["risk_tier"] = [_get_tier(float(s)) for s in results["anomaly_score"]]

        patterns: list[str] = []
        for idx in range(len(results)):
            row_meta = results.iloc[idx]
            row_x = X.iloc[idx]
            score = float(row_meta["anomaly_score"])

            if score < 45.0:
                patterns.append("BENIGN_PROFILE")
                continue

            amt = float(row_x["amount_btc"])
            fee_ratio = float(row_x["fee_to_amount_ratio"])
            out_cnt = float(row_x["output_count"])
            in_cnt = float(row_x["input_count"])
            fee_rate = float(row_x["fee_rate_sat_vb"])
            is_tor = float(row_x["is_tor_proxy"])
            is_bp = float(row_x["is_bulletproof"])

            if amt < 0.005 and out_cnt >= 5 and fee_ratio > 0.05:
                patterns.append("DUSTING_ATTACK")
            elif out_cnt >= 15 and in_cnt <= 2:
                patterns.append("RANSOMWARE_FANOUT")
            elif in_cnt >= 4 and out_cnt >= 6 and (row_x["is_round_amount"] == 1.0 or out_cnt >= 8):
                patterns.append("COINJOIN_MIXER")
            elif in_cnt >= 8 and out_cnt <= 2:
                patterns.append("UTXO_CONSOLIDATION_SWEEP")
            elif in_cnt == 1 and out_cnt == 2 and (
                is_tor == 1.0 or bool(row_meta["is_tor_proxy_origin"]) or amt > 20.0
            ):
                patterns.append("PEELING_CHAIN")
            elif is_bp == 1.0 or bool(row_meta["is_bulletproof_origin"]):
                patterns.append("BULLETPROOF_RELAY_BURST")
            elif fee_rate > 150.0:
                patterns.append("HIGH_FEE_SURGE")
            elif amt > 20.0:
                patterns.append("WHALE_TRANSFER_ANOMALY")
            else:
                patterns.append("MULTIVARIATE_NETWORK_ANOMALY")

        results["forensic_pattern"] = patterns
        results = results.sort_values(by="anomaly_score", ascending=False).reset_index(drop=True)
        results["risk_rank"] = np.arange(1, len(results) + 1)
        return results
