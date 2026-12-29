import pytest
from conftest import make_test_datasets
from analyze import run_pipeline
from blocktrace.analytics import build_analytics_bundle, build_sankey_flow
from blocktrace.correlation import CorrelationEngine
from blocktrace.graph import ForensicGraphBuilder, GraphAnalyzer
from blocktrace.ml import AnomalyDetector, ForensicExplainer, extract_forensic_features


def test_ml_shap_alignment_and_analytics():
    df_tx, df_net = make_test_datasets(n_normal=30, include_anomalies=True, seed=42)
    df_corr = CorrelationEngine().correlate(df_tx, df_net)
    X, meta = extract_forensic_features(df_corr)

    detector = AnomalyDetector(contamination=0.1, n_estimators=50, random_state=42)
    scored = detector.fit_predict(X, meta)
    assert scored["anomaly_score"].max() <= 100.0
    assert scored["anomaly_score"].min() >= 0.0

    explainer = ForensicExplainer(detector.model, list(X.columns))
    explanations = explainer.explain_dataset(X, scored)
    assert len(explanations) == len(scored)

    # Verify post-sort alignment matches exact _feature_row_pos
    top_row = scored.iloc[0]
    orig_pos = int(top_row["_feature_row_pos"])
    top_exp = explanations[0]
    assert top_exp["txId"] == top_row["tx_id"]
    driver_map = {d["feature"]: d["value"] for d in top_exp["topDrivers"]}
    for feat, val in driver_map.items():
        assert val == pytest.approx(float(X.iloc[orig_pos][feat]))

    bundle = build_analytics_bundle(scored)
    assert len(bundle["walletProfiles"]) > 0
    assert len(bundle["temporalHeatmap"]["matrix"]) == 5
    assert len(bundle["geoOrigins"]) > 0

    # Verify Sankey never creates self-loops on self-change addresses
    sankey = build_sankey_flow(scored, max_txs=10)
    for link in sankey["links"]:
        assert link["source"] != link["target"]


def test_graph_peeling_and_shortest_path():
    df_tx, df_net = make_test_datasets(n_normal=15, include_anomalies=True, seed=7)
    df_corr = CorrelationEngine().correlate(df_tx, df_net)
    X, meta = extract_forensic_features(df_corr)
    scored = AnomalyDetector(contamination=0.15, n_estimators=40, random_state=7).fit_predict(X, meta)

    G = ForensicGraphBuilder().build_graph(scored, df_net)
    analyzer = GraphAnalyzer()
    serialized = analyzer.serialize(G)
    assert serialized["metrics"]["totalNodes"] > 0
    assert len(serialized["peelingChains"]) >= 1

    path = analyzer.find_flow_path(G, "1PeelStart", "1PeelEnd")
    assert path is not None
    assert path[0] == "1PeelStart"
    assert path[-1] == "1PeelEnd"


def test_end_to_end_demo_pipeline():
    res = run_pipeline({"mode": "demo", "contamination": 0.08})
    assert res["transactionCount"] == 120
    assert res["anomalyCount"] > 0
    assert res["telemetry"]["correlationRatePct"] == 100.0
    assert len(res["graph"]["nodes"]) > 0
    assert len(res["analytics"]["walletProfiles"]) > 0
