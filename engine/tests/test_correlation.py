from conftest import make_test_datasets
from blocktrace.correlation import CorrelationEngine, NetworkClusterer, OriginTracer


def test_correlation_engine_and_clustering():
    df_tx, df_net = make_test_datasets(n_normal=25, seed=42)
    correlator = CorrelationEngine()
    df_corr = correlator.correlate(df_tx, df_net)

    assert df_corr["network_correlated"].all()
    summary = correlator.compute_summary(df_corr, df_net)
    assert summary.matched_txs == len(df_tx)
    assert summary.tor_proxy_broadcasts >= 1

    clusterer = NetworkClusterer()
    ip_clusters = clusterer.cluster_by_origin_ip(df_corr)
    asn_clusters = clusterer.cluster_by_asn(df_corr)
    assert len(ip_clusters) > 0
    assert len(asn_clusters) > 0


def test_origin_tracer_normalization():
    df_tx, df_net = make_test_datasets(n_normal=10, seed=99)
    tracer = OriginTracer()
    target_tx = df_tx[df_tx["scenario_tag"] == "ransomware_fanout"].iloc[0]["tx_id"]

    res = tracer.trace_transaction_origin("0x" + target_tx.upper(), df_net)
    assert res["status"] == "ORIGIN_IDENTIFIED"
    assert res["originConfidencePct"] >= 50.0
    assert len(res["timeline"]) == 4
    assert res["timeline"][0]["hopOrder"] == 1
