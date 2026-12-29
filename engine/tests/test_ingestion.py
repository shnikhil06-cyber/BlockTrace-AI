import io
import json
import pytest
from blocktrace.ingestion import (
    build_prefix_remap,
    parse_network_logs,
    parse_transactions,
    validate_forensic_data,
)


def test_parse_hosted_and_canonical_schemas():
    tx_csv = """tx_id,timestamp,amount_btc,fee_sats,size_bytes,input_count,output_count,sender,receiver
0xABCDEF1234567890,2026-03-01 12:00:00,1.5,25000,250,1,2,addr_a,addr_b|addr_c
"""
    net_csv = """tx_id,peer_ip,seen_ts,asn,is_tor,is_vpn
abcdef1234567890,198.51.100.5,1700000000,AS15169,true,false
"""
    df_tx = parse_transactions(io.StringIO(tx_csv))
    df_net = parse_network_logs(io.StringIO(net_csv))

    assert df_tx["tx_id"].iloc[0] == "abcdef1234567890"
    assert df_tx["fee_btc"].iloc[0] == pytest.approx(0.00025)
    assert df_tx["fee_rate_sat_vb"].iloc[0] == pytest.approx(100.0)
    assert df_tx["sender_addresses"].iloc[0] == ["addr_a"]
    assert df_tx["receiver_addresses"].iloc[0] == ["addr_b", "addr_c"]

    assert df_net["tx_id"].iloc[0] == "abcdef1234567890"
    assert df_net["ip_address"].iloc[0] == "198.51.100.5"
    assert df_net["timestamp_observed"].dt.year.iloc[0] == 2023
    assert bool(df_net["is_tor"].iloc[0]) is True

    report = validate_forensic_data(df_tx, df_net)
    assert report.is_valid is True
    assert report.matched_tx_ids == 1
    assert report.coverage_percentage == 100.0


def test_prefix_remap_and_json_wrapper():
    payload = {
        "logs": [
            {"tx_hash": "0123456789ab", "observed_at": "2026-04-01T10:00:00Z", "peer_ip": "185.220.101.4"}
        ]
    }
    buf = io.BytesIO(json.dumps(payload).encode("utf-8"))
    buf.name = "obs.json"
    parsed = parse_network_logs(buf)
    assert parsed["tx_id"].iloc[0] == "0123456789ab"

    remap = build_prefix_remap(["0123456789ab"], ["0123456789abcdef0123456789abcdef"])
    assert remap["0123456789ab"] == "0123456789abcdef0123456789abcdef"


def test_rejects_zip_binary_upload():
    zip_bytes = io.BytesIO(b"PK\x03\x04\x14\x00\x00\x00binarycontent")
    zip_bytes.name = "BlockTrace-AI.zip"
    with pytest.raises(ValueError, match="binary or compressed|UTF-8"):
        parse_transactions(zip_bytes, file_type="csv")
