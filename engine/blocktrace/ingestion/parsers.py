"""
Data Ingestion Parsers for Bitcoin Blockchain and Network Observation Logs.
Supports CSV and JSON/NDJSON formats, flexible schema aliases, binary/ZIP guards,
and deterministic transaction ID normalization.
"""

import io
import json
import re
from typing import Any, BinaryIO, TextIO, Union

import numpy as np
import pandas as pd


def _clean_column_name(col: Any) -> str:
    """Normalizes column names by replacing punctuation and spaces with single underscores."""
    s = str(col).strip().lower()
    s = re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    return s


def normalize_tx_id(val: Any) -> str:
    """Standardizes transaction IDs (strips whitespace, quotes, 0x prefix, trailing .0, lowercases)."""
    if pd.isna(val) or val is None:
        return ""
    s = str(val).strip().strip("'\"").strip()
    if s.endswith(".0") and s[:-2].isdigit():
        s = s[:-2]
    if (s.startswith("0x") or s.startswith("0X")) and len(s) > 2:
        s = s[2:]
    return s.lower()


def build_prefix_remap(
    candidate_ids: Any,
    reference_ids: Any,
    min_prefix_len: int = 8,
) -> dict[str, str]:
    """
    Maps truncated or prefix-matching normalized transaction IDs in `candidate_ids`
    to full hashes in `reference_ids` using an O(1) prefix bucket index.
    """
    ref_set = {normalize_tx_id(r) for r in reference_ids}
    ref_set.discard("")
    cand_set = {normalize_tx_id(c) for c in candidate_ids}
    cand_set.discard("")

    unmatched = cand_set - ref_set
    if not unmatched or not ref_set:
        return {}

    buckets: dict[str, list[str]] = {}
    for tid in ref_set:
        if len(tid) >= min_prefix_len:
            buckets.setdefault(tid[:min_prefix_len], []).append(tid)

    remap: dict[str, str] = {}
    for nid in unmatched:
        if len(nid) < min_prefix_len:
            continue
        for tid in buckets.get(nid[:min_prefix_len], ()):
            if tid.startswith(nid) or nid.startswith(tid):
                remap[nid] = tid
                break
    return remap


def _guard_text_content(content: str, label: str) -> str:
    """Rejects binary/archive payloads (e.g. ZIP files accidentally uploaded as CSV)."""
    if "\x00" in content[:4096] or content.startswith("PK\x03\x04"):
        raise ValueError(
            f"{label}: uploaded file appears to be binary or compressed (e.g. .zip), not UTF-8 CSV or JSON."
        )
    return content


def _load_dataframe(
    source: Union[str, BinaryIO, TextIO],
    file_type: str,
    wrapper_keys: tuple[str, ...],
    label: str = "Dataset",
) -> pd.DataFrame:
    """Loads a DataFrame from CSV or JSON (supporting wrapper keys, dict records, or NDJSON)."""
    if file_type == "auto":
        if isinstance(source, str):
            file_type = "json" if source.lower().endswith(".json") else "csv"
        else:
            name = getattr(source, "name", "").lower()
            file_type = "json" if name.endswith(".json") else "csv"

    if hasattr(source, "seek"):
        try:
            source.seek(0)
        except Exception:
            pass

    if isinstance(source, str):
        with open(source, "r", encoding="utf-8") as f:
            content = f.read()
    else:
        raw = source.read()
        if isinstance(raw, bytes):
            try:
                content = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"{label}: file is not valid UTF-8 text (binary/archive files are unsupported).") from exc
        else:
            content = raw

    content_stripped = _guard_text_content(content, label).strip()
    if not content_stripped:
        return pd.DataFrame()

    if file_type == "json" or (file_type == "auto" and content_stripped[0] in ("{", "[")):
        try:
            raw_data = json.loads(content_stripped)
        except json.JSONDecodeError:
            raw_data = [json.loads(line) for line in content_stripped.splitlines() if line.strip()]

        if isinstance(raw_data, dict):
            unwrapped = None
            for key in wrapper_keys:
                if key in raw_data and isinstance(raw_data[key], list):
                    unwrapped = raw_data[key]
                    break
            raw_data = unwrapped if unwrapped is not None else [raw_data]

        if not isinstance(raw_data, list):
            raise ValueError(f"{label}: JSON must contain an array of records or a wrapped list object.")
        return pd.DataFrame(raw_data)

    try:
        return pd.read_csv(io.StringIO(content_stripped), dtype={"tx_id": str})
    except Exception as exc:
        raise ValueError(f"{label}: CSV parsing failed ({exc}).") from exc


def _parse_timestamp_series(series: pd.Series) -> pd.Series:
    """Parses ISO strings or numeric Unix timestamps (seconds / ms / us) into UTC Timestamps."""
    numeric = pd.to_numeric(series, errors="coerce")
    if numeric.notna().sum() == len(series.dropna()) and numeric.notna().any():
        median_val = float(numeric.dropna().median())
        if median_val > 1e14:
            unit = "us"
        elif median_val > 1e11:
            unit = "ms"
        else:
            unit = "s"
        parsed = pd.to_datetime(numeric, unit=unit, utc=True, errors="coerce")
    else:
        parsed = pd.to_datetime(series, format="mixed", utc=True, errors="coerce")
    if parsed.isna().all() and not series.dropna().empty:
        raise ValueError("Invalid timestamp values; expected ISO 8601 strings or Unix epoch numbers.")
    return parsed.fillna(pd.Timestamp.now(tz="UTC"))


def _clean_address_list(val: Any) -> list[str]:
    """Splits address lists encoded as JSON arrays or delimited strings."""
    if isinstance(val, (list, tuple)):
        return [str(x).strip() for x in val if str(x).strip()]
    if pd.isna(val) or val is None or str(val).strip() == "":
        return []
    s = str(val).strip()
    if s.startswith("[") and s.endswith("]"):
        try:
            parsed = json.loads(s.replace("'", '"'))
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except Exception:
            pass
    for delim in (";", "|", ",", " "):
        if delim in s:
            parts = [p.strip() for p in s.split(delim) if p.strip()]
            if len(parts) > 1:
                return parts
    return [s]


def parse_transactions(
    source: Union[str, BinaryIO, TextIO],
    file_type: str = "auto",
) -> pd.DataFrame:
    """Parses Bitcoin transaction records from CSV or JSON into standardized columns."""
    df = _load_dataframe(
        source,
        file_type,
        wrapper_keys=("transactions", "txs", "data", "records", "items"),
        label="Transactions",
    )
    if df.empty:
        raise ValueError("Transaction dataset is empty.")

    df.columns = [_clean_column_name(c) for c in df.columns]
    if df.columns.duplicated().any():
        raise ValueError("Transaction dataset contains duplicate column headers after normalization.")

    rename_map = {
        "txid": "tx_id",
        "tx_id": "tx_id",
        "tx_hash": "tx_id",
        "transaction_hash": "tx_id",
        "hash": "tx_id",
        "transaction_id": "tx_id",
        "transactionid": "tx_id",
        "tx": "tx_id",
        "tx_hex": "tx_id",
        "hash_id": "tx_id",
        "time": "timestamp",
        "date": "timestamp",
        "timestamp_utc": "timestamp",
        "datetime": "timestamp",
        "date_time": "timestamp",
        "block": "block_height",
        "height": "block_height",
        "block_no": "block_height",
        "sender": "sender_addresses",
        "senders": "sender_addresses",
        "inputs": "sender_addresses",
        "from_addresses": "sender_addresses",
        "from_address": "sender_addresses",
        "source_address": "sender_addresses",
        "receiver": "receiver_addresses",
        "receivers": "receiver_addresses",
        "outputs": "receiver_addresses",
        "to_addresses": "receiver_addresses",
        "to_address": "receiver_addresses",
        "target_address": "receiver_addresses",
        "value_btc": "amount_btc",
        "amount": "amount_btc",
        "total_btc": "amount_btc",
        "value": "amount_btc",
        "fee": "fee_btc",
        "fee_sat": "fee_sat",
        "fee_sats": "fee_sat",
        "fee_satoshis": "fee_sat",
        "fee_rate": "fee_rate_sat_vb",
        "fee_rate_sat": "fee_rate_sat_vb",
        "vsize": "size_vbytes",
        "size": "size_vbytes",
        "vbytes": "size_vbytes",
        "size_bytes": "size_vbytes",
        "lock_time": "locktime",
        "rbf": "is_rbf",
    }
    df = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns and v not in df.columns})

    if "tx_id" not in df.columns:
        for candidate in ("transaction", "txid", "hash", "id"):
            matching = [c for c in df.columns if candidate in c]
            if matching:
                df = df.rename(columns={matching[0]: "tx_id"})
                break

    if "tx_id" not in df.columns:
        raise ValueError("Transaction dataset is missing mandatory column 'tx_id' (or 'tx_hash', 'hash').")

    df = df.dropna(subset=["tx_id"]).copy()
    df["tx_id"] = df["tx_id"].apply(normalize_tx_id)
    df = df[df["tx_id"] != ""].copy()
    if df.empty:
        raise ValueError("Transaction dataset contains no valid transaction IDs.")

    if "timestamp" in df.columns:
        df["timestamp"] = _parse_timestamp_series(df["timestamp"])
    else:
        df["timestamp"] = pd.Timestamp.now(tz="UTC")

    if "block_height" in df.columns:
        df["block_height"] = pd.to_numeric(df["block_height"], errors="coerce").fillna(0).astype(int)
    else:
        df["block_height"] = 840000

    if "amount_btc" in df.columns:
        df["amount_btc"] = pd.to_numeric(df["amount_btc"], errors="coerce").fillna(0.0).astype(float)
    else:
        df["amount_btc"] = 1.0

    if "size_vbytes" in df.columns:
        df["size_vbytes"] = pd.to_numeric(df["size_vbytes"], errors="coerce").fillna(220).clip(lower=1).astype(int)
    else:
        df["size_vbytes"] = 220

    if "fee_btc" in df.columns:
        df["fee_btc"] = pd.to_numeric(df["fee_btc"], errors="coerce").fillna(0.0001).astype(float)
    elif "fee_sat" in df.columns:
        df["fee_btc"] = (pd.to_numeric(df["fee_sat"], errors="coerce").fillna(10000.0) / 1e8).astype(float)
    elif "fee_rate_sat_vb" in df.columns:
        rates = pd.to_numeric(df["fee_rate_sat_vb"], errors="coerce").fillna(25.0)
        df["fee_btc"] = ((rates * np.maximum(df["size_vbytes"], 1)) / 1e8).astype(float)
    else:
        df["fee_btc"] = 0.0001

    if "fee_rate_sat_vb" in df.columns:
        df["fee_rate_sat_vb"] = pd.to_numeric(df["fee_rate_sat_vb"], errors="coerce")
    else:
        df["fee_rate_sat_vb"] = (df["fee_btc"] * 1e8) / np.maximum(df["size_vbytes"], 1)

    df["fee_rate_sat_vb"] = df["fee_rate_sat_vb"].fillna(
        (df["fee_btc"] * 1e8) / np.maximum(df["size_vbytes"], 1)
    ).astype(float)

    if "sender_addresses" in df.columns:
        df["sender_addresses"] = df["sender_addresses"].apply(_clean_address_list)
        empty_s = df["sender_addresses"].apply(len) == 0
        if empty_s.any():
            df.loc[empty_s, "sender_addresses"] = df.loc[empty_s, "tx_id"].apply(lambda tid: [f"bc1q_{tid[:8]}_in"])
    else:
        df["sender_addresses"] = df["tx_id"].apply(lambda tid: [f"bc1q_{tid[:8]}_in"])

    if "receiver_addresses" in df.columns:
        df["receiver_addresses"] = df["receiver_addresses"].apply(_clean_address_list)
        empty_r = df["receiver_addresses"].apply(len) == 0
        if empty_r.any():
            df.loc[empty_r, "receiver_addresses"] = df.loc[empty_r, "tx_id"].apply(lambda tid: [f"bc1q_{tid[-8:]}_out"])
    else:
        df["receiver_addresses"] = df["tx_id"].apply(lambda tid: [f"bc1q_{tid[-8:]}_out"])

    if "input_count" in df.columns:
        df["input_count"] = (
            pd.to_numeric(df["input_count"], errors="coerce")
            .fillna(df["sender_addresses"].apply(len))
            .clip(lower=1)
            .astype(int)
        )
    else:
        df["input_count"] = df["sender_addresses"].apply(lambda x: max(len(x), 1))

    if "output_count" in df.columns:
        df["output_count"] = (
            pd.to_numeric(df["output_count"], errors="coerce")
            .fillna(df["receiver_addresses"].apply(len))
            .clip(lower=1)
            .astype(int)
        )
    else:
        df["output_count"] = df["receiver_addresses"].apply(lambda x: max(len(x), 1))

    if "is_rbf" in df.columns:
        df["is_rbf"] = df["is_rbf"].astype(str).str.lower().isin(["true", "1", "yes", "t"])
    else:
        df["is_rbf"] = False

    if "locktime" in df.columns:
        df["locktime"] = pd.to_numeric(df["locktime"], errors="coerce").fillna(0).astype(int)
    else:
        df["locktime"] = 0

    return df


def _to_bool_series(series: pd.Series) -> pd.Series:
    return series.fillna(False).astype(str).str.strip().str.lower().isin(["true", "1", "yes", "t"])


def parse_network_logs(
    source: Union[str, BinaryIO, TextIO],
    file_type: str = "auto",
) -> pd.DataFrame:
    """Parses P2P network observation logs from CSV or JSON into standardized columns."""
    df = _load_dataframe(
        source,
        file_type,
        wrapper_keys=("network_logs", "network_observations", "observations", "logs", "data", "records", "items"),
        label="Network logs",
    )
    if df.empty:
        raise ValueError("Network logs dataset is empty.")

    df.columns = [_clean_column_name(c) for c in df.columns]
    if df.columns.duplicated().any():
        raise ValueError("Network logs dataset contains duplicate column headers after normalization.")

    rename_map = {
        "txid": "tx_id",
        "tx_id": "tx_id",
        "tx_hash": "tx_id",
        "txhash": "tx_id",
        "transaction_hash": "tx_id",
        "transactionhash": "tx_id",
        "transaction_id": "tx_id",
        "transactionid": "tx_id",
        "hash": "tx_id",
        "tx": "tx_id",
        "tx_hex": "tx_id",
        "hash_id": "tx_id",
        "transaction": "tx_id",
        "time": "timestamp_observed",
        "timestamp": "timestamp_observed",
        "observed_at": "timestamp_observed",
        "observed_time": "timestamp_observed",
        "timestamp_observed": "timestamp_observed",
        "seen_at": "timestamp_observed",
        "seen_ts": "timestamp_observed",
        "first_seen": "timestamp_observed",
        "first_observed": "timestamp_observed",
        "datetime": "timestamp_observed",
        "date_time": "timestamp_observed",
        "date": "timestamp_observed",
        "ts": "timestamp_observed",
        "ip": "ip_address",
        "ip_address": "ip_address",
        "ipaddress": "ip_address",
        "peer_ip": "ip_address",
        "peer_address": "ip_address",
        "src_ip": "ip_address",
        "source_ip": "ip_address",
        "origin_ip": "ip_address",
        "host": "ip_address",
        "remote_ip": "ip_address",
        "node_ip": "ip_address",
        "address": "ip_address",
        "node": "node_id",
        "node_id": "node_id",
        "peer": "node_id",
        "peer_id": "node_id",
        "client_id": "node_id",
        "port": "port",
        "peer_port": "port",
        "event": "event_type",
        "event_type": "event_type",
        "action": "event_type",
        "type": "event_type",
        "message": "event_type",
        "msg_type": "event_type",
        "delay_ms": "latency_ms",
        "latency": "latency_ms",
        "latency_ms": "latency_ms",
        "delay": "latency_ms",
        "rtt": "latency_ms",
        "rtt_ms": "latency_ms",
        "ping": "latency_ms",
        "ping_ms": "latency_ms",
        "geo": "country",
        "location": "country",
        "loc": "country",
        "country": "country",
        "country_code": "country",
        "country_name": "country",
        "cc": "country",
        "as_number": "asn",
        "asn": "asn",
        "asn_number": "asn",
        "as": "asn",
        "autonomous_system": "asn",
        "client": "user_agent",
        "version": "user_agent",
        "user_agent": "user_agent",
        "useragent": "user_agent",
        "agent": "user_agent",
        "subver": "user_agent",
    }
    df = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns and v not in df.columns})

    if "tx_id" not in df.columns:
        for candidate in ("tx", "hash", "transaction", "id"):
            matching = [c for c in df.columns if candidate in c]
            if matching:
                df = df.rename(columns={matching[0]: "tx_id"})
                break

    if "tx_id" not in df.columns:
        first_col = df.columns[0]
        sample_val = str(df[first_col].iloc[0]).strip()
        if len(sample_val) >= 8 and not sample_val.replace(".", "").isdigit():
            df = df.rename(columns={first_col: "tx_id"})
        else:
            raise ValueError(
                f"Network logs missing transaction identifier column. Found columns: {list(df.columns)}"
            )

    df = df.dropna(subset=["tx_id"]).copy()
    df["tx_id"] = df["tx_id"].apply(normalize_tx_id)
    df = df[df["tx_id"] != ""].copy()

    if "log_id" not in df.columns:
        df["log_id"] = [f"net_log_{i:06d}" for i in range(len(df))]
    else:
        df["log_id"] = df["log_id"].fillna("").astype(str).str.strip()
        empty_mask = df["log_id"] == ""
        if empty_mask.any():
            df.loc[empty_mask, "log_id"] = [f"net_log_{i:06d}" for i in range(int(empty_mask.sum()))]

    if "timestamp_observed" in df.columns:
        df["timestamp_observed"] = _parse_timestamp_series(df["timestamp_observed"])
    else:
        df["timestamp_observed"] = pd.Timestamp.now(tz="UTC")

    if "node_id" not in df.columns:
        df["node_id"] = [f"node_{i % 30:03d}" for i in range(len(df))]
    else:
        df["node_id"] = df["node_id"].fillna("node_unknown").astype(str).str.strip()

    if "ip_address" not in df.columns:
        df["ip_address"] = "127.0.0.1"
    else:
        df["ip_address"] = df["ip_address"].fillna("127.0.0.1").astype(str).str.strip()

    if "port" in df.columns:
        df["port"] = pd.to_numeric(df["port"], errors="coerce").fillna(8333).astype(int)
    else:
        df["port"] = 8333

    if "event_type" not in df.columns:
        df["event_type"] = "peer_relay"
    else:
        df["event_type"] = df["event_type"].fillna("peer_relay").astype(str).str.strip().str.lower()

    if "latency_ms" in df.columns:
        df["latency_ms"] = pd.to_numeric(df["latency_ms"], errors="coerce").fillna(45.0)
    else:
        df["latency_ms"] = 45.0

    if "country" not in df.columns:
        df["country"] = "UNKNOWN"
    else:
        df["country"] = df["country"].fillna("UNKNOWN").astype(str).str.strip().str.upper()

    if "asn" not in df.columns:
        df["asn"] = "UNKNOWN"
    else:
        df["asn"] = df["asn"].fillna("UNKNOWN").astype(str).str.strip().str.upper()

    if "user_agent" not in df.columns:
        df["user_agent"] = "/Satoshi:25.0.0/"
    else:
        df["user_agent"] = df["user_agent"].fillna("/Satoshi:25.0.0/").astype(str).str.strip()

    df["is_tor"] = _to_bool_series(df["is_tor"]) if "is_tor" in df.columns else False
    df["is_vpn"] = _to_bool_series(df["is_vpn"]) if "is_vpn" in df.columns else False

    return df
