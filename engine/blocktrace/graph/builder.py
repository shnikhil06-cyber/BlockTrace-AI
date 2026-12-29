"""
Multi-Modal Forensic Graph Builder for BlockTrace-AI.
Constructs directed NetworkX graphs connecting Bitcoin Addresses, Transactions,
and P2P Network Observation Nodes.
"""

from typing import Optional

import networkx as nx
import pandas as pd


class ForensicGraphBuilder:
    """Builds a directed property graph representing Bitcoin flows and P2P network observations."""

    def build_graph(
        self,
        scored_tx_df: pd.DataFrame,
        df_net: Optional[pd.DataFrame] = None,
        max_txs: int = 120,
    ) -> nx.DiGraph:
        G = nx.DiGraph()
        tx_slice = scored_tx_df.head(max_txs)

        for _, tx in tx_slice.iterrows():
            tx_id = str(tx["tx_id"])
            short_tx = f"tx:{tx_id[:6]}...{tx_id[-4:]}"
            amount = float(tx.get("amount_btc", 0.0))
            fee = float(tx.get("fee_btc", 0.0))
            score = float(tx.get("anomaly_score", 0.0))
            tier = str(tx.get("risk_tier", "NORMAL"))
            pattern = str(tx.get("forensic_pattern", "BENIGN_PROFILE"))

            G.add_node(
                tx_id,
                node_type="transaction",
                label=short_tx,
                full_id=tx_id,
                amount_btc=round(amount, 6),
                fee_btc=round(fee, 8),
                anomaly_score=score,
                risk_tier=tier,
                pattern=pattern,
                is_anomaly=bool(tx.get("is_anomaly", False)),
            )

            senders = tx.get("sender_addresses", [])
            if isinstance(senders, (list, tuple)):
                for sender in senders[:6]:
                    s_str = str(sender).strip()
                    if not s_str:
                        continue
                    short_addr = f"{s_str[:7]}...{s_str[-4:]}" if len(s_str) > 13 else s_str
                    if s_str not in G:
                        G.add_node(
                            s_str,
                            node_type="address",
                            label=short_addr,
                            full_id=s_str,
                            address_type="sender",
                        )
                    G.add_edge(
                        s_str,
                        tx_id,
                        edge_type="input_spend",
                        amount_btc=round(amount / max(len(senders), 1), 6),
                    )

            receivers = tx.get("receiver_addresses", [])
            if isinstance(receivers, (list, tuple)):
                for receiver in receivers[:6]:
                    r_str = str(receiver).strip()
                    if not r_str:
                        continue
                    short_addr = f"{r_str[:7]}...{r_str[-4:]}" if len(r_str) > 13 else r_str
                    if r_str not in G:
                        G.add_node(
                            r_str,
                            node_type="address",
                            label=short_addr,
                            full_id=r_str,
                            address_type="receiver",
                        )
                    G.add_edge(
                        tx_id,
                        r_str,
                        edge_type="output_transfer",
                        amount_btc=round(amount / max(len(receivers), 1), 6),
                    )

            earliest_ip = str(tx.get("earliest_ip", "N/A"))
            if earliest_ip not in ("N/A", "", "None"):
                ip_node_id = f"ip_{earliest_ip}"
                is_tor = bool(tx.get("is_tor_proxy_origin", False))
                is_bp = bool(tx.get("is_bulletproof_origin", False))
                asn = str(tx.get("earliest_asn", "UNKNOWN"))
                country = str(tx.get("earliest_country", "UNKNOWN"))

                if ip_node_id not in G:
                    G.add_node(
                        ip_node_id,
                        node_type="network_ip",
                        label=f"IP:{earliest_ip}",
                        full_id=earliest_ip,
                        asn=asn,
                        country=country,
                        is_tor=is_tor,
                        is_bulletproof=is_bp,
                    )

                G.add_edge(
                    ip_node_id,
                    tx_id,
                    edge_type="broadcast_origin",
                    latency_ms=round(float(tx.get("mean_latency_ms", 0.0)), 1),
                )

        return G
