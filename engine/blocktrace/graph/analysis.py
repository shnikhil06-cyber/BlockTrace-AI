"""
Graph Topology and Path Analysis for BlockTrace-AI.
Computes centrality metrics, traces sequential peeling chains, finds shortest paths,
and serializes the NetworkX graph for interactive frontend visualization.
"""

from typing import Any, Optional

import networkx as nx


class GraphAnalyzer:
    """Forensic analysis routines operating on the transaction relationship graph."""

    def compute_metrics(self, G: nx.DiGraph) -> dict[str, Any]:
        if len(G) == 0:
            return {
                "totalNodes": 0,
                "totalEdges": 0,
                "addressNodes": 0,
                "txNodes": 0,
                "networkIpNodes": 0,
                "density": 0.0,
                "connectedComponents": 0,
                "topHubAddresses": [],
            }

        addr_nodes = [n for n, d in G.nodes(data=True) if d.get("node_type") == "address"]
        tx_count = sum(1 for _, d in G.nodes(data=True) if d.get("node_type") == "transaction")
        ip_count = sum(1 for _, d in G.nodes(data=True) if d.get("node_type") == "network_ip")

        wcc_count = nx.number_weakly_connected_components(G)
        degrees = dict(G.degree(addr_nodes))
        top_addresses = [
            {"address": addr, "degree": int(deg)}
            for addr, deg in sorted(degrees.items(), key=lambda x: x[1], reverse=True)[:8]
        ]

        return {
            "totalNodes": int(G.number_of_nodes()),
            "totalEdges": int(G.number_of_edges()),
            "addressNodes": len(addr_nodes),
            "txNodes": int(tx_count),
            "networkIpNodes": int(ip_count),
            "density": round(float(nx.density(G)), 5),
            "connectedComponents": int(wcc_count),
            "topHubAddresses": top_addresses,
        }

    def trace_peeling_chain(
        self,
        G: nx.DiGraph,
        start_address: str,
        max_depth: int = 10,
    ) -> list[dict[str, Any]]:
        """Traces sequential peeling chain transfers originating from a source address."""
        steps: list[dict[str, Any]] = []
        curr = start_address
        visited: set[str] = set()

        for depth in range(max_depth):
            if curr in visited or curr not in G:
                break
            visited.add(curr)

            out_txs = [
                v for _, v, _ in G.out_edges(curr, data=True)
                if G.nodes[v].get("node_type") == "transaction"
            ]
            if not out_txs:
                break

            tx_node = out_txs[0]
            tx_data = G.nodes[tx_node]
            receivers = [
                v for _, v, _ in G.out_edges(tx_node, data=True)
                if G.nodes[v].get("node_type") == "address"
            ]

            steps.append({
                "step": depth + 1,
                "sender": curr,
                "txId": tx_node,
                "amountBtc": float(tx_data.get("amount_btc", 0.0)),
                "anomalyScore": float(tx_data.get("anomaly_score", 0.0)),
                "riskTier": str(tx_data.get("risk_tier", "NORMAL")),
                "receivers": receivers,
            })

            next_step_found = False
            for r in receivers:
                if r not in visited and G.out_degree(r) > 0:
                    curr = r
                    next_step_found = True
                    break
            if not next_step_found:
                break

        return steps

    def find_flow_path(self, G: nx.DiGraph, source: str, target: str) -> Optional[list[str]]:
        """Finds the shortest directed path connecting a source node to a target node."""
        if source not in G or target not in G:
            return None
        try:
            return list(nx.shortest_path(G, source=source, target=target))
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def discover_peeling_chains(self, G: nx.DiGraph, max_chains: int = 8) -> list[dict[str, Any]]:
        """Finds the longest multi-hop sequential flows starting from address nodes."""
        addr_nodes = [n for n, d in G.nodes(data=True) if d.get("node_type") == "address" and G.out_degree(n) > 0]
        chains: list[dict[str, Any]] = []
        seen_starts: set[str] = set()

        for addr in addr_nodes:
            if addr in seen_starts:
                continue
            steps = self.trace_peeling_chain(G, addr, max_depth=8)
            if len(steps) >= 2:
                seen_starts.add(addr)
                chains.append({
                    "startAddress": addr,
                    "hopCount": len(steps),
                    "totalBtc": round(sum(s["amountBtc"] for s in steps), 4),
                    "maxScore": max(s["anomalyScore"] for s in steps),
                    "steps": steps,
                })

        chains.sort(key=lambda c: (c["hopCount"], c["maxScore"]), reverse=True)
        return chains[:max_chains]

    def serialize(self, G: nx.DiGraph) -> dict[str, Any]:
        """Serializes the NetworkX graph, topology metrics, and peeling chains to JSON."""
        nodes: list[dict[str, Any]] = []
        for node_id, data in G.nodes(data=True):
            nodes.append({
                "id": str(node_id),
                "type": data.get("node_type", "unknown"),
                "label": data.get("label", str(node_id)),
                "fullId": data.get("full_id", str(node_id)),
                "riskScore": data.get("anomaly_score"),
                "riskTier": data.get("risk_tier"),
                "amountBtc": data.get("amount_btc"),
                "pattern": data.get("pattern"),
                "isAnomaly": data.get("is_anomaly"),
                "addressType": data.get("address_type"),
                "asn": data.get("asn"),
                "country": data.get("country"),
                "isTor": data.get("is_tor"),
                "isBulletproof": data.get("is_bulletproof"),
                "degree": int(G.degree(node_id)),
            })

        edges: list[dict[str, Any]] = []
        for u, v, data in G.edges(data=True):
            edges.append({
                "source": str(u),
                "target": str(v),
                "type": data.get("edge_type", "link"),
                "amountBtc": data.get("amount_btc"),
                "latencyMs": data.get("latency_ms"),
            })

        return {
            "metrics": self.compute_metrics(G),
            "nodes": nodes,
            "edges": edges,
            "peelingChains": self.discover_peeling_chains(G),
        }
