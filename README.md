# BlockTrace AI

Full-stack Bitcoin blockchain and P2P network forensic investigation workbench combining:
- **React + Vite + Tailwind CSS + Recharts** interactive case workbench (Light Editorial & Cyber Dark themes)
- **Node + Express + TypeScript + SQLite (`node:sqlite`)** local API & persistent case storage (zero external database or auth setup required)
- **Python ML & Graph Engine** (`pandas`, `scikit-learn`, `shap`, `networkx`) featuring:
  - Cross-source Bitcoin transaction & P2P log correlation with `0x`/prefix hash alignment
  - 20-feature Isolation Forest multivariate anomaly detection + pattern classification (`PEELING_CHAIN`, `COINJOIN_MIXER`, `RANSOMWARE_FANOUT`, `DUSTING_ATTACK`, `UTXO_CONSOLIDATION_SWEEP`, `BULLETPROOF_RELAY_BURST`, `HIGH_FEE_SURGE`, `WHALE_TRANSFER_ANOMALY`)
  - Batched SHAP `TreeExplainer` attributions & narrative explanations
  - Multi-modal NetworkX relationship graph, BFS shortest path finder, and sequential peeling-chain auto-tracer
  - Wallet risk profiling, temporal heatmap, behavioral radar, fee distribution, propagation scatter, global origin map, acyclic Sankey flow, IP/ASN clustering, and side-by-side transaction comparison
  - Exportable **Standalone HTML**, **Markdown**, and **JSON** forensic dossiers

## Quick Start

1. **Install Python dependencies** (already created in `.venv`):
   ```bash
   uv venv .venv && uv pip install --python .venv/bin/python -r engine/requirements.txt
   ```
2. **Install Node dependencies**:
   ```bash
   pnpm install
   ```
3. **Run development servers** (Frontend on `:3000`, API on `:8080`):
   ```bash
   pnpm dev
   ```
4. **Run tests**:
   ```bash
   pnpm test
   ```
