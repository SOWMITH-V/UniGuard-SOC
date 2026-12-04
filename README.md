# AI-Based Detection of Cyber Threats in Unidirectional IP Traffic

**Problem Statement ID:** SIH26145  
**Organization:** National Technical Research Organisation (NTRO)  
**Theme:** Blockchain and Cybersecurity  
**Category:** Software  

---

## Overview

This platform is an end-to-end, unidirectional IP traffic cybersecurity monitoring and Security Operations Center (SOC) application. It analyses one-way network captures (`.pcap` / `.pcapng`) without assuming reverse-direction packets are available, extracts 26 directional flow features, detects suspicious behaviours using supervised and unsupervised ML models, generates deduplicated security alerts, registers canonical SHA-256 event hashes for tamper-evident audit, and produces downloadable PDF reports.

## Core Capabilities

- **Unidirectional Flow Extraction** (`traffic_analysis/flow_extractor.py`): Independent 5-tuple `(src_ip, dst_ip, src_port, dst_port, protocol)` grouping for IPv4, IPv6, TCP, UDP, ICMP, and ICMPv6 with configurable inactivity timeout, fragment skipping, Welford running packet-size/IAT statistics, and out-of-order timestamp tracking.
- **Feature Engineering & Leak-Free Preprocessing** (`machine_learning/feature_extractor.py`, `machine_learning/preprocessing.py`): 26-feature schema excluding IPs/timestamps/flow IDs from ML inputs, with `SimpleImputer(..., keep_empty_features=True)` to preserve entirely missing columns.
- **AI/ML Threat Detection** (`machine_learning/dataset_loader.py`, `model_trainer.py`, `detector.py`): Compares Random Forest, Decision Tree, Gradient Boosting (and XGBoost if installed) alongside `IsolationForest` anomaly detection, with leak-free `StratifiedGroupKFold` splitting and observable-feature explanations.
- **Evidence-Based Alerting & Database** (`app/models/database.py`, `app/services/threat_service.py`): SQLAlchemy + SQLite storage across 8 relational tables, canonical SHA-256 event hashing, and active alert deduplication.
- **Blockchain Integrity** (`blockchain/contracts/ThreatAuditRegistry.sol`, `blockchain/audit_service.py`): Solidity smart contract for event hash registration/verification, plus a clearly labeled local hash-chained ledger fallback when no Ethereum RPC node is running.
- **Enterprise SOC Dashboard & PDF Reports** (`app/routes/api.py`, `app/templates/index.html`, `app/services/report_service.py`): Dark-theme 9-page SOC interface with Chart.js visualizations, interactive alert triage, flow inspection, live hash verification, and ReportLab PDF generation.

## Quick Start (Windows PowerShell)

```powershell
cd C:\Users\sowmith\Projects\AI-Based-Cyber-Threat-Detection
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m unittest discover -s tests -v
python run.py
```

Open `http://127.0.0.1:5000` in your browser.

## Documentation

- [Architecture & Diagrams](docs/ARCHITECTURE_AND_DIAGRAMS.md)
- [Deployment, API & Demo Guide](docs/DEPLOYMENT_AND_DEMO_GUIDE.md)
- [Final-Year Project Report & Viva Q&A](docs/PROJECT_REPORT_AND_VIVA.md)

## Disclaimer

Intended strictly for authorised cybersecurity research, educational use, and controlled testing.
