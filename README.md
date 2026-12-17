# UniGuard SOC — AI-Based Detection of Cyber Threats in Unidirectional IP Traffic

![SIH26145](https://img.shields.io/badge/SIH-SIH26145-blue?style=flat-square)
![Organization](https://img.shields.io/badge/Organization-NTRO-0f172a?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1.3-000000?style=flat-square&logo=flask&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-84%20Passing-10b981?style=flat-square)

**UniGuard SOC** is a full-stack cybersecurity monitoring and Security Operations Center (SOC) platform engineered specifically for **one-way (unidirectional) IP network traffic**—such as traffic observed behind optical taps or hardware data diodes—where reverse-direction reply packets are never available.

- **Repository:** [https://github.com/SOWMITH-V/UniGuard-SOC](https://github.com/SOWMITH-V/UniGuard-SOC)
- **Live Cloud Demo:** [https://uniguard-soc.onrender.com](https://uniguard-soc.onrender.com)

---

## 1. Why Unidirectional Analysis?

Traditional intrusion detection systems and public datasets rely on *bidirectional* metrics (upload/download ratio, full TCP 3-way handshake state, or backward packet counts). Behind a one-way optical tap or data diode, reverse traffic is physically absent—causing bidirectional tools to fail or produce misleading zeros.

![Traditional Bidirectional IDS vs UniGuard SOC](docs/images/unidirectional_vs_bidirectional.png)

---

## 2. System Architecture

![UniGuard SOC System Architecture](docs/images/uniguard_architecture.png)

### End-to-End Processing Flowchart

```mermaid
flowchart TD
    A["Mode A: PCAP/PCAPNG Upload | Mode B: Passive Stream"] --> B["Ingestion & Validation (Extension, Size, Magic Bytes, SHA-256)"]
    B --> C["Unidirectional 5-Tuple Flow Extractor (IPv4/IPv6, TCP/UDP/ICMP/ICMPv6)"]
    C --> D["26-Feature Engineering + DNS/TLS ClientHello Metadata (No Decryption)"]
    D --> E["Leak-Free Preprocessing (keep_empty_features=True, StandardScaler)"]
    E --> F["Hybrid AI/ML Detection (RF / DT / GB + IsolationForest Anomaly)"]
    F --> G["Multi-Flow Time-Window Correlation & Alert Deduplication"]
    G --> H["SQLite Database (12 Relational Tables + RBAC)"]
    G --> I["Blockchain / Hash-Chain Audit (SHA-256 + prev_chain_hash)"]
    H --> J["9-Page Enterprise SOC Dashboard + SSE Live Updates"]
    H --> K["ReportLab PDF Forensic Report + Throughput Benchmarks"]
```

---

## 3. Core Capabilities

| Module | Key Implementation | Highlights |
| :--- | :--- | :--- |
| **Traffic Ingestion** | [ingestion_service.py](app/services/ingestion_service.py), [stream_processor.py](traffic_analysis/stream_processor.py) | Mode A (offline `.pcap`/`.pcapng` upload with magic-byte & SHA-256 checks) + Mode B (passive incremental stream with SSE live updates) |
| **Flow Engine** | [flow_extractor.py](traffic_analysis/flow_extractor.py) | Strict `(src_ip, dst_ip, src_port, dst_port, protocol)` grouping, Welford stats, inactivity timeout, DNS entropy, TLS ClientHello SNI/JA3 |
| **AI/ML Pipeline** | [feature_extractor.py](machine_learning/feature_extractor.py), [preprocessing.py](machine_learning/preprocessing.py), [model_trainer.py](machine_learning/model_trainer.py), [detector.py](machine_learning/detector.py) | 26-feature contract (`1.0.0-unidirectional-26`), `StratifiedGroupKFold` leak-free splitting, `keep_empty_features=True`, SHA-256 bundle verification |
| **6 Threat Categories & Correlation** | [threat_service.py](app/services/threat_service.py), [correlation_service.py](app/services/correlation_service.py) | DDoS, Port Scan/Host Sweep, C2 Beaconing, DGA/DNS Tunnelling, Encrypted-Session Metadata, Data Exfiltration + deduplicated alerts |
| **Security & RBAC** | [auth_service.py](app/services/auth_service.py), [auth.py](app/routes/auth.py) | 3 roles (`administrator`, `security_analyst`, `viewer`), `scrypt`/Argon2id hashing, CSRF protection, rate limiting, account lockout |
| **Blockchain Integrity** | [ThreatAuditRegistry.sol](blockchain/contracts/ThreatAuditRegistry.sol), [audit_service.py](blockchain/audit_service.py) | Canonical SHA-256 event hashing, Ethereum RPC support, and full `local_hash_ledger` chain verification |
| **SOC UI, Benchmarks & PDF** | [index.html](app/templates/index.html), [benchmark_service.py](app/services/benchmark_service.py), [report_service.py](app/services/report_service.py) | 9 dark-theme SOC views, Chart.js analytics, PPS/FPS/Mbps/memory benchmarks, ReportLab forensic PDFs |

### Blockchain & Hash-Chain Integrity Flow

```mermaid
sequenceDiagram
    participant T as Threat & Correlation Engine
    participant DB as SQLite Database
    participant BC as BlockchainAuditService
    participant L as Smart Contract / Local Hash-Chain

    T->>T: Build Canonical JSON & Compute SHA-256
    T->>DB: Save ThreatEvent (canonical_hash)
    BC->>L: Register (event_uid, event_hash, prev_chain_hash)
    L-->>BC: Tx Hash / Chain Digest
    Note over BC,L: On Analyst Verification
    BC->>DB: Read Current ThreatEvent Fields
    BC->>BC: Recalculate SHA-256 & Validate Entire Chain
    BC-->>DB: Return verified or mismatch
```

---

## 4. Quick Start (Windows PowerShell)

```powershell
git clone https://github.com/SOWMITH-V/UniGuard-SOC.git
cd UniGuard-SOC
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python run.py
```

Open **`http://127.0.0.1:5000`** in your browser.
- **Default Admin Account:** `admin` / `ChangeMe!Admin123` *(change via `.env` before deployment)*

### Run the Automated Test Suite (84 Tests)

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## 5. Honest Limitations

1. **No Reverse-Direction Visibility:** Cannot verify whether a remote peer replied (`SYN-ACK`) or completed a handshake.
2. **Baseline Model Scope:** The built-in `v1_synthetic_baseline` is trained on controlled synthetic data for demonstration; production accuracy requires training on labeled PCAPs or aligned public datasets via `dataset_loader.py`.
3. **Local Ledger Fallback:** When no Ethereum RPC node is running, `local_hash_ledger` provides single-node hash-chain tamper detection rather than decentralized consensus.
4. **Live NIC Sniffing:** Requires Npcap and capture privileges on Windows; offline `.pcap`/`.pcapng` analysis works without administrator rights.

---

## 6. Documentation

- [Architecture & Mermaid Diagrams](docs/ARCHITECTURE_AND_DIAGRAMS.md)
- [Deployment, API & Demo Guide](docs/DEPLOYMENT_AND_DEMO_GUIDE.md)
- [Final-Year Project Report & Viva Q&A](docs/PROJECT_REPORT_AND_VIVA.md)

## Disclaimer

Intended strictly for authorised cybersecurity research, educational use, and controlled testing.
