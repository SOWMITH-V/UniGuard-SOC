# Architecture & System Diagrams

## 1. End-to-End System Architecture

```mermaid
flowchart TD
    A["PCAP / PCAPNG Upload"] --> B["Ingestion & Validation (Magic Bytes, Size, SHA-256)"]
    B --> C["Unidirectional Flow Extractor (5-Tuple, No Reverse Merge)"]
    C --> D["Feature Engineering (26 Directional Features)"]
    D --> E["TrafficPreprocessor (keep_empty_features=True, StandardScaler)"]
    E --> F["AI/ML ThreatDetector (Supervised + IsolationForest)"]
    F --> G["Threat Classification & Deduplicated Alert Engine"]
    G --> H["SQLite Database (8 Relational Tables)"]
    G --> I["Blockchain Audit Service (SHA-256 -> Ethereum RPC / Local Ledger)"]
    H --> J["Flask REST API (/api/*)"]
    I --> J
    J --> K["Enterprise SOC Dashboard (9 Views)"]
    H --> L["ReportLab PDF Generator"]
```

## 2. Database Schema (ER Diagram)

```mermaid
erDiagram
    ANALYSIS_JOBS ||--o{ TRAFFIC_FLOWS : contains
    ANALYSIS_JOBS ||--o{ THREAT_EVENTS : produces
    ANALYSIS_JOBS ||--o{ REPORT_RECORDS : generates
    TRAFFIC_FLOWS ||--o{ THREAT_EVENTS : triggers
    THREAT_EVENTS ||--o{ SECURITY_ALERTS : raises
    THREAT_EVENTS ||--o{ BLOCKCHAIN_RECORDS : audits

    ANALYSIS_JOBS {
        int id PK
        string job_uid
        string filename
        string file_hash
        string status
        int total_flows
        int suspicious_flows
    }
    TRAFFIC_FLOWS {
        int id PK
        int job_id FK
        string flow_id
        string src_ip
        string dst_ip
        int protocol
        int packet_count
        string prediction_label
        bool is_suspicious
    }
    THREAT_EVENTS {
        int id PK
        string event_uid
        int job_id FK
        int flow_db_id FK
        string threat_category
        string severity
        string canonical_hash
    }
    SECURITY_ALERTS {
        int id PK
        string alert_uid
        int threat_event_id FK
        string status
        int occurrence_count
        string dedup_key
    }
    BLOCKCHAIN_RECORDS {
        int id PK
        int threat_event_id FK
        string event_hash
        string tx_hash
        string registration_status
        string verification_status
    }
```

## 3. ML Training & Inference Pipeline

```mermaid
flowchart LR
    D1["Aligned CSV / PCAP Flows"] --> D2["Clean & Validate (Remove Infinities/Duplicates)"]
    D2 --> D3["StratifiedGroupKFold Split (Prevent Session Leakage)"]
    D3 --> D4["Fit TrafficPreprocessor on Train Split Only"]
    D4 --> D5["Train RF, Decision Tree, Gradient Boosting + IsolationForest"]
    D5 --> D6["Evaluate (Accuracy, F1, FPR, FNR, Confusion Matrix, Latency)"]
    D6 --> D7["Save Versioned Bundle (.joblib + latest_model.json)"]
```

## 4. Blockchain Integrity Workflow

```mermaid
sequenceDiagram
    participant S as Threat Service
    participant DB as SQLite DB
    participant BC as BlockchainAuditService
    participant SC as ThreatAuditRegistry / Local Ledger

    S->>S: Build Canonical JSON & Compute SHA-256
    S->>DB: Store ThreatEvent (canonical_hash)
    BC->>SC: Register (event_uid, event_hash)
    SC-->>BC: Tx Hash / Chain Ref
    BC->>DB: Store BlockchainRecord (verified)
    Note over BC,SC: On Verification Request
    BC->>DB: Read Current ThreatEvent Fields
    BC->>BC: Recalculate SHA-256 Hash
    BC->>SC: Compare Against Registered Hash
    BC-->>DB: Update verification_status (verified / mismatch)
```
