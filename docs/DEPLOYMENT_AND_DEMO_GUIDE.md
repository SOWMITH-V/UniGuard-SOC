# Deployment, API & Demonstration Guide (Windows)

## 1. Prerequisites
- Windows 10 / 11
- Python 3.12+
- Optional: Local Ethereum development node (Ganache / Hardhat / Anvil) on `http://127.0.0.1:8545` if testing live on-chain registration (`web3` must also be installed).

## 2. Installation & Setup (PowerShell)

```powershell
cd C:\Users\sowmith\Projects\AI-Based-Cyber-Threat-Detection
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

## 3. Running the Automated Test Suite

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Expected output: All 61 unit and integration tests pass (`OK`).

## 4. Starting the Application

```powershell
.\.venv\Scripts\python.exe run.py
```

Open `http://127.0.0.1:5000` in your browser. You will be redirected to `/login`.

- **Default Seeded Administrator:** `admin` / `ChangeMe!Admin123` (override via `DEFAULT_ADMIN_USERNAME` and `DEFAULT_ADMIN_PASSWORD` in `.env` before first run).
- **RBAC Roles:** `administrator`, `security_analyst`, and `viewer` (Administrators can create/manage users under **System Settings**).

## 5. End-to-End Demonstration Walkthrough

1. **Sign In & System Health:** Sign in on `/login`, then verify the top-right status pill shows `System Operational` (or `Model Not Trained` on first run).
2. **Train Baseline Model & Run Benchmark:** Go to **AI/ML Analytics** → click **Train / Refresh Baseline Model** to view evaluation metrics + confusion matrix, and click **Run Benchmark** to measure PPS, FPS, Mbps, and peak memory.
3. **Upload & Analyze Capture (Mode A) or Stream (Mode B):** Go to **Traffic Analysis** → upload `test_traffic.pcap` (Mode A) OR click **Start Stream** under **Mode B** for incremental passive processing with live SSE updates.
4. **Explore Directional Flows & Correlations:** Go to **Flow Explorer** to inspect 5-tuples and DNS/TLS metadata, and **Threat Intelligence** to review Multi-Flow Incident Correlations.
5. **Triage Alerts:** Go to **Security Alerts** → click **Review** on an alert → inspect recommended steps, assign analyst, update status, and save resolution notes.
6. **Verify Blockchain Integrity:** Go to **Blockchain Audit** → click **Verify** on any event to trigger full hash-chain + SHA-256 verification.
7. **Generate PDF Report:** Go to **Reports** → select the completed job → click **Generate PDF Report** → click **Download PDF**.

## 6. REST API Reference

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Database, ML model, and blockchain RPC status |
| `POST` | `/api/upload` | Validate & store a `.pcap`/`.pcapng` file |
| `POST` | `/api/analyze` | Run full unidirectional pipeline on uploaded job or file |
| `GET` | `/api/jobs` | List analysis jobs |
| `GET` | `/api/flows` | Search, filter, sort, and paginate unidirectional flows |
| `GET` | `/api/alerts` | List/filter security alerts |
| `PATCH` | `/api/alerts/<id>` | Update alert status and reviewer notes |
| `GET` | `/api/dashboard` | Real aggregated KPIs, charts, and recent incidents |
| `GET` | `/api/model/metrics` | Active model comparison metrics & confusion matrix |
| `POST` | `/api/model/train-baseline` | Train/load baseline model bundle |
| `GET` | `/api/blockchain/records` | List tamper-evident audit records |
| `POST` | `/api/blockchain/verify` | Recalculate and verify event SHA-256 integrity |
| `GET` | `/api/reports` | List generated PDF reports |
| `POST` | `/api/reports/generate/<job_id>` | Generate a PDF report for an analysis job |
| `GET` | `/api/reports/<report_id>` | Download PDF report |

## 7. Troubleshooting

- **Port 5000 in use:** Stop any existing Python process or change the port in `run.py`.
- **Blockchain shows `local_hash_ledger`:** This is expected when no local Ethereum RPC node is running on `127.0.0.1:8545`. Configure `BLOCKCHAIN_RPC_URL` and `BLOCKCHAIN_CONTRACT_ADDRESS` in `.env` to use a live local node.
