# Final-Year Project Report Material & Viva Preparation

## 1. Problem Statement & Motivation
In high-security or optical-tap / data-diode environments, network sensors frequently observe **only one direction** of IP traffic. Traditional intrusion detection systems often rely on bidirectional flow metrics (e.g., forward-to-backward byte ratios, full TCP 3-way handshake state, or request-response pairing), which fail or produce misleading zeros when reverse traffic is absent.

## 2. Proposed System
This project implements an end-to-end **Unidirectional IP Threat Detection Platform**:
- Treats every `(src_ip, dst_ip, src_port, dst_port, protocol)` 5-tuple independently.
- Extracts 26 strictly observable directional features (packet/byte rates, packet-size statistics, inter-arrival times, TCP flag counts, and ICMP counters).
- Preserves unavailable observations as `None` (never fabricating values) and uses `SimpleImputer(..., keep_empty_features=True)` so model input dimensions remain stable.
- Combines supervised classification (Random Forest / Decision Tree / Gradient Boosting) with unsupervised anomaly detection (`IsolationForest`) to flag both known attack patterns and unknown anomalies.
- Anchors canonical SHA-256 hashes of security events via a Solidity smart contract (`ThreatAuditRegistry.sol`) or local hash-chained ledger fallback for tamper-evident auditing.

## 3. Honest Limitations
1. **No Reverse-Traffic Visibility:** Cannot verify whether a TCP SYN received a SYN-ACK from the destination host.
2. **Baseline Model Data Origin:** The built-in `train-baseline` helper uses a clearly labeled `synthetic_benchmark` dataset for demonstration; real-world deployment requires training on labeled PCAPs from the target environment (e.g., CICIDS2017/UNSW-NB15 aligned to unidirectional features).
3. **Local Blockchain Scope:** A local single-node Ethereum RPC (or local hash-chained ledger) demonstrates tamper-evident hashing logic but does not provide multi-organization Byzantine fault tolerance.

---

## 4. Viva Questions & Answers

**Q1: Why can't we use standard CICIDS2017 CSVs directly without checking?**  
*Answer:* Standard CICIDS2017 CSVs are extracted with CICFlowMeter, which generates **bidirectional** features (forward/backward packet counts, Down/Up ratio). Using those would violate the unidirectional constraint and fail on one-way captures.

**Q2: How do you prevent data leakage in your ML pipeline?**  
*Answer:* First, IP addresses, flow IDs, and timestamps are excluded from `FEATURE_COLUMNS`. Second, `split_dataset` uses `StratifiedGroupKFold` by `group_id` so flows from the same capture session never appear in both train and test sets. Third, `TrafficPreprocessor` is fitted strictly on training data.

**Q3: Why did you add `keep_empty_features=True` to `SimpleImputer`?**  
*Answer:* If all flows in a training batch are single-packet flows, `iat_mean` and `iat_std` are completely `None`. Without `keep_empty_features=True`, scikit-learn drops those columns, causing a feature-dimension mismatch during inference when multi-packet flows arrive.

**Q4: Why combine supervised ML with `IsolationForest`?**  
*Answer:* Supervised classifiers (like Random Forest) only recognize attack classes they were trained on. `IsolationForest` is unsupervised and detects statistical outliers (`unknown_anomaly`) that do not match normal traffic profiles.

**Q5: What is stored on the blockchain, and why?**  
*Answer:* Only the `event_uid`, the canonical SHA-256 `eventHash`, and the timestamp are stored on-chain. Raw PCAPs, packet payloads, and sensitive IPs are never stored on-chain to preserve privacy, minimize gas/storage cost, and ensure tamper-evidence.
