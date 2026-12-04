"""Load validated ML bundles and perform explainable unidirectional threat detection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from machine_learning.feature_extractor import (
    FEATURE_COLUMNS,
    FEATURE_CONTRACT_VERSION,
    extract_feature_rows,
)


REQUIRED_BUNDLE_KEYS = frozenset(
    {
        "model_version",
        "feature_columns",
        "preprocessor",
        "best_model_name",
        "supervised_model",
        "anomaly_model",
        "classes",
    }
)


def _build_flow_explanations(
    features: dict[str, Any],
    supervised_label: str,
    confidence: float | None,
    is_anomaly: bool,
    anomaly_score: float,
) -> list[str]:
    """Generate human-readable explanations from actual observable features."""
    reasons: list[str] = []

    pkt_rate = features.get("packet_rate")
    byte_rate = features.get("byte_rate")
    pkt_count = features.get("packet_count") or 0
    total_bytes = features.get("total_bytes") or 0
    syn_count = features.get("tcp_syn_count") or 0
    ack_count = features.get("tcp_ack_count") or 0
    rst_count = features.get("tcp_rst_count") or 0
    iat_std = features.get("iat_std")
    iat_mean = features.get("iat_mean")
    dst_port = features.get("dst_port")
    protocol = features.get("protocol")

    if pkt_rate is not None and pkt_rate >= 50.0:
        reasons.append(
            f"High unidirectional packet rate ({pkt_rate:.1f} packets/sec)."
        )

    if byte_rate is not None and byte_rate >= 100_000.0:
        reasons.append(
            f"High unidirectional byte throughput ({byte_rate:.0f} bytes/sec)."
        )

    if syn_count >= 5 and ack_count == 0:
        reasons.append(
            f"Repeated TCP SYN flags without observed ACKs in this direction "
            f"(SYN={syn_count}, ACK=0)."
        )
    elif syn_count >= 1 and pkt_count <= 3 and ack_count == 0 and protocol == 6:
        reasons.append(
            f"Short TCP probe pattern (packets={pkt_count}, SYN={syn_count}, "
            f"dst_port={dst_port})."
        )

    if rst_count >= 3:
        reasons.append(f"Elevated TCP RST count ({rst_count}).")

    if total_bytes >= 50_000 and pkt_count >= 30:
        reasons.append(
            f"Sustained unidirectional data transfer "
            f"({total_bytes} bytes across {pkt_count} packets)."
        )

    if (
        iat_mean is not None
        and iat_std is not None
        and iat_mean > 0.1
        and iat_std / iat_mean < 0.05
        and pkt_count >= 4
    ):
        reasons.append(
            f"Periodic inter-arrival timing (mean={iat_mean:.3f}s, "
            f"std={iat_std:.4f}s), consistent with beaconing."
        )

    if dst_port == 53 and total_bytes >= 2_000:
        reasons.append(
            f"Elevated unidirectional DNS payload volume ({total_bytes} bytes "
            f"to port 53)."
        )

    if is_anomaly:
        reasons.append(
            f"Unsupervised IsolationForest flagged statistical anomaly "
            f"(score={anomaly_score:.4f})."
        )

    if not reasons:
        conf_str = f"{confidence:.2%}" if confidence is not None else "N/A"
        reasons.append(
            f"Supervised classifier ({supervised_label}, confidence={conf_str}) "
            f"matched learned feature profile."
        )

    return reasons


class ThreatDetector:
    """Validate and run a saved unidirectional ML detection bundle."""

    def __init__(
        self,
        bundle: dict[str, Any],
        confidence_threshold: float = 0.55,
    ) -> None:
        self._validate_bundle(bundle)
        self.bundle = bundle
        self.confidence_threshold = confidence_threshold
        self.preprocessor = bundle["preprocessor"]
        self.supervised_model = bundle["supervised_model"]
        self.anomaly_model = bundle["anomaly_model"]
        self.classes: list[str] = [str(c) for c in bundle["classes"]]
        self.benign_label: str = str(bundle.get("benign_label", "benign"))
        self.model_version: str = str(bundle["model_version"])
        self.best_model_name: str = str(bundle["best_model_name"])

    @staticmethod
    def _validate_bundle(bundle: Any) -> None:
        if not isinstance(bundle, dict):
            raise ValueError("Model bundle must be a dictionary.")

        missing_keys = REQUIRED_BUNDLE_KEYS - set(bundle.keys())
        if missing_keys:
            raise ValueError(
                f"Model bundle is missing required keys: {sorted(missing_keys)}"
            )

        if tuple(bundle["feature_columns"]) != tuple(FEATURE_COLUMNS):
            raise ValueError(
                "Model bundle feature_columns do not match current FEATURE_COLUMNS."
            )

        contract = bundle.get("feature_contract_version")
        if contract and contract != FEATURE_CONTRACT_VERSION:
            raise ValueError(
                f"Incompatible feature_contract_version '{contract}' "
                f"(expected '{FEATURE_CONTRACT_VERSION}')."
            )

        preprocessor = bundle["preprocessor"]
        if not getattr(preprocessor, "is_fitted", False):
            raise ValueError("Bundle preprocessor is not fitted.")

    @classmethod
    def from_bundle_path(
        cls,
        bundle_path: str | Path,
        confidence_threshold: float = 0.55,
        expected_hash: str | None = None,
    ) -> "ThreatDetector":
        """Load and validate a saved joblib model bundle."""
        path = Path(bundle_path)
        if not path.is_file():
            raise FileNotFoundError(f"Model bundle not found: {path}")

        if expected_hash:
            hasher = hashlib.sha256()
            with path.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    hasher.update(chunk)
            if hasher.hexdigest() != expected_hash:
                raise ValueError(
                    "Model bundle SHA-256 integrity check failed."
                )

        bundle = joblib.load(path)
        return cls(bundle, confidence_threshold=confidence_threshold)

    @classmethod
    def from_latest(
        cls,
        models_dir: str | Path = "models",
        confidence_threshold: float = 0.55,
    ) -> "ThreatDetector":
        """Load the latest model bundle referenced by models/latest_model.json."""
        models_root = Path(models_dir)
        latest_path = models_root / "latest_model.json"
        if not latest_path.is_file():
            raise FileNotFoundError(
                f"Latest model metadata not found: {latest_path}"
            )

        metadata = json.loads(latest_path.read_text(encoding="utf-8"))
        bundle_filename = metadata.get("bundle_filename")
        if bundle_filename:
            resolved_path = models_root / bundle_filename
        else:
            raw_path = metadata.get("bundle_path")
            if not raw_path:
                raise ValueError("latest_model.json does not specify bundle_path.")
            candidate = Path(raw_path)
            resolved_path = (
                candidate if candidate.is_file() else (models_root / candidate.name)
            )

        return cls.from_bundle_path(
            resolved_path,
            confidence_threshold=confidence_threshold,
            expected_hash=metadata.get("model_file_hash"),
        )

    def predict_flows(self, flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Score extracted unidirectional flows with supervised and anomaly models.

        Investigation metadata (src_ip, dst_ip, flow_id, timestamps) is kept
        separate from ML inputs and re-attached to the returned results.
        """
        if not isinstance(flows, (list, tuple)):
            raise TypeError("flows must be a list or tuple.")
        if not flows:
            return []

        feature_rows = extract_feature_rows(flows)
        x_matrix = self.preprocessor.transform(feature_rows)

        raw_preds = self.supervised_model.predict(x_matrix)
        if self.best_model_name == "xgboost":
            supervised_labels = [self.classes[int(idx)] for idx in raw_preds]
        else:
            supervised_labels = [str(label) for label in raw_preds]

        confidences: list[float | None] = [None] * len(flows)
        if hasattr(self.supervised_model, "predict_proba"):
            probs = self.supervised_model.predict_proba(x_matrix)
            confidences = [round(float(np.max(row)), 6) for row in probs]

        anomaly_preds = self.anomaly_model.predict(x_matrix)  # -1 = anomaly
        anomaly_scores = self.anomaly_model.decision_function(x_matrix)

        results: list[dict[str, Any]] = []
        for idx, flow in enumerate(flows):
            sup_label = supervised_labels[idx]
            conf = confidences[idx]
            is_anomaly = bool(anomaly_preds[idx] == -1)
            anom_score = round(float(anomaly_scores[idx]), 6)

            is_benign_sup = sup_label.lower() == self.benign_label.lower()
            low_confidence = (
                conf is not None and conf < self.confidence_threshold
            )

            if is_anomaly and (is_benign_sup or low_confidence):
                effective_label = "unknown_anomaly"
            else:
                effective_label = sup_label

            explanations = _build_flow_explanations(
                features=feature_rows[idx],
                supervised_label=sup_label,
                confidence=conf,
                is_anomaly=is_anomaly,
                anomaly_score=anom_score,
            )

            results.append(
                {
                    "flow_id": flow.get("flow_id"),
                    "src_ip": flow.get("src_ip"),
                    "dst_ip": flow.get("dst_ip"),
                    "src_port": flow.get("src_port"),
                    "dst_port": flow.get("dst_port"),
                    "protocol": flow.get("protocol"),
                    "supervised_prediction": sup_label,
                    "confidence": conf,
                    "anomaly_detected": is_anomaly,
                    "anomaly_score": anom_score,
                    "effective_prediction": effective_label,
                    "is_suspicious": effective_label.lower()
                    != self.benign_label.lower(),
                    "model_version": self.model_version,
                    "model_name": self.best_model_name,
                    "explanations": explanations,
                    "features": feature_rows[idx],
                }
            )

        return results
