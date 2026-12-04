"""Train, evaluate, compare, and version AI/ML threat-detection models."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import (
    GradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.tree import DecisionTreeClassifier

from machine_learning.dataset_loader import (
    analyze_dataset,
    clean_dataset,
    split_dataset,
)
from machine_learning.feature_extractor import (
    FEATURE_COLUMNS,
    FEATURE_CONTRACT_VERSION,
)
from machine_learning.preprocessing import TrafficPreprocessor


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


DEFAULT_MODELS_DIR = Path("models")


def _build_supervised_candidates(random_state: int = 42) -> dict[str, Any]:
    """Create candidate supervised classifiers."""
    candidates: dict[str, Any] = {
        "random_forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=16,
            random_state=random_state,
            n_jobs=-1,
        ),
        "decision_tree": DecisionTreeClassifier(
            max_depth=12,
            random_state=random_state,
        ),
        "gradient_boosting": GradientBoostingClassifier(
            n_estimators=100,
            random_state=random_state,
        ),
    }

    try:
        from xgboost import XGBClassifier  # type: ignore

        candidates["xgboost"] = XGBClassifier(
            n_estimators=120,
            max_depth=6,
            learning_rate=0.1,
            eval_metric="mlogloss",
            random_state=random_state,
        )
    except ImportError:
        pass

    return candidates


def _compute_binary_error_rates(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    benign_label: str = "benign",
) -> tuple[float | None, float | None]:
    """Compute false-positive and false-negative rates for benign vs threat."""
    y_true_str = np.asarray([str(v).lower() for v in y_true])
    y_pred_str = np.asarray([str(v).lower() for v in y_pred])
    benign_lower = benign_label.lower()

    if benign_lower not in y_true_str:
        return None, None

    actual_threat = y_true_str != benign_lower
    pred_threat = y_pred_str != benign_lower

    fp = int(np.sum((~actual_threat) & pred_threat))
    tn = int(np.sum((~actual_threat) & (~pred_threat)))
    fn = int(np.sum(actual_threat & (~pred_threat)))
    tp = int(np.sum(actual_threat & pred_threat))

    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return round(float(fpr), 6), round(float(fnr), 6)


def _evaluate_supervised_model(
    model: Any,
    x_test: np.ndarray,
    y_test: np.ndarray,
    classes: list[str],
    benign_label: str = "benign",
) -> dict[str, Any]:
    """Evaluate a fitted supervised classifier on held-out test data."""
    start = time.perf_counter()
    y_pred = model.predict(x_test)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    latency_per_flow = elapsed_ms / max(1, len(x_test))

    return _evaluate_decoded_predictions(
        y_test=y_test,
        y_pred=y_pred,
        classes=classes,
        latency_ms=latency_per_flow,
        benign_label=benign_label,
    )


def _evaluate_anomaly_model(
    model: IsolationForest,
    x_test: np.ndarray,
    y_test: np.ndarray,
    benign_label: str = "benign",
) -> dict[str, Any]:
    """Evaluate unsupervised IsolationForest against benign vs threat labels."""
    start = time.perf_counter()
    raw_pred = model.predict(x_test)  # 1 = normal, -1 = anomaly
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    latency_per_flow = elapsed_ms / max(1, len(x_test))

    y_pred_binary = np.where(raw_pred == -1, "anomaly", benign_label)
    y_true_binary = np.where(
        np.asarray([str(v).lower() for v in y_test]) == benign_label.lower(),
        benign_label,
        "anomaly",
    )

    accuracy = float(accuracy_score(y_true_binary, y_pred_binary))
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true_binary,
        y_pred_binary,
        pos_label="anomaly",
        average="binary",
        zero_division=0,
    )
    fpr, fnr = _compute_binary_error_rates(
        y_true_binary,
        y_pred_binary,
        benign_label=benign_label,
    )
    cm = confusion_matrix(
        y_true_binary,
        y_pred_binary,
        labels=[benign_label, "anomaly"],
    ).tolist()

    return {
        "model_type": "unsupervised_anomaly",
        "accuracy": round(accuracy, 6),
        "precision_anomaly": round(float(precision), 6),
        "recall_anomaly": round(float(recall), 6),
        "f1_anomaly": round(float(f1), 6),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "confusion_matrix": cm,
        "classes": [benign_label, "anomaly"],
        "inference_latency_ms_per_flow": round(float(latency_per_flow), 6),
        "test_samples": int(len(x_test)),
    }


def train_and_evaluate(
    df: pd.DataFrame,
    label_column: str = "label",
    group_column: str | None = "group_id",
    benign_label: str = "benign",
    test_size: float = 0.25,
    random_state: int = 42,
    models_dir: str | Path = DEFAULT_MODELS_DIR,
    model_version: str | None = None,
    dataset_name: str | None = None,
) -> dict[str, Any]:
    """
    Train supervised and anomaly models on unidirectional features,
    compare performance without data leakage, and persist a versioned bundle.
    """
    cleaned = clean_dataset(df, label_column=label_column)
    dataset_summary = analyze_dataset(cleaned, label_column=label_column)

    active_group_col = (
        group_column
        if (group_column and group_column in cleaned.columns)
        else None
    )
    train_df, test_df = split_dataset(
        cleaned,
        label_column=label_column,
        group_column=active_group_col,
        test_size=test_size,
        random_state=random_state,
    )

    x_train_raw = train_df.loc[:, list(FEATURE_COLUMNS)]
    y_train = train_df[label_column].astype(str).to_numpy()

    x_test_raw = test_df.loc[:, list(FEATURE_COLUMNS)]
    y_test = test_df[label_column].astype(str).to_numpy()

    # Fit preprocessor strictly on training data to avoid leakage.
    preprocessor = TrafficPreprocessor()
    x_train = preprocessor.fit_transform(x_train_raw)
    x_test = preprocessor.transform(x_test_raw)

    classes = sorted(np.unique(np.concatenate([y_train, y_test])).tolist())

    candidates = _build_supervised_candidates(random_state=random_state)
    comparison_results: dict[str, dict[str, Any]] = {}
    fitted_models: dict[str, Any] = {}

    for name, estimator in candidates.items():
        fit_start = time.perf_counter()
        if name == "xgboost":
            # XGBoost requires integer-encoded class labels 0..K-1.
            label_to_idx = {cls: idx for idx, cls in enumerate(classes)}
            y_train_enc = np.array([label_to_idx[v] for v in y_train])
            estimator.fit(x_train, y_train_enc)
            train_elapsed = time.perf_counter() - fit_start
            start = time.perf_counter()
            raw_preds = estimator.predict(x_test)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            y_pred_str = np.array([classes[int(i)] for i in raw_preds])
            metrics = _evaluate_decoded_predictions(
                y_test=y_test,
                y_pred=y_pred_str,
                classes=classes,
                latency_ms=elapsed_ms / max(1, len(x_test)),
                benign_label=benign_label,
            )
        else:
            estimator.fit(x_train, y_train)
            train_elapsed = time.perf_counter() - fit_start
            metrics = _evaluate_supervised_model(
                estimator,
                x_test,
                y_test,
                classes=classes,
                benign_label=benign_label,
            )

        metrics["training_time_seconds"] = round(float(train_elapsed), 6)
        fitted_models[name] = estimator
        comparison_results[name] = metrics

    best_model_name = max(
        comparison_results,
        key=lambda m: (
            comparison_results[m]["f1_weighted"],
            comparison_results[m]["accuracy"],
        ),
    )
    best_model = fitted_models[best_model_name]

    # Train IsolationForest on benign training flows when available.
    benign_mask = np.asarray(
        [str(v).lower() == benign_label.lower() for v in y_train]
    )
    anomaly_train = x_train[benign_mask] if benign_mask.any() else x_train
    anomaly_model = IsolationForest(
        n_estimators=150,
        contamination=0.1,
        random_state=random_state,
    )
    anomaly_model.fit(anomaly_train)
    anomaly_metrics = _evaluate_anomaly_model(
        anomaly_model,
        x_test,
        y_test,
        benign_label=benign_label,
    )
    comparison_results["isolation_forest"] = anomaly_metrics

    version = model_version or datetime.now(timezone.utc).strftime(
        "v%Y%m%d_%H%M%S"
    )
    trained_at = datetime.now(timezone.utc).isoformat()

    models_path = Path(models_dir)
    models_path.mkdir(parents=True, exist_ok=True)
    bundle_filename = f"model_bundle_{version}.joblib"
    bundle_file = models_path / bundle_filename
    portable_bundle_path = f"models/{bundle_filename}"

    origins = dataset_summary.get("data_origins", {})
    is_synthetic_only = (
        list(origins.keys()) == ["synthetic_benchmark"]
        or "synthetic_benchmark" in origins
    )
    resolved_dataset_name = dataset_name or (
        "synthetic_benchmark (controlled baseline only)"
        if is_synthetic_only
        else "unidirectional_flow_dataset"
    )
    eval_method = (
        f"Grouped split ({active_group_col})"
        if active_group_col
        else "Stratified train/test split"
    )

    bundle = {
        "model_version": version,
        "feature_contract_version": FEATURE_CONTRACT_VERSION,
        "trained_at": trained_at,
        "training_dataset": resolved_dataset_name,
        "is_synthetic_only": is_synthetic_only,
        "evaluation_method": eval_method,
        "feature_columns": list(FEATURE_COLUMNS),
        "transformed_feature_names": preprocessor.get_feature_names(),
        "preprocessor": preprocessor,
        "best_model_name": best_model_name,
        "supervised_model": best_model,
        "anomaly_model": anomaly_model,
        "classes": classes,
        "benign_label": benign_label,
        "dataset_summary": dataset_summary,
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "comparison_results": comparison_results,
    }
    joblib.dump(bundle, bundle_file)
    model_file_hash = _sha256_file(bundle_file)

    metadata = {
        "model_version": version,
        "feature_contract_version": FEATURE_CONTRACT_VERSION,
        "trained_at": trained_at,
        "training_dataset": resolved_dataset_name,
        "is_synthetic_only": is_synthetic_only,
        "evaluation_method": eval_method,
        "bundle_filename": bundle_filename,
        "bundle_path": portable_bundle_path,
        "model_file_hash": model_file_hash,
        "best_model_name": best_model_name,
        "classes": classes,
        "feature_columns": list(FEATURE_COLUMNS),
        "dataset_summary": dataset_summary,
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "comparison_results": comparison_results,
    }
    latest_path = models_path / "latest_model.json"
    latest_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    return metadata


def _evaluate_decoded_predictions(
    y_test: np.ndarray,
    y_pred: np.ndarray,
    classes: list[str],
    latency_ms: float,
    benign_label: str = "benign",
) -> dict[str, Any]:
    """Helper to evaluate predictions already decoded to class strings."""
    accuracy = float(accuracy_score(y_test, y_pred))
    precision_w, recall_w, f1_w, _ = precision_recall_fscore_support(
        y_test,
        y_pred,
        average="weighted",
        zero_division=0,
    )
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(
        y_test,
        y_pred,
        labels=classes,
        zero_division=0,
    )
    per_class = {
        str(label): {
            "precision": round(float(p), 6),
            "recall": round(float(r), 6),
            "f1_score": round(float(f1), 6),
            "support": int(sup),
        }
        for label, p, r, f1, sup in zip(
            classes, p_cls, r_cls, f1_cls, sup_cls
        )
    }
    cm = confusion_matrix(y_test, y_pred, labels=classes).tolist()
    fpr, fnr = _compute_binary_error_rates(
        y_test, y_pred, benign_label=benign_label
    )
    return {
        "model_type": "supervised",
        "accuracy": round(accuracy, 6),
        "precision_weighted": round(float(precision_w), 6),
        "recall_weighted": round(float(recall_w), 6),
        "f1_weighted": round(float(f1_w), 6),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "confusion_matrix": cm,
        "classes": [str(c) for c in classes],
        "per_class_metrics": per_class,
        "inference_latency_ms_per_flow": round(float(latency_ms), 6),
        "test_samples": int(len(y_test)),
    }
