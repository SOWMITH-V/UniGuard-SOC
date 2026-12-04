"""Dataset loading, validation, cleaning, and leak-free splitting."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold,
    train_test_split,
)

from machine_learning.feature_extractor import (
    FEATURE_COLUMNS,
    extract_feature_rows,
)
from traffic_analysis.flow_extractor import extract_flows_from_pcap


METADATA_LEAKAGE_COLUMNS = frozenset(
    {
        "src_ip",
        "dst_ip",
        "flow_id",
        "first_seen",
        "last_seen",
        "tcp_flags",
        "tcp_flag_counts",
        "icmp_types",
        "icmp_codes",
    }
)

SUPPORTED_DATA_ORIGINS = frozenset(
    {
        "pcap_capture",
        "public_dataset_aligned",
        "synthetic_benchmark",
    }
)


def load_flows_from_pcap_for_dataset(
    pcap_path: str | Path,
    label: str,
    group_id: str | None = None,
    inactivity_timeout: float = 60.0,
) -> pd.DataFrame:
    """Extract unidirectional flow features from a PCAP and attach a label."""
    if not label or not isinstance(label, str):
        raise ValueError("label must be a non-empty string.")

    extraction = extract_flows_from_pcap(
        pcap_path,
        inactivity_timeout=inactivity_timeout,
    )
    flows = extraction["flows"]
    if not flows:
        return pd.DataFrame(columns=[*FEATURE_COLUMNS, "label", "data_origin"])

    rows = extract_feature_rows(flows)
    df = pd.DataFrame(rows, columns=list(FEATURE_COLUMNS))
    df["label"] = label.strip()
    df["data_origin"] = "pcap_capture"
    if group_id is not None:
        df["group_id"] = str(group_id)
    return df


def load_aligned_csv(
    csv_path: str | Path,
    label_column: str = "label",
    data_origin: str = "public_dataset_aligned",
    group_column: str | None = None,
) -> pd.DataFrame:
    """
    Load a CSV already aligned to FEATURE_COLUMNS.

    Any IP/flow/timestamp metadata columns are stripped from feature columns
    to prevent data leakage.
    """
    if data_origin not in SUPPORTED_DATA_ORIGINS:
        raise ValueError(
            f"Unsupported data_origin '{data_origin}'. "
            f"Expected one of {sorted(SUPPORTED_DATA_ORIGINS)}."
        )

    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset CSV not found: {path}")

    raw_df = pd.read_csv(path)
    if label_column not in raw_df.columns:
        raise ValueError(
            f"Label column '{label_column}' not found in dataset."
        )

    missing_features = [
        col for col in FEATURE_COLUMNS if col not in raw_df.columns
    ]
    if missing_features:
        raise ValueError(
            f"CSV is missing required unidirectional features: {missing_features}"
        )

    df = raw_df.loc[:, list(FEATURE_COLUMNS)].copy()
    df["label"] = raw_df[label_column].astype(str).str.strip()
    df["data_origin"] = data_origin

    if group_column is not None:
        if group_column not in raw_df.columns:
            raise ValueError(
                f"Group column '{group_column}' not found in dataset."
            )
        df["group_id"] = raw_df[group_column].astype(str)

    return df


def build_dataset_from_labeled_pcaps(
    pcap_entries: list[tuple[str | Path, str, str | None]],
    inactivity_timeout: float = 60.0,
) -> pd.DataFrame:
    """
    Build a unidirectional dataset from multiple labeled PCAP captures.

    Each entry is (pcap_path, label, group_id).
    """
    frames: list[pd.DataFrame] = []
    for pcap_path, label, group_id in pcap_entries:
        df = load_flows_from_pcap_for_dataset(
            pcap_path=pcap_path,
            label=label,
            group_id=group_id or Path(pcap_path).stem,
            inactivity_timeout=inactivity_timeout,
        )
        if not df.empty:
            frames.append(df)

    if not frames:
        return pd.DataFrame(columns=[*FEATURE_COLUMNS, "label", "data_origin"])
    return pd.concat(frames, ignore_index=True)


def load_public_csv_with_mapping(
    csv_path: str | Path,
    column_mapping: dict[str, str],
    label_column: str,
    dataset_name: str,
    group_column: str | None = None,
    benign_values: tuple[str, ...] = ("Normal", "BENIGN", "benign", "0"),
) -> pd.DataFrame:
    """
    Align a documented public dataset CSV (e.g. UNSW-NB15) to unidirectional features.

    Unmapped directional columns remain None/NaN rather than being fabricated.
    Bidirectional or IP/timestamp columns are never copied into FEATURE_COLUMNS.
    """
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Public dataset CSV not found: {path}")

    raw_df = pd.read_csv(path)
    if label_column not in raw_df.columns:
        raise ValueError(f"Label column '{label_column}' not found in CSV.")

    aligned: dict[str, Any] = {}
    for target_col in FEATURE_COLUMNS:
        src_col = column_mapping.get(target_col)
        if src_col and src_col in raw_df.columns:
            aligned[target_col] = pd.to_numeric(raw_df[src_col], errors="coerce")
        else:
            aligned[target_col] = np.nan

    out_df = pd.DataFrame(aligned, columns=list(FEATURE_COLUMNS))

    # Map protocol strings (e.g., 'tcp', 'udp', 'icmp') if protocol is non-numeric.
    proto_src = column_mapping.get("protocol")
    if proto_src and proto_src in raw_df.columns and out_df["protocol"].isna().all():
        proto_map = {"tcp": 6, "udp": 17, "icmp": 1, "ipv6-icmp": 58}
        out_df["protocol"] = (
            raw_df[proto_src]
            .astype(str)
            .str.strip()
            .str.lower()
            .map(proto_map)
        )

    benign_lower = {b.lower() for b in benign_values}
    raw_labels = raw_df[label_column].fillna("unknown").astype(str).str.strip()
    out_df["label"] = [
        "benign" if lbl.lower() in benign_lower else lbl.lower().replace(" ", "_")
        for lbl in raw_labels
    ]
    out_df["data_origin"] = "public_dataset_aligned"
    out_df["dataset_name"] = dataset_name

    if group_column and group_column in raw_df.columns:
        out_df["group_id"] = raw_df[group_column].astype(str)

    return out_df


def analyze_dataset(
    df: pd.DataFrame,
    label_column: str = "label",
) -> dict[str, Any]:
    """Compute missing-value, duplicate, and class distribution statistics."""
    if not isinstance(df, pd.DataFrame):
        raise TypeError("df must be a pandas DataFrame.")
    if label_column not in df.columns:
        raise ValueError(f"Missing label column '{label_column}'.")

    feature_subset = [col for col in FEATURE_COLUMNS if col in df.columns]
    missing_counts = {
        col: int(df[col].isna().sum()) for col in feature_subset
    }

    numeric_df = df[feature_subset].apply(pd.to_numeric, errors="coerce")
    infinite_counts = {
        col: int(np.isinf(numeric_df[col].to_numpy(dtype=float)).sum())
        for col in feature_subset
    }

    duplicate_rows = int(df.duplicated(subset=feature_subset).sum())
    class_distribution = {
        str(k): int(v)
        for k, v in df[label_column].value_counts(dropna=False).items()
    }

    origins = (
        df["data_origin"].value_counts().to_dict()
        if "data_origin" in df.columns
        else {"unspecified": int(len(df))}
    )

    return {
        "total_rows": int(len(df)),
        "feature_count": len(feature_subset),
        "duplicate_feature_rows": duplicate_rows,
        "missing_values": missing_counts,
        "infinite_values": infinite_counts,
        "class_distribution": class_distribution,
        "data_origins": {str(k): int(v) for k, v in origins.items()},
    }


def clean_dataset(
    df: pd.DataFrame,
    label_column: str = "label",
    drop_duplicates: bool = True,
) -> pd.DataFrame:
    """Clean dataset rows by removing invalid labels, infinities, and duplicates."""
    if not isinstance(df, pd.DataFrame):
        raise TypeError("df must be a pandas DataFrame.")
    if label_column not in df.columns:
        raise ValueError(f"Missing label column '{label_column}'.")

    missing = [col for col in FEATURE_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Dataset missing required features: {missing}")

    cleaned = df.copy()

    # Drop rows with missing or empty labels.
    cleaned = cleaned[cleaned[label_column].notna()].copy()
    cleaned[label_column] = cleaned[label_column].astype(str).str.strip()
    cleaned = cleaned[cleaned[label_column] != ""].copy()

    # Convert features to numeric and reject infinite values.
    for col in FEATURE_COLUMNS:
        cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")

    feature_values = cleaned.loc[:, list(FEATURE_COLUMNS)].to_numpy(dtype=float)
    finite_mask = ~np.isinf(feature_values).any(axis=1)
    cleaned = cleaned.loc[finite_mask].copy()

    if drop_duplicates:
        subset = [*FEATURE_COLUMNS, label_column]
        cleaned = cleaned.drop_duplicates(subset=subset).reset_index(drop=True)
    else:
        cleaned = cleaned.reset_index(drop=True)

    return cleaned


def split_dataset(
    df: pd.DataFrame,
    label_column: str = "label",
    group_column: str | None = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Split dataset into train and test sets without data leakage.

    Uses GroupShuffleSplit when group_column is provided so flows from the
    same capture/session never appear in both train and test.
    """
    if not 0.0 < test_size < 1.0:
        raise ValueError("test_size must be between 0 and 1.")
    if len(df) < 4:
        raise ValueError("Dataset must contain at least 4 rows to split.")

    if group_column is not None and group_column in df.columns:
        unique_groups = df[group_column].nunique()
        if unique_groups >= 2:
            n_splits = max(2, min(unique_groups, round(1.0 / test_size)))
            try:
                splitter = StratifiedGroupKFold(
                    n_splits=n_splits,
                    shuffle=True,
                    random_state=random_state,
                )
                train_idx, test_idx = next(
                    splitter.split(
                        df, df[label_column], groups=df[group_column]
                    )
                )
            except ValueError:
                splitter = GroupShuffleSplit(
                    n_splits=1,
                    test_size=test_size,
                    random_state=random_state,
                )
                train_idx, test_idx = next(
                    splitter.split(
                        df, df[label_column], groups=df[group_column]
                    )
                )
            return (
                df.iloc[train_idx].reset_index(drop=True),
                df.iloc[test_idx].reset_index(drop=True),
            )

    class_counts = df[label_column].value_counts()
    can_stratify = (class_counts >= 2).all() and len(df) * test_size >= len(
        class_counts
    )

    train_df, test_df = train_test_split(
        df,
        test_size=test_size,
        random_state=random_state,
        stratify=df[label_column] if can_stratify else None,
    )
    return train_df.reset_index(drop=True), test_df.reset_index(drop=True)


def generate_synthetic_benchmark_dataset(
    samples_per_class: int = 40,
    random_state: int = 42,
) -> pd.DataFrame:
    """
    Generate a clearly labeled synthetic unidirectional benchmark dataset.

    Intended strictly for unit testing and controlled baseline verification.
    Never present this as real-world captured network traffic.
    """
    if samples_per_class < 5:
        raise ValueError("samples_per_class must be at least 5.")

    rng = np.random.default_rng(random_state)
    rows: list[dict[str, Any]] = []

    def _base_row(
        ip_version: int,
        protocol: int,
        src_port: int | None,
        dst_port: int | None,
        packet_count: int,
        total_bytes: int,
        duration: float,
        pkt_mean: float,
        pkt_std: float,
        iat_mean: float | None,
        iat_std: float | None,
        syn: int = 0,
        ack: int = 0,
        fin: int = 0,
        rst: int = 0,
        psh: int = 0,
        urg: int = 0,
        icmp_cnt: int = 0,
        icmp_req: int = 0,
        icmp_rep: int = 0,
        label: str = "benign",
        group_id: str = "g0",
    ) -> dict[str, Any]:
        pkt_rate = packet_count / duration if duration > 0 else None
        byte_rate = total_bytes / duration if duration > 0 else None
        pkt_min = max(40.0, pkt_mean - pkt_std)
        pkt_max = pkt_mean + pkt_std
        iat_min = max(0.0, iat_mean - iat_std) if (iat_mean is not None and iat_std is not None) else None
        iat_max = (iat_mean + iat_std) if (iat_mean is not None and iat_std is not None) else None
        return {
            "ip_version": ip_version,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "packet_count": int(packet_count),
            "total_bytes": int(total_bytes),
            "packet_rate": float(pkt_rate) if pkt_rate is not None else None,
            "byte_rate": float(byte_rate) if byte_rate is not None else None,
            "duration": float(duration),
            "packet_size_mean": float(pkt_mean),
            "packet_size_min": float(pkt_min),
            "packet_size_max": float(pkt_max),
            "packet_size_std": float(pkt_std),
            "iat_mean": float(iat_mean) if iat_mean is not None else None,
            "iat_std": float(iat_std) if iat_std is not None else None,
            "iat_min": float(iat_min) if iat_min is not None else None,
            "iat_max": float(iat_max) if iat_max is not None else None,
            "tcp_syn_count": int(syn),
            "tcp_ack_count": int(ack),
            "tcp_fin_count": int(fin),
            "tcp_rst_count": int(rst),
            "tcp_psh_count": int(psh),
            "tcp_urg_count": int(urg),
            "icmp_packet_count": int(icmp_cnt),
            "icmp_echo_request_count": int(icmp_req),
            "icmp_echo_reply_count": int(icmp_rep),
            "label": label,
            "data_origin": "synthetic_benchmark",
            "group_id": group_id,
        }

    for idx in range(samples_per_class):
        grp = f"session_{idx % 8}"

        # 1. Benign HTTPS/HTTP/DNS unidirectional traffic
        pkt_cnt = int(rng.integers(5, 25))
        pkt_mean = float(rng.uniform(200, 900))
        dur = float(rng.uniform(0.5, 8.0))
        rows.append(
            _base_row(
                ip_version=4,
                protocol=6,
                src_port=int(rng.integers(49152, 65000)),
                dst_port=int(rng.choice([80, 443])),
                packet_count=pkt_cnt,
                total_bytes=int(pkt_cnt * pkt_mean),
                duration=dur,
                pkt_mean=pkt_mean,
                pkt_std=float(rng.uniform(30, 150)),
                iat_mean=dur / max(1, pkt_cnt - 1),
                iat_std=float(rng.uniform(0.02, 0.25)),
                syn=1,
                ack=pkt_cnt - 1,
                fin=1,
                psh=max(1, pkt_cnt // 3),
                label="benign",
                group_id=grp,
            )
        )

        # 2. DDoS / High-rate SYN or UDP flood (unidirectional burst)
        flood_pkts = int(rng.integers(120, 450))
        flood_dur = float(rng.uniform(0.2, 1.5))
        flood_size = float(rng.uniform(54, 96))
        rows.append(
            _base_row(
                ip_version=4,
                protocol=6,
                src_port=int(rng.integers(1024, 65000)),
                dst_port=int(rng.choice([80, 443, 53])),
                packet_count=flood_pkts,
                total_bytes=int(flood_pkts * flood_size),
                duration=flood_dur,
                pkt_mean=flood_size,
                pkt_std=float(rng.uniform(0.0, 4.0)),
                iat_mean=flood_dur / flood_pkts,
                iat_std=float(rng.uniform(0.0001, 0.002)),
                syn=flood_pkts,
                ack=0,
                label="ddos",
                group_id=grp,
            )
        )

        # 3. Port Scan (short unidirectional SYN probes across ports)
        scan_pkts = int(rng.integers(1, 3))
        scan_dur = float(rng.uniform(0.0, 0.05)) if scan_pkts > 1 else 0.0
        rows.append(
            _base_row(
                ip_version=4,
                protocol=6,
                src_port=int(rng.integers(40000, 60000)),
                dst_port=int(rng.integers(20, 1024)),
                packet_count=scan_pkts,
                total_bytes=int(scan_pkts * 60),
                duration=scan_dur,
                pkt_mean=60.0,
                pkt_std=0.0,
                iat_mean=(scan_dur / (scan_pkts - 1)) if scan_pkts > 1 else None,
                iat_std=0.0 if scan_pkts > 1 else None,
                syn=scan_pkts,
                ack=0,
                label="port_scan",
                group_id=grp,
            )
        )

        # 4. Data Exfiltration (large sustained outbound unidirectional byte volume)
        exfil_pkts = int(rng.integers(60, 180))
        exfil_mean = float(rng.uniform(1200, 1480))
        exfil_dur = float(rng.uniform(2.0, 12.0))
        rows.append(
            _base_row(
                ip_version=4,
                protocol=6,
                src_port=int(rng.integers(49152, 65000)),
                dst_port=int(rng.choice([443, 8443, 22])),
                packet_count=exfil_pkts,
                total_bytes=int(exfil_pkts * exfil_mean),
                duration=exfil_dur,
                pkt_mean=exfil_mean,
                pkt_std=float(rng.uniform(10, 80)),
                iat_mean=exfil_dur / max(1, exfil_pkts - 1),
                iat_std=float(rng.uniform(0.005, 0.05)),
                syn=1,
                ack=exfil_pkts - 1,
                psh=exfil_pkts // 2,
                label="data_exfiltration",
                group_id=grp,
            )
        )

    return pd.DataFrame(rows)
