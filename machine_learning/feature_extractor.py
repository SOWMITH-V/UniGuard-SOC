
import math


# Keep this order consistent for training and prediction.
FEATURE_CONTRACT_VERSION = "1.0.0-unidirectional-26"

FEATURE_COLUMNS = (
    "ip_version",
    "protocol",
    "src_port",
    "dst_port",
    "packet_count",
    "total_bytes",
    "packet_rate",
    "byte_rate",
    "duration",
    "packet_size_mean",
    "packet_size_min",
    "packet_size_max",
    "packet_size_std",
    "iat_mean",
    "iat_std",
    "iat_min",
    "iat_max",
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_fin_count",
    "tcp_rst_count",
    "tcp_psh_count",
    "tcp_urg_count",
    "icmp_packet_count",
    "icmp_echo_request_count",
    "icmp_echo_reply_count",
)

# These counters are zero when their protocol is not present.
COUNTER_COLUMNS = (
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_fin_count",
    "tcp_rst_count",
    "tcp_psh_count",
    "tcp_urg_count",
    "icmp_packet_count",
    "icmp_echo_request_count",
    "icmp_echo_reply_count",
)


def _validate_numeric(value, field_name):
    """Validate a numeric feature while preserving missing values."""
    if value is None:
        return None

    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be numeric, not boolean.")

    if not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be an integer, float, or None.")

    if not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite.")

    return value


def extract_features(flow):
    """
    Convert one directional flow into an ML feature dictionary.

    IP addresses, flow IDs, timestamps, packet lists, and labels
    are intentionally excluded.
    """
    if not isinstance(flow, dict):
        raise TypeError("flow must be a dictionary.")

    features = {}

    # The flow extractor uses 'version'; the ML schema uses 'ip_version'.
    features["ip_version"] = _validate_numeric(
        flow.get("version"), "ip_version"
    )

    for column in FEATURE_COLUMNS:
        if column == "ip_version":
            continue

        value = flow.get(column)

        if column in COUNTER_COLUMNS and value is None:
            value = 0

        features[column] = _validate_numeric(value, column)

    return features


def extract_feature_rows(flows):
    """Convert a collection of directional flows into feature rows."""
    if not isinstance(flows, (list, tuple)):
        raise TypeError("flows must be a list or tuple.")

    return [extract_features(flow) for flow in flows]
