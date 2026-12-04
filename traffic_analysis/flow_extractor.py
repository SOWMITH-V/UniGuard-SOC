
import hashlib
import math
from pathlib import Path
from typing import Iterable

from scapy.all import (
    DNS,
    DNSQR,
    IP,
    IPv6,
    Raw,
    TCP,
    UDP,
    ICMP,
    PcapReader,
)
from scapy.layers.inet6 import IPv6ExtHdrFragment


DEFAULT_INACTIVITY_TIMEOUT = 60.0

TCP_FLAG_BITS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
}

TLS_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

GREASE_VALUES = frozenset(
    {
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    }
)


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) for a domain label."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _parse_tls_client_hello(payload: bytes) -> dict | None:
    """
    Parse observable TLS ClientHello metadata (version, SNI, JA3) without decryption.

    Returns None if payload is not a valid/complete TLS ClientHello.
    """
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        client_version = int.from_bytes(payload[9:11], "big")
        pos = 11 + 32  # skip version + 32-byte random
        if pos >= len(payload):
            return None
        session_id_len = payload[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(payload):
            return None
        cipher_len = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2
        if pos + cipher_len > len(payload):
            return None
        ciphers = [
            int.from_bytes(payload[i : i + 2], "big")
            for i in range(pos, pos + cipher_len, 2)
        ]
        ciphers = [c for c in ciphers if c not in GREASE_VALUES]
        pos += cipher_len
        if pos >= len(payload):
            return None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return None
        ext_total_len = int.from_bytes(payload[pos : pos + 2], "big")
        pos += 2
        ext_end = min(len(payload), pos + ext_total_len)

        extensions: list[int] = []
        curves: list[int] = []
        ec_formats: list[int] = []
        sni_host: str | None = None
        supported_tls_ver = client_version

        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(payload[pos : pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2 : pos + 4], "big")
            pos += 4
            ext_data = payload[pos : min(ext_end, pos + ext_len)]
            pos += ext_len

            if ext_type not in GREASE_VALUES:
                extensions.append(ext_type)

            if ext_type == 0x0000 and len(ext_data) >= 5:
                name_len = int.from_bytes(ext_data[3:5], "big")
                if 5 + name_len <= len(ext_data):
                    sni_host = ext_data[5 : 5 + name_len].decode(
                        "ascii", errors="ignore"
                    )
            elif ext_type == 0x000A and len(ext_data) >= 2:
                list_len = int.from_bytes(ext_data[0:2], "big")
                for i in range(2, min(len(ext_data), 2 + list_len), 2):
                    val = int.from_bytes(ext_data[i : i + 2], "big")
                    if val not in GREASE_VALUES:
                        curves.append(val)
            elif ext_type == 0x000B and len(ext_data) >= 1:
                fmt_len = ext_data[0]
                ec_formats.extend(ext_data[1 : 1 + fmt_len])
            elif ext_type == 0x002B and len(ext_data) >= 3:
                v_len = ext_data[0]
                versions = [
                    int.from_bytes(ext_data[i : i + 2], "big")
                    for i in range(1, min(len(ext_data), 1 + v_len), 2)
                    if int.from_bytes(ext_data[i : i + 2], "big") not in GREASE_VALUES
                ]
                if versions:
                    supported_tls_ver = max(versions)

        ja3_str = ",".join(
            [
                str(client_version),
                "-".join(str(c) for c in ciphers),
                "-".join(str(e) for e in extensions),
                "-".join(str(c) for c in curves),
                "-".join(str(f) for f in ec_formats),
            ]
        )
        ja3_hash = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        return {
            "tls_version": TLS_VERSION_NAMES.get(
                supported_tls_ver, f"0x{supported_tls_ver:04x}"
            ),
            "tls_sni": sni_host,
            "tls_ja3": ja3_hash,
        }
    except Exception:
        return None


def _get_icmpv6_details(packet):
    """Find decoded ICMPv6 metadata when available."""

    for layer_class in packet.layers():
        layer_name = layer_class.__name__

        if not layer_name.startswith("ICMPv6"):
            continue

        layer = packet[layer_class]

        if hasattr(layer, "type") and hasattr(layer, "code"):
            return int(layer.type), int(layer.code)

    return None, None


def _get_packet_details(packet):
    """Extract one-way network metadata from a packet."""

    if IP in packet:
        network = packet[IP]

        # Skip all IPv4 fragments in this implementation.
        if network.frag != 0 or int(network.flags) & 0x01:
            return None, "fragment"

        version = 4
        source_ip = network.src
        destination_ip = network.dst
        protocol = int(network.proto)
        network_bytes = len(network)

    elif IPv6 in packet:
        network = packet[IPv6]

        # Skip IPv6 fragmented packets.
        if IPv6ExtHdrFragment in packet:
            return None, "fragment"

        version = 6
        source_ip = network.src
        destination_ip = network.dst
        protocol = int(network.nh)
        network_bytes = len(network)

    else:
        return None, "non_ip"

    source_port = None
    destination_port = None
    tcp_flags = None
    icmp_type = None
    icmp_code = None

    if TCP in packet:
        transport = packet[TCP]
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
        tcp_flags = str(transport.flags)
        protocol = 6

    elif UDP in packet:
        transport = packet[UDP]
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
        protocol = 17

    elif ICMP in packet:
        transport = packet[ICMP]
        icmp_type = int(transport.type)
        icmp_code = int(transport.code)
        protocol = 1

    elif version == 6:
        icmp_type, icmp_code = _get_icmpv6_details(packet)

        if icmp_type is not None:
            protocol = 58

    timestamp = float(packet.time)

    if not math.isfinite(timestamp):
        raise ValueError("Packet timestamp must be finite.")

    dns_qname = None
    if DNS in packet and packet[DNS].qd is not None and DNSQR in packet:
        try:
            raw_qname = packet[DNSQR].qname
            if isinstance(raw_qname, bytes):
                dns_qname = raw_qname.decode("utf-8", errors="ignore").rstrip(".")
            else:
                dns_qname = str(raw_qname).rstrip(".")
        except Exception:
            dns_qname = None

    tls_meta = None
    if TCP in packet and Raw in packet:
        tls_meta = _parse_tls_client_hello(bytes(packet[Raw].load))

    details = {
        "version": version,
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "src_port": source_port,
        "dst_port": destination_port,
        "protocol": protocol,
        "timestamp": timestamp,
        "bytes": network_bytes,
        "tcp_flags": tcp_flags,
        "tcp_flag_value": (
            int(packet[TCP].flags) if TCP in packet else None
        ),
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
        "dns_qname": dns_qname,
        "tls_meta": tls_meta,
    }

    return details, None


def _make_flow_key(details):
    """Create an ordered, direction-specific flow key."""

    return (
        details["src_ip"],
        details["dst_ip"],
        details["src_port"],
        details["dst_port"],
        details["protocol"],
    )


def _new_flow(details):
    """Create an internal flow record."""

    flow = {
        "version": details["version"],
        "src_ip": details["src_ip"],
        "dst_ip": details["dst_ip"],
        "src_port": details["src_port"],
        "dst_port": details["dst_port"],
        "protocol": details["protocol"],

        "packet_count": 0,
        "total_bytes": 0,

        "first_seen": details["timestamp"],
        "last_seen": details["timestamp"],

        "tcp_flags": [],
        "tcp_flag_counts": {},

        "tcp_fin_count": 0,
        "tcp_syn_count": 0,
        "tcp_rst_count": 0,
        "tcp_psh_count": 0,
        "tcp_ack_count": 0,
        "tcp_urg_count": 0,

        "icmp_types": [],
        "icmp_codes": [],

        "icmp_packet_count": 0,
        "icmp_echo_request_count": 0,
        "icmp_echo_reply_count": 0,

        "out_of_order_timestamp_count": 0,

        "dns_queries": [],
        "dns_query_count": 0,
        "dns_max_domain_length": 0,
        "dns_max_subdomain_depth": 0,
        "dns_max_entropy": 0.0,

        "tls_versions": [],
        "tls_sni": [],
        "tls_ja3_hashes": [],

        "_packet_size_count": 0,
        "_packet_size_mean": 0.0,
        "_packet_size_m2": 0.0,
        "_packet_size_min": None,
        "_packet_size_max": None,

        "_iat_count": 0,
        "_iat_mean": 0.0,
        "_iat_m2": 0.0,
        "_iat_min": None,
        "_iat_max": None,

        "_previous_timestamp": None,
    }

    return flow


def _update_running_statistics(flow, prefix, value):
    """Update count, mean, variance, minimum and maximum."""

    count_key = f"_{prefix}_count"
    mean_key = f"_{prefix}_mean"
    m2_key = f"_{prefix}_m2"
    min_key = f"_{prefix}_min"
    max_key = f"_{prefix}_max"

    count = flow[count_key] + 1
    old_mean = flow[mean_key]

    delta = value - old_mean
    new_mean = old_mean + delta / count
    delta_after = value - new_mean

    flow[count_key] = count
    flow[mean_key] = new_mean
    flow[m2_key] += delta * delta_after

    if flow[min_key] is None or value < flow[min_key]:
        flow[min_key] = value

    if flow[max_key] is None or value > flow[max_key]:
        flow[max_key] = value


def _update_flow(flow, details):
    """Add one packet to an existing directional flow."""

    timestamp = details["timestamp"]

    flow["packet_count"] += 1
    flow["total_bytes"] += details["bytes"]

    flow["first_seen"] = min(flow["first_seen"], timestamp)
    flow["last_seen"] = max(flow["last_seen"], timestamp)

    # Packet-size statistics.
    _update_running_statistics(
        flow,
        "packet_size",
        details["bytes"],
    )

    # Inter-arrival-time statistics.
    previous_timestamp = flow["_previous_timestamp"]

    if previous_timestamp is not None:
        interval = timestamp - previous_timestamp

        if interval >= 0:
            _update_running_statistics(flow, "iat", interval)
        else:
            flow["out_of_order_timestamp_count"] += 1

    flow["_previous_timestamp"] = timestamp

    # Preserve the existing combined TCP flag information.
    flag = details["tcp_flags"]

    if flag is not None:
        if flag not in flow["tcp_flags"]:
            flow["tcp_flags"].append(flag)

        counts = flow["tcp_flag_counts"]
        counts[flag] = counts.get(flag, 0) + 1

        # Count individual TCP flag bits.
        flag_value = details["tcp_flag_value"]

        for name, bit in TCP_FLAG_BITS.items():
            if flag_value & bit:
                flow[f"tcp_{name.lower()}_count"] += 1

    # ICMP metadata and counters.
    if details["icmp_type"] is not None:
        icmp_type = details["icmp_type"]
        icmp_code = details["icmp_code"]

        flow["icmp_types"].append(icmp_type)
        flow["icmp_codes"].append(icmp_code)
        flow["icmp_packet_count"] += 1

        if (
            details["version"] == 4 and icmp_type == 8
        ) or (
            details["version"] == 6 and icmp_type == 128
        ):
            flow["icmp_echo_request_count"] += 1

        if (
            details["version"] == 4 and icmp_type == 0
        ) or (
            details["version"] == 6 and icmp_type == 129
        ):
            flow["icmp_echo_reply_count"] += 1

    # Observable DNS metadata (kept separate from ML features).
    qname = details.get("dns_qname")
    if qname:
        flow["dns_query_count"] += 1
        if qname not in flow["dns_queries"] and len(flow["dns_queries"]) < 50:
            flow["dns_queries"].append(qname)
        flow["dns_max_domain_length"] = max(
            flow["dns_max_domain_length"], len(qname)
        )
        labels = [lbl for lbl in qname.split(".") if lbl]
        flow["dns_max_subdomain_depth"] = max(
            flow["dns_max_subdomain_depth"], len(labels)
        )
        if labels:
            longest_sub = max(labels[:-1], key=len) if len(labels) > 1 else labels[0]
            ent = round(_shannon_entropy(longest_sub), 4)
            flow["dns_max_entropy"] = max(flow["dns_max_entropy"], ent)

    # Observable TLS ClientHello metadata (no decryption).
    tls_meta = details.get("tls_meta")
    if tls_meta:
        ver = tls_meta.get("tls_version")
        sni = tls_meta.get("tls_sni")
        ja3 = tls_meta.get("tls_ja3")
        if ver and ver not in flow["tls_versions"]:
            flow["tls_versions"].append(ver)
        if sni and sni not in flow["tls_sni"] and len(flow["tls_sni"]) < 20:
            flow["tls_sni"].append(sni)
        if ja3 and ja3 not in flow["tls_ja3_hashes"] and len(flow["tls_ja3_hashes"]) < 20:
            flow["tls_ja3_hashes"].append(ja3)


def _finalize_flow(flow, flow_number):
    """Calculate final flow and statistical features."""

    duration = max(0.0, flow["last_seen"] - flow["first_seen"])

    if duration > 0:
        packet_rate = flow["packet_count"] / duration
        byte_rate = flow["total_bytes"] / duration
    else:
        packet_rate = None
        byte_rate = None

    result = dict(flow)

    result["flow_id"] = f"flow_{flow_number:06d}"
    result["duration"] = duration
    result["packet_rate"] = packet_rate
    result["byte_rate"] = byte_rate

    # Packet-size statistics.
    size_count = flow["_packet_size_count"]

    result["packet_size_mean"] = flow["_packet_size_mean"]
    result["packet_size_min"] = flow["_packet_size_min"]
    result["packet_size_max"] = flow["_packet_size_max"]

    result["packet_size_std"] = (
        math.sqrt(max(0.0, flow["_packet_size_m2"] / size_count))
        if size_count > 0 else None
    )

    # Inter-arrival-time statistics.
    iat_count = flow["_iat_count"]

    result["iat_mean"] = (
        flow["_iat_mean"] if iat_count > 0 else None
    )
    result["iat_min"] = flow["_iat_min"]
    result["iat_max"] = flow["_iat_max"]

    result["iat_std"] = (
        math.sqrt(max(0.0, flow["_iat_m2"] / iat_count))
        if iat_count > 0 else None
    )

    # Remove internal calculation fields.
    for key in list(result):
        if key.startswith("_"):
            del result[key]

    return result


def extract_flows_from_packets(
    packets: Iterable,
    inactivity_timeout: float = DEFAULT_INACTIVITY_TIMEOUT,
):
    """
    Extract unidirectional flows from Scapy packets.

    Reverse-direction packets are never automatically merged.
    A new flow starts when its previous matching flow exceeds
    the configured inactivity timeout.
    """

    if (
        not math.isfinite(inactivity_timeout)
        or inactivity_timeout < 0
    ):
        raise ValueError(
            "Inactivity timeout must be a finite non-negative number."
        )

    active_flows = {}
    completed_flows = []

    stats = {
        "total_packets": 0,
        "processed_packets": 0,
        "skipped_non_ip": 0,
        "skipped_fragments": 0,
        "skipped_malformed": 0,
    }

    for packet in packets:
        stats["total_packets"] += 1

        try:
            details, skip_reason = _get_packet_details(packet)
        except ValueError:
            raise
        except Exception:
            stats["skipped_malformed"] += 1
            continue

        if skip_reason == "non_ip":
            stats["skipped_non_ip"] += 1
            continue

        if skip_reason == "fragment":
            stats["skipped_fragments"] += 1
            continue

        key = _make_flow_key(details)
        timestamp = details["timestamp"]

        current_flow = active_flows.get(key)

        if current_flow is not None:
            idle_time = timestamp - current_flow["last_seen"]

            if idle_time > inactivity_timeout:
                completed_flows.append(current_flow)
                del active_flows[key]
                current_flow = None

        if current_flow is None:
            current_flow = _new_flow(details)
            active_flows[key] = current_flow

        _update_flow(current_flow, details)
        stats["processed_packets"] += 1

    completed_flows.extend(active_flows.values())

    # Stable ordering by first observed timestamp.
    completed_flows.sort(key=lambda flow: flow["first_seen"])

    final_flows = [
        _finalize_flow(flow, index)
        for index, flow in enumerate(completed_flows, start=1)
    ]

    stats["total_flows"] = len(final_flows)

    return {
        "flows": final_flows,
        "statistics": stats,
        "inactivity_timeout": inactivity_timeout,
    }


def extract_flows_from_pcap(
    pcap_path,
    inactivity_timeout: float = DEFAULT_INACTIVITY_TIMEOUT,
):
    """Read a PCAP file and extract its unidirectional flows."""

    path = Path(pcap_path)

    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    with PcapReader(str(path)) as reader:
        return extract_flows_from_packets(
            reader,
            inactivity_timeout=inactivity_timeout,
        )


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(
        description="Extract unidirectional flows from a PCAP file."
    )

    parser.add_argument("pcap", help="Path to the PCAP file")

    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_INACTIVITY_TIMEOUT,
        help="Inactivity timeout in seconds (default: 60)",
    )

    args = parser.parse_args()

    result = extract_flows_from_pcap(
        args.pcap,
        inactivity_timeout=args.timeout,
    )

    print(json.dumps(result, indent=4))
