"""Incremental and passive streaming traffic processor (Mode B)."""

from __future__ import annotations

import json
import queue
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from scapy.all import PcapReader

from traffic_analysis.flow_extractor import (
    DEFAULT_INACTIVITY_TIMEOUT,
    _finalize_flow,
    _get_packet_details,
    _make_flow_key,
    _new_flow,
    _update_flow,
)


class StreamEventBus:
    """Thread-safe pub/sub queue for Server-Sent Events (SSE) dashboard updates."""

    def __init__(self, max_history: int = 50) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._history: deque[dict[str, Any]] = deque(maxlen=max_history)

    def publish(self, event_type: str, data: dict[str, Any]) -> None:
        event = {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        with self._lock:
            self._history.append(event)
            for sub in list(self._subscribers):
                try:
                    sub.put_nowait(event)
                except queue.Full:
                    pass

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def recent_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)


class IncrementalFlowAggregator:
    """
    Incrementally aggregate unidirectional flows packet-by-packet.

    Preserves the exact 5-tuple (src_ip, dst_ip, src_port, dst_port, protocol)
    without merging forward and reverse directions.
    """

    def __init__(
        self,
        inactivity_timeout: float = DEFAULT_INACTIVITY_TIMEOUT,
    ) -> None:
        if inactivity_timeout < 0:
            raise ValueError("inactivity_timeout must be non-negative.")
        self.inactivity_timeout = float(inactivity_timeout)
        self._active_flows: dict[tuple, dict[str, Any]] = {}
        self._flow_counter = 0
        self.stats: dict[str, int] = {
            "total_packets": 0,
            "processed_packets": 0,
            "skipped_non_ip": 0,
            "skipped_fragments": 0,
            "skipped_malformed": 0,
            "flushed_flows": 0,
        }

    @property
    def active_flow_count(self) -> int:
        return len(self._active_flows)

    def ingest_packet(self, packet: Any) -> list[dict[str, Any]]:
        """Process a single packet and return any flows expired by inactivity timeout."""
        self.stats["total_packets"] += 1
        expired_finalized: list[dict[str, Any]] = []

        try:
            details, skip_reason = _get_packet_details(packet)
        except Exception:
            self.stats["skipped_malformed"] += 1
            return expired_finalized

        if skip_reason == "non_ip":
            self.stats["skipped_non_ip"] += 1
            return expired_finalized
        if skip_reason == "fragment":
            self.stats["skipped_fragments"] += 1
            return expired_finalized

        key = _make_flow_key(details)
        timestamp = details["timestamp"]
        current = self._active_flows.get(key)

        if current is not None and (timestamp - current["last_seen"]) > self.inactivity_timeout:
            self._flow_counter += 1
            expired_finalized.append(_finalize_flow(current, self._flow_counter))
            self.stats["flushed_flows"] += 1
            del self._active_flows[key]
            current = None

        if current is None:
            current = _new_flow(details)
            self._active_flows[key] = current

        _update_flow(current, details)
        self.stats["processed_packets"] += 1
        return expired_finalized

    def flush_expired(self, reference_timestamp: float) -> list[dict[str, Any]]:
        """Finalize and remove any active flows idle past inactivity_timeout."""
        flushed: list[dict[str, Any]] = []
        for key in list(self._active_flows):
            flow = self._active_flows[key]
            if (reference_timestamp - flow["last_seen"]) > self.inactivity_timeout:
                self._flow_counter += 1
                flushed.append(_finalize_flow(flow, self._flow_counter))
                self.stats["flushed_flows"] += 1
                del self._active_flows[key]
        return flushed

    def flush_all(self) -> list[dict[str, Any]]:
        """Finalize and return all remaining active flows."""
        remaining = sorted(
            self._active_flows.values(),
            key=lambda f: f["first_seen"],
        )
        self._active_flows.clear()
        finalized: list[dict[str, Any]] = []
        for flow in remaining:
            self._flow_counter += 1
            finalized.append(_finalize_flow(flow, self._flow_counter))
            self.stats["flushed_flows"] += 1
        return finalized


class StreamManager:
    """
    Manages passive incremental traffic streams (PCAP feed replay or live interface).

    Passive-only: never injects packets, scans, or sends active blocking commands.
    """

    def __init__(self, event_bus: StreamEventBus) -> None:
        self.event_bus = event_bus
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sniffer: Any = None
        self._state: dict[str, Any] = {
            "running": False,
            "mode": None,
            "source": None,
            "stream_uid": None,
            "started_at": None,
            "stopped_at": None,
            "error": None,
            "stats": {
                "total_packets": 0,
                "processed_packets": 0,
                "flushed_flows": 0,
                "active_flows": 0,
                "suspicious_flows": 0,
            },
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._state))

    def start_pcap_stream(
        self,
        pcap_path: str | Path,
        on_flow_batch: Callable[[list[dict[str, Any]], dict[str, int]], int],
        inactivity_timeout: float = DEFAULT_INACTIVITY_TIMEOUT,
        batch_size: int = 25,
        packet_delay_seconds: float = 0.0,
    ) -> dict[str, Any]:
        """Start incremental passive stream processing from a PCAP/PCAPNG file."""
        path = Path(pcap_path)
        if not path.is_file():
            raise FileNotFoundError(f"Stream PCAP source not found: {path}")

        with self._lock:
            if self._state["running"]:
                raise RuntimeError("A stream session is already running.")
            self._stop_event.clear()
            stream_uid = f"strm_{uuid.uuid4().hex[:12]}"
            self._state.update(
                {
                    "running": True,
                    "mode": "pcap_incremental_stream",
                    "source": path.name,
                    "stream_uid": stream_uid,
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "stopped_at": None,
                    "error": None,
                    "stats": {
                        "total_packets": 0,
                        "processed_packets": 0,
                        "flushed_flows": 0,
                        "active_flows": 0,
                        "suspicious_flows": 0,
                    },
                }
            )

        def _worker() -> None:
            agg = IncrementalFlowAggregator(inactivity_timeout=inactivity_timeout)
            pending_flows: list[dict[str, Any]] = []
            try:
                with PcapReader(str(path)) as reader:
                    for pkt in reader:
                        if self._stop_event.is_set():
                            break
                        expired = agg.ingest_packet(pkt)
                        if expired:
                            pending_flows.extend(expired)
                        if len(pending_flows) >= batch_size:
                            susp = on_flow_batch(pending_flows, dict(agg.stats))
                            pending_flows.clear()
                            with self._lock:
                                self._state["stats"]["suspicious_flows"] += susp
                        with self._lock:
                            self._state["stats"].update(
                                {
                                    "total_packets": agg.stats["total_packets"],
                                    "processed_packets": agg.stats["processed_packets"],
                                    "flushed_flows": agg.stats["flushed_flows"],
                                    "active_flows": agg.active_flow_count,
                                }
                            )
                        if packet_delay_seconds > 0:
                            time.sleep(packet_delay_seconds)

                remaining = agg.flush_all()
                pending_flows.extend(remaining)
                if pending_flows:
                    susp = on_flow_batch(pending_flows, dict(agg.stats))
                    with self._lock:
                        self._state["stats"]["suspicious_flows"] += susp
                with self._lock:
                    self._state["stats"].update(
                        {
                            "total_packets": agg.stats["total_packets"],
                            "processed_packets": agg.stats["processed_packets"],
                            "flushed_flows": agg.stats["flushed_flows"],
                            "active_flows": 0,
                        }
                    )
                self.event_bus.publish("stream_completed", self.status())
            except Exception as exc:
                with self._lock:
                    self._state["error"] = str(exc)
                self.event_bus.publish("stream_error", {"error": str(exc)})
            finally:
                with self._lock:
                    self._state["running"] = False
                    self._state["stopped_at"] = datetime.now(timezone.utc).isoformat()

        self._thread = threading.Thread(target=_worker, daemon=True)
        self._thread.start()
        self.event_bus.publish("stream_started", self.status())
        return self.status()

    def start_live_capture(
        self,
        interface: str | None,
        on_flow_batch: Callable[[list[dict[str, Any]], dict[str, int]], int],
        inactivity_timeout: float = DEFAULT_INACTIVITY_TIMEOUT,
    ) -> dict[str, Any]:
        """
        Start passive live interface sniffing via Scapy AsyncSniffer (requires Npcap on Windows).
        """
        try:
            from scapy.all import AsyncSniffer
        except ImportError as exc:
            raise RuntimeError(f"Scapy AsyncSniffer unavailable: {exc}") from exc

        with self._lock:
            if self._state["running"]:
                raise RuntimeError("A stream session is already running.")
            self._stop_event.clear()
            agg = IncrementalFlowAggregator(inactivity_timeout=inactivity_timeout)

            def _handle_packet(pkt: Any) -> None:
                expired = agg.ingest_packet(pkt)
                if expired:
                    susp = on_flow_batch(expired, dict(agg.stats))
                    with self._lock:
                        self._state["stats"]["suspicious_flows"] += susp
                with self._lock:
                    self._state["stats"].update(
                        {
                            "total_packets": agg.stats["total_packets"],
                            "processed_packets": agg.stats["processed_packets"],
                            "flushed_flows": agg.stats["flushed_flows"],
                            "active_flows": agg.active_flow_count,
                        }
                    )

            try:
                sniffer_kwargs: dict[str, Any] = {
                    "prn": _handle_packet,
                    "store": False,
                    "filter": "ip or ip6",
                }
                if interface:
                    sniffer_kwargs["iface"] = interface
                sniffer = AsyncSniffer(**sniffer_kwargs)
                sniffer.start()
            except Exception as exc:
                raise RuntimeError(
                    f"Live passive capture failed to start (verify Npcap & permissions): {exc}"
                ) from exc

            self._sniffer = (sniffer, agg, on_flow_batch)
            self._state.update(
                {
                    "running": True,
                    "mode": "live_passive_interface",
                    "source": interface or "default_interface",
                    "stream_uid": f"strm_{uuid.uuid4().hex[:12]}",
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "stopped_at": None,
                    "error": None,
                }
            )
        self.event_bus.publish("stream_started", self.status())
        return self.status()

    def stop(self) -> dict[str, Any]:
        """Safely stop any active stream and flush remaining flows."""
        self._stop_event.set()
        sniffer_bundle = None
        with self._lock:
            sniffer_bundle = self._sniffer
            self._sniffer = None

        if sniffer_bundle is not None:
            sniffer, agg, on_flow_batch = sniffer_bundle
            try:
                sniffer.stop()
            except Exception:
                pass
            remaining = agg.flush_all()
            if remaining:
                susp = on_flow_batch(remaining, dict(agg.stats))
                with self._lock:
                    self._state["stats"]["suspicious_flows"] += susp
            with self._lock:
                self._state["running"] = False
                self._state["stopped_at"] = datetime.now(timezone.utc).isoformat()
                self._state["stats"]["active_flows"] = 0
                self._state["stats"]["flushed_flows"] = agg.stats["flushed_flows"]

        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)

        self.event_bus.publish("stream_stopped", self.status())
        return self.status()
