"""Strict, lossy normalization of Zeek/Suricata JSON into ASCENT network observations.

Unsupported vendor event types are skipped rather than guessed into detector input.
Raw vendor records are never stored by this adapter.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.schemas.network import NetworkBatch

_TLS = {
    "SSLv2": "SSLv2",
    "SSLv3": "SSLv3",
    "TLSv1.0": "TLSv1.0",
    "TLSv1.1": "TLSv1.1",
    "TLSv1.2": "TLSv1.2",
    "TLSv1.3": "TLSv1.3",
    "TLSv10": "TLSv1.0",
    "TLSv11": "TLSv1.1",
    "TLSv12": "TLSv1.2",
    "TLSv13": "TLSv1.3",
    "TLS 1.0": "TLSv1.0",
    "TLS 1.1": "TLSv1.1",
    "TLS 1.2": "TLSv1.2",
    "TLS 1.3": "TLSv1.3",
}


def _time(value: Any) -> str:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, UTC).isoformat()
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include timezone")
        return parsed.astimezone(UTC).isoformat()
    raise ValueError("missing timestamp")


def _connection(record: dict[str, Any], source: str) -> dict[str, Any] | None:
    if source == "zeek":
        src, dst = record.get("id.orig_h"), record.get("id.resp_h")
        port = record.get("id.resp_p")
        proto = str(record.get("proto", "tcp")).lower()
        state_raw = str(record.get("conn_state", "S0")).upper()
        if state_raw == "REJ":
            state = "rejected"
        elif state_raw in {"S0", "SH", "OTH"}:
            state = "no_response"
        elif state_raw.startswith("RST"):
            state = "reset"
        else:
            state = "established"
        sent, received = record.get("orig_bytes") or 0, record.get("resp_bytes") or 0
        occurred = record.get("ts")
    else:
        src, dst = record.get("src_ip"), record.get("dest_ip")
        port = record.get("dest_port")
        proto = str(record.get("proto", "TCP")).lower()
        flow = record.get("flow") if isinstance(record.get("flow"), dict) else {}
        state_raw = str(flow.get("state") or "established").lower()
        if state_raw in {"rejected", "blocked"}:
            state = "rejected"
        elif state_raw in {"new", "timeout"}:
            state = "no_response"
        else:
            state = "established"
        sent = flow.get("bytes_toserver") or 0
        received = flow.get("bytes_toclient") or 0
        occurred = record.get("timestamp")

    if not src or not dst or port is None or proto not in {"tcp", "udp"}:
        return None
    port = int(port)
    return {
        "type": "connection",
        "occurred_at": _time(occurred),
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": port,
        "protocol": proto,
        "state": state,
        "bytes_out": max(0, int(sent)),
        "bytes_in": max(0, int(received)),
        "service": str(record.get("service") or record.get("app_proto") or "")[:32] or None,
        # A port number does not prove encryption; TLS records are normalized separately.
        "encrypted": None,
    }


def _tls(record: dict[str, Any], source: str) -> dict[str, Any] | None:
    if source == "zeek":
        version = _TLS.get(str(record.get("version") or ""))
        src, dst = record.get("id.orig_h"), record.get("id.resp_h")
        occurred = record.get("ts")
        server_name = record.get("server_name")
        port = record.get("id.resp_p") or 443
    else:
        tls = record.get("tls") if isinstance(record.get("tls"), dict) else {}
        version = _TLS.get(str(tls.get("version") or ""))
        src, dst = record.get("src_ip"), record.get("dest_ip")
        occurred = record.get("timestamp")
        server_name = tls.get("sni")
        port = record.get("dest_port") or 443
    if not version or not dst:
        return None
    return {
        "type": "tls_connection",
        "occurred_at": _time(occurred),
        "server_ip": dst,
        "server_port": int(port),
        "server_name": server_name,
        "tls_version": version,
        "client_ip": src,
    }


def normalize_vendor_records(source: str, records: list[dict[str, Any]]) -> tuple[list, int]:
    """Return validated NetworkObservation objects and a count of ignored/invalid records."""
    accepted = []
    skipped = 0
    for record in records:
        if not isinstance(record, dict):
            skipped += 1
            continue
        event_type = str(record.get("event_type") or "")
        try:
            candidate = None
            if source == "zeek":
                if "version" in record and "id.resp_h" in record:
                    candidate = _tls(record, source)
                elif "id.orig_h" in record and "id.resp_h" in record:
                    candidate = _connection(record, source)
            elif source == "suricata":
                if event_type == "flow":
                    candidate = _connection(record, source)
                elif event_type == "tls":
                    candidate = _tls(record, source)
            if candidate is None:
                skipped += 1
                continue
            accepted.append(NetworkBatch(observations=[candidate]).observations[0])
        except (ValueError, TypeError, OverflowError):
            skipped += 1
    return accepted, skipped
