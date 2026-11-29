"""Network-analysis aggregates computed from unified alert rows."""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from datetime import datetime
from typing import Any

_DNS_QUERY = re.compile(r"(?:^|;\s*)query=([^;]+)")


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _evidence(alert: dict[str, Any]) -> dict[str, Any]:
    raw = alert.get("evidence")
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _dns_query_name(evidence: dict[str, Any], alert: dict[str, Any]) -> tuple[str, str] | None:
    """Read DNS query names from structured evidence or a raw Zeek-style string."""
    for field, source in (("query", "DNS query evidence"), ("dns.query", "DNS query evidence")):
        if field == "dns.query":
            nested = evidence.get("dns")
            value = nested.get("query") if isinstance(nested, dict) else None
        else:
            value = evidence.get(field)
        name = _text(value)
        if name:
            return name, source
    raw = alert.get("evidence")
    if isinstance(raw, str) and _text(alert.get("source_tool")).casefold() == "zeek":
        match = _DNS_QUERY.search(raw)
        if match:
            name = _text(match.group(1))
            if name:
                return name, "Zeek DNS query evidence"
    return None


def _percent(count: int, total: int) -> float:
    return round(count * 100 / total, 2) if total else 0.0


def _timestamp(value: Any) -> datetime | None:
    text = _text(value)
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def build_network_analysis(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    source_counts: Counter[str] = Counter()
    destination_counts: Counter[str] = Counter()
    pair_counts: Counter[tuple[str, str]] = Counter()
    protocol_counts: Counter[str] = Counter()
    hostname_counts: Counter[tuple[str, str]] = Counter()
    rule_counts: Counter[str] = Counter()
    rule_meta: dict[str, tuple[str, str]] = {}
    source_ids: set[str] = set()
    destination_ids: set[str] = set()
    protocol_ids: set[str] = set()
    hostname_ids: set[str] = set()
    ip_literal_ids: set[str] = set()
    tls_sni_ids: set[str] = set()
    timestamps: list[tuple[datetime, str]] = []

    for position, alert in enumerate(alerts, start=1):
        key = _text(alert.get("alert_id")) or f"alert-{position:06d}"
        evidence = _evidence(alert)
        source = _text(alert.get("src_ip"))
        destination = _text(alert.get("dst_ip"))
        protocol = _text(alert.get("protocol")) or _text(evidence.get("protocol"))
        text_timestamp = _text(alert.get("timestamp_utc"))
        parsed_timestamp = _timestamp(text_timestamp)
        if parsed_timestamp is not None:
            timestamps.append((parsed_timestamp, text_timestamp))
        if source:
            source_counts[source] += 1
            source_ids.add(key)
        if destination:
            destination_counts[destination] += 1
            destination_ids.add(key)
        if source and destination:
            pair_counts[(source, destination)] += 1
        if protocol:
            protocol_counts[protocol] += 1
            protocol_ids.add(key)

        names: set[tuple[str, str]] = set()
        hostname = _text(evidence.get("hostname"))
        if hostname:
            if _is_ip(hostname):
                ip_literal_ids.add(key)
            else:
                source_label = (
                    f"{_text(alert.get('source_tool')) or 'Unknown'} HTTP host field"
                )
                names.add((hostname, source_label))
        sni = _text(evidence.get("sni")) or _text(evidence.get("tls_sni"))
        if sni:
            names.add((sni, "TLS SNI evidence"))
            tls_sni_ids.add(key)
        dns_query = _dns_query_name(evidence, alert)
        if dns_query is not None:
            names.add(dns_query)
        if names:
            hostname_ids.add(key)
            for name, origin in names:
                hostname_counts[(name, origin)] += 1

        rule_id = _text(alert.get("rule_id"))
        if rule_id:
            rule_counts[rule_id] += 1
            rule_meta.setdefault(
                rule_id,
                (
                    _text(evidence.get("signature"))
                    or _text(alert.get("rule_name")),
                    _text(alert.get("severity")),
                ),
            )

    total = len(alerts)
    protocol_mapped = len(protocol_ids)
    timed = sorted(timestamps, key=lambda item: item[0])
    source_rows = sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))
    destination_rows = sorted(
        destination_counts.items(), key=lambda item: (-item[1], item[0])
    )
    protocol_rows = sorted(
        protocol_counts.items(), key=lambda item: (-item[1], item[0])
    )
    hostname_rows = sorted(
        hostname_counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1])
    )
    pair_rows = sorted(pair_counts.items(), key=lambda item: (-item[1], item[0]))
    rule_rows = sorted(rule_counts.items(), key=lambda item: (-item[1], item[0]))

    return {
        "scope": {
            "total_alerts": total,
            "source_counts": dict(
                sorted(
                    Counter(
                        _text(alert.get("source_tool")) or "unknown"
                        for alert in alerts
                    ).items()
                )
            ),
            "timestamp_first": timed[0][1] if timed else None,
            "timestamp_last": timed[-1][1] if timed else None,
            "source_ip_mapped_alerts": len(source_ids),
            "destination_ip_mapped_alerts": len(destination_ids),
            "protocol_mapped_alerts": protocol_mapped,
            "named_hostname_alert_count": len(hostname_ids),
            "ip_literal_host_alert_count": len(ip_literal_ids),
            "missing_hostname_alert_count": total
            - len(hostname_ids | ip_literal_ids),
            "tls_sni_alert_count": len(tls_sni_ids),
            "counting_basis": "alert_rows",
        },
        "source_ips": [
            {
                "value": value,
                "alert_count": count,
                "percent_of_total": _percent(count, total),
            }
            for value, count in source_rows
        ],
        "destination_ips": [
            {
                "value": value,
                "alert_count": count,
                "percent_of_total": _percent(count, total),
            }
            for value, count in destination_rows
        ],
        "protocols": [
            {
                "value": value,
                "alert_count": count,
                "percent_of_mapped": _percent(count, protocol_mapped),
                "percent_of_total": _percent(count, total),
            }
            for value, count in protocol_rows
        ],
        "hostnames": [
            {
                "value": value,
                "source": origin,
                "alert_count": count,
            }
            for (value, origin), count in hostname_rows
        ],
        "pairs": [
            {
                "source_ip": source,
                "destination_ip": destination,
                "alert_count": count,
            }
            for (source, destination), count in pair_rows
        ],
        "top_rules": [
            {
                "rule_id": rule_id,
                "rule_name": rule_meta.get(rule_id, ("", ""))[0],
                "severity": rule_meta.get(rule_id, ("", ""))[1],
                "alert_count": count,
            }
            for rule_id, count in rule_rows
        ],
    }