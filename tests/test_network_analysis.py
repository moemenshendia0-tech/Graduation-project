import json

from api.network_analysis import build_network_analysis


def _alert(
    *,
    source="Suricata",
    rule_id="SURICATA-1",
    severity="medium",
    src_ip="10.0.0.1",
    dst_ip="203.0.113.5",
    timestamp="2024-11-26T04:00:00Z",
    evidence=None,
):
    return {
        "source_tool": source,
        "rule_id": rule_id,
        "severity": severity,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "timestamp_utc": timestamp,
        "evidence": evidence,
    }


def test_aggregates_real_fields_without_inventing_missing_values():
    alerts = [
        _alert(
            evidence=json.dumps(
                {"protocol": "TCP", "hostname": "203.0.113.5", "signature": "A"}
            )
        ),
        _alert(
            rule_id="SURICATA-2",
            severity="high",
            evidence=json.dumps(
                {"protocol": "TCP", "hostname": "example.test", "signature": "B"}
            ),
        ),
        _alert(
            source="Zeek",
            rule_id="NET-005",
            severity="low",
            dst_ip="",
            evidence="query=wpad.example.test; count=24",
        ),
    ]

    result = build_network_analysis(alerts)

    assert result["scope"]["total_alerts"] == 3
    assert result["scope"]["source_counts"] == {"Suricata": 2, "Zeek": 1}
    assert result["scope"]["source_ip_mapped_alerts"] == 3
    assert result["scope"]["destination_ip_mapped_alerts"] == 2
    assert result["scope"]["protocol_mapped_alerts"] == 2
    assert result["scope"]["named_hostname_alert_count"] == 2
    assert result["scope"]["ip_literal_host_alert_count"] == 1
    assert result["scope"]["missing_hostname_alert_count"] == 0
    assert result["scope"]["tls_sni_alert_count"] == 0
    assert result["scope"]["counting_basis"] == "alert_rows"
    assert result["source_ips"] == [
        {"value": "10.0.0.1", "alert_count": 3, "percent_of_total": 100.0}
    ]
    assert result["destination_ips"] == [
        {"value": "203.0.113.5", "alert_count": 2, "percent_of_total": 66.67}
    ]
    assert result["protocols"] == [
        {
            "value": "TCP",
            "alert_count": 2,
            "percent_of_mapped": 100.0,
            "percent_of_total": 66.67,
        }
    ]
    assert result["hostnames"] == [
        {
            "value": "example.test",
            "source": "Suricata HTTP host field",
            "alert_count": 1,
        },
        {
            "value": "wpad.example.test",
            "source": "Zeek DNS query evidence",
            "alert_count": 1,
        },
    ]
    assert result["pairs"] == [
        {
            "source_ip": "10.0.0.1",
            "destination_ip": "203.0.113.5",
            "alert_count": 2,
        }
    ]
    assert result["top_rules"][0]["alert_count"] == 1
    assert all("Unavailable" not in row.values() for row in result["source_ips"])


def test_structured_dns_query_evidence_is_labeled_without_invention():
    alerts = [
        _alert(source="Zeek", rule_id="NET-005", evidence={"query": "wpad.example.test"}),
        _alert(rule_id="SURICATA-1", evidence=json.dumps({"dns": {"query": "dns.example.test"}})),
    ]

    result = build_network_analysis(alerts)

    assert result["hostnames"] == [
        {"value": "dns.example.test", "source": "DNS query evidence", "alert_count": 1},
        {"value": "wpad.example.test", "source": "DNS query evidence", "alert_count": 1},
    ]
    assert result["scope"]["named_hostname_alert_count"] == 2
    assert result["scope"]["tls_sni_alert_count"] == 0


def test_empty_dataset_returns_empty_lists_and_null_range():
    result = build_network_analysis([])

    assert result["scope"]["total_alerts"] == 0
    assert result["scope"]["timestamp_first"] is None
    assert result["scope"]["timestamp_last"] is None
    assert result["source_ips"] == []
    assert result["destination_ips"] == []
    assert result["protocols"] == []
    assert result["hostnames"] == []
    assert result["pairs"] == []
    assert result["top_rules"] == []


def test_alert_without_network_fields_is_not_represented_as_a_value():
    result = build_network_analysis([_alert(src_ip="", dst_ip="", evidence=None)])

    assert result["source_ips"] == []
    assert result["destination_ips"] == []
    assert result["protocols"] == []
    assert result["hostnames"] == []
    assert result["pairs"] == []
    assert result["scope"]["missing_hostname_alert_count"] == 1


def test_counts_are_rows_not_connections():
    alerts = [
        _alert(evidence=json.dumps({"protocol": "TCP"})),
        _alert(evidence=json.dumps({"protocol": "TCP"})),
    ]

    result = build_network_analysis(alerts)

    assert result["source_ips"][0]["alert_count"] == 2
    assert result["destination_ips"][0]["alert_count"] == 2
    assert result["pairs"][0]["alert_count"] == 2
    assert result["scope"]["counting_basis"] == "alert_rows"