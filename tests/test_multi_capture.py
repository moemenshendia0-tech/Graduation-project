import argparse
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from fastapi.testclient import TestClient

from api.main import app
from scripts import combine_capture_alerts, merge_detection_alerts


CAPTURE_A = {
    "capture_id": "cap-a",
    "capture_name": "Capture A",
    "capture_sha256": "a" * 64,
    "analysis_run_id": "run-a",
    "source_kind": "historical_offline",
    "source_reference": "bundle-a",
    "license_status": "unknown",
}
CAPTURE_B = {
    "capture_id": "cap-b",
    "capture_name": "Capture B",
    "capture_sha256": "b" * 64,
    "analysis_run_id": "run-b",
    "source_kind": "historical_offline",
    "source_reference": "bundle-b",
    "license_status": "unknown",
}


def _alert(rule_id, capture_id, timestamp="2024-11-26T04:49:38+00:00"):
    return {
        "timestamp_utc": timestamp,
        "source_tool": "Suricata",
        "rule_id": rule_id,
        "severity": "low",
        "confidence": "high",
        "title": "Candidate for review",
        "src_ip": "10.0.0.1",
        "dst_ip": "203.0.113.1",
        "dst_port": 443,
        "uid": "",
        "evidence": "{}",
        "capture_id": capture_id,
        "capture_sha256": "a" * 64 if capture_id == "cap-a" else "b" * 64,
        "analysis_run_id": "run-a" if capture_id == "cap-a" else "run-b",
    }


def _payload(tmp_path, *, invalid_captures=False):
    alerts = [
        _alert("RULE-A", "cap-a"),
        _alert("RULE-B1", "cap-b", "2024-11-26T04:50:00+00:00"),
        _alert("RULE-B2", "cap-b", "2024-11-26T04:51:00+00:00"),
        {"source_tool": "Zeek", "rule_id": "UNKNOWN-CAPTURE", "severity": "low"},
    ]
    captures = "not-a-list" if invalid_captures else [CAPTURE_A, CAPTURE_B]
    path = tmp_path / "alerts.json"
    path.write_text(
        json.dumps({"alerts": alerts, "captures": captures}), encoding="utf-8"
    )
    return path


@pytest.fixture
def multi_client(tmp_path, monkeypatch):
    path = _payload(tmp_path)
    monkeypatch.setenv("UNIFIED_ALERTS_PATH", str(path))
    return TestClient(app), path


def test_capture_inventory_reports_counts_without_paths(multi_client, tmp_path):
    client, path = multi_client
    response = client.get("/api/captures")
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 2
    assert payload["unassigned_alert_count"] == 1
    by_id = {item["capture_id"]: item for item in payload["captures"]}
    assert by_id["cap-a"]["stats"]["total_alerts"] == 1
    assert by_id["cap-b"]["stats"]["total_alerts"] == 2
    body = json.dumps(payload)
    assert str(tmp_path) not in body
    assert str(path) not in body


def test_capture_filters_preserve_global_alert_ids(multi_client):
    client, _ = multi_client
    first = client.get("/api/alerts", params={"capture_id": "cap-a"}).json()
    second = client.get("/api/alerts", params={"capture_id": "cap-b"}).json()
    assert [item["alert_id"] for item in first["alerts"]] == ["alert-000001"]
    assert [item["alert_id"] for item in second["alerts"]] == [
        "alert-000002",
        "alert-000003",
    ]
    assert first["alerts"][0]["capture_id"] == "cap-a"


def test_stats_and_network_analysis_use_capture_subset(multi_client):
    client, _ = multi_client
    stats = client.get("/api/stats", params={"capture_id": "cap-b"}).json()
    network = client.get(
        "/api/network-analysis", params={"capture_id": "cap-b"}
    ).json()
    assert stats["stats"]["total_alerts"] == 2
    assert network["network_analysis"]["scope"]["total_alerts"] == 2


def test_alert_detail_is_scoped_to_selected_capture(multi_client):
    client, _ = multi_client
    ok = client.get(
        "/api/alerts/alert-000002", params={"capture_id": "cap-b"}
    )
    denied = client.get(
        "/api/alerts/alert-000002", params={"capture_id": "cap-a"}
    )
    assert ok.status_code == 200
    assert ok.json()["alert"]["capture_id"] == "cap-b"
    assert denied.status_code == 404
    assert denied.json()["error"]["code"] == "alert_not_found"


def test_unknown_capture_returns_not_found(multi_client):
    client, _ = multi_client
    response = client.get("/api/alerts", params={"capture_id": "missing"})
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "capture_not_found"


def test_invalid_capture_metadata_is_sanitized(tmp_path, monkeypatch):
    path = _payload(tmp_path, invalid_captures=True)
    monkeypatch.setenv("UNIFIED_ALERTS_PATH", str(path))
    response = TestClient(app).get("/api/captures")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "alerts_file_invalid"
    assert str(tmp_path) not in response.text


class MultiCaptureDatasetTests(unittest.TestCase):
    def test_merge_annotation_is_additive(self):
        args = argparse.Namespace(
            capture_id="cap-x",
            capture_name=None,
            capture_sha256="c" * 64,
            analysis_run_id="run-x",
            source_kind=None,
            source_reference=None,
            license_status=None,
        )
        capture = merge_detection_alerts.build_capture_metadata(args)
        self.assertIsNotNone(capture)
        alerts = merge_detection_alerts.annotate_alerts(
            [{"rule_id": "RULE-X"}], capture
        )
        self.assertEqual(alerts[0]["capture_id"], "cap-x")
        self.assertEqual(alerts[0]["capture_sha256"], "c" * 64)
        self.assertEqual(alerts[0]["analysis_run_id"], "run-x")
        self.assertEqual(capture["license_status"], "unknown")

    def test_manifest_input_is_accepted_as_a_metadata_object(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "cap.json"
            source.write_text(json.dumps({"alerts": [], "captures": []}), encoding="utf-8")
            manifest = root / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "captures": [
                            {"input": str(source), "capture_id": "cap-m"}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            specs = combine_capture_alerts.load_specs(manifest, [])
            self.assertEqual(specs[0]["path"], source.resolve())
            self.assertEqual(specs[0]["metadata"]["capture_id"], "cap-m")

    def test_combine_preserves_provenance_and_is_deterministic(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            inputs = []
            for capture, rule in ((CAPTURE_A, "RULE-A"), (CAPTURE_B, "RULE-B")):
                source_dir = root / capture["capture_id"]
                source_dir.mkdir()
                source = source_dir / "alerts.json"
                source.write_text(
                    json.dumps(
                        {
                            "alerts": [
                                _alert(
                                    rule,
                                    capture["capture_id"],
                                    "2024-11-26T04:49:38+00:00",
                                )
                            ],
                            "captures": [capture],
                        }
                    ),
                    encoding="utf-8",
                )
                inputs.append(source)

            output = root / "combined"
            result = combine_capture_alerts.combine(
                [{"path": source, "metadata": json.loads(source.read_text())["captures"][0]}
                 for source in inputs],
                output,
            )
            first = json.loads(result.read_text(encoding="utf-8"))
            self.assertEqual(first["alert_count"], 2)
            self.assertEqual(
                [item["capture_id"] for item in first["captures"]],
                ["cap-a", "cap-b"],
            )
            self.assertTrue(all(item["capture_id"] for item in first["alerts"]))
            self.assertNotIn(str(root), result.read_text(encoding="utf-8"))
            manifest = json.loads(
                (output / "combine_manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                manifest["inputs"],
                {
                    capture["capture_id"]: combine_capture_alerts.sha256_file(source)
                    for capture, source in zip((CAPTURE_A, CAPTURE_B), inputs)
                },
            )
            self.assertEqual(
                manifest["output_sha256"],
                combine_capture_alerts.sha256_file(result),
            )

            second_dir = root / "combined-again"
            second_result = combine_capture_alerts.combine(
                [{"path": source, "metadata": json.loads(source.read_text())["captures"][0]}
                 for source in inputs],
                second_dir,
            )
            second = json.loads(second_result.read_text(encoding="utf-8"))
            self.assertEqual(first["alerts"], second["alerts"])
