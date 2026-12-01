class CaptureInfo {
  const CaptureInfo({
    required this.id,
    required this.name,
    required this.synthetic,
    required this.alertCountAvailable,
    required this.alertCount,
    required this.sha256,
    required this.analysisRunId,
    required this.sourceKind,
    required this.licenseStatus,
    required this.timestampFirst,
    required this.timestampLast,
  });

  final String id;
  final String? name;
  final bool synthetic;
  final bool alertCountAvailable;
  final int alertCount;
  final String? sha256;
  final String? analysisRunId;
  final String? sourceKind;
  final String? licenseStatus;
  final String? timestampFirst;
  final String? timestampLast;

  String get displayName {
    final label = name?.trim() ?? '';
    if (label.isNotEmpty) return label;
    if (id == 'default') return 'Current alert dataset';
    return id;
  }

  String get provenanceSummary {
    final digest = sha256;
    final parts = <String>[
      if (sourceKind != null && sourceKind!.isNotEmpty) sourceKind!,
      if (licenseStatus != null && licenseStatus!.isNotEmpty)
        'license: $licenseStatus',
      if (digest != null && digest.isNotEmpty)
        'SHA-256 ${digest.substring(0, digest.length < 12 ? digest.length : 12)}…',
    ];
    return parts.join(' · ');
  }
}

class CaptureInventory {
  const CaptureInventory({
    required this.captures,
    required this.unassignedAlertCount,
  });

  final List<CaptureInfo> captures;
  final int unassignedAlertCount;

  bool get hasMultipleCaptures => captures.length > 1;

  int get totalAlerts => captures.fold<int>(
    0,
    (sum, capture) =>
        sum + (capture.alertCountAvailable ? capture.alertCount : 0),
  );

  factory CaptureInventory.fromJson(Map<String, dynamic> envelope) {
    final raw = envelope['captures'];
    if (raw is! List) {
      throw const FormatException('Invalid capture inventory response');
    }
    return CaptureInventory(
      captures: raw
          .whereType<Map>()
          .map((item) => _captureInfoFromJson(Map<String, dynamic>.from(item)))
          .toList(growable: false),
      unassignedAlertCount: _int(envelope['unassigned_alert_count']),
    );
  }
}

CaptureInfo _captureInfoFromJson(Map<String, dynamic> json) {
  final stats = json['stats'];
  final count = stats is Map ? stats['total_alerts'] : null;
  return CaptureInfo(
    id: _string(json['capture_id'], 'unknown'),
    name: json['capture_name'] == null ? null : _string(json['capture_name']),
    synthetic: json['synthetic'] == true,
    alertCountAvailable: count is num,
    alertCount: _int(count),
    sha256: json['capture_sha256'] == null
        ? null
        : _string(json['capture_sha256']),
    analysisRunId: json['analysis_run_id'] == null
        ? null
        : _string(json['analysis_run_id']),
    sourceKind: json['source_kind'] == null
        ? null
        : _string(json['source_kind']),
    licenseStatus: json['license_status'] == null
        ? null
        : _string(json['license_status']),
    timestampFirst: json['timestamp_first'] == null
        ? null
        : _string(json['timestamp_first']),
    timestampLast: json['timestamp_last'] == null
        ? null
        : _string(json['timestamp_last']),
  );
}

int _int(Object? value) => value is num ? value.toInt() : 0;

String _string(Object? value, [String fallback = '']) =>
    value == null ? fallback : value.toString();
