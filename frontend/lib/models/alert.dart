import 'dart:convert';

class Alert {
  const Alert({
    required this.alertId,
    required this.timestampUtc,
    required this.ruleId,
    required this.ruleName,
    required this.severity,
    required this.confidence,
    required this.title,
    required this.srcIp,
    required this.srcPort,
    required this.dstIp,
    required this.dstPort,
    required this.protocol,
    required this.category,
    required this.hostname,
    required this.url,
    required this.uid,
    required this.correlation,
    required this.relatedRuleId,
    required this.relatedFuid,
    required this.relatedUid,
    required this.evidence,
    required this.sourceTool,
    required this.alertOrigin,
    required this.detectionEngine,
    required this.evidenceRefs,
    required this.relatedEvents,
    this.captureId = '',
    this.captureSha256 = '',
    this.analysisRunId = '',
    this.sourceFields = const {},
    this.flowId = '',
    this.signatureId = '',
  });

  final String alertId, timestampUtc, ruleId, ruleName, severity, confidence;
  final String title, srcIp, dstIp, protocol, category, hostname, url;
  final Object? srcPort, dstPort;
  final String uid, correlation, relatedRuleId, relatedFuid, relatedUid;
  // Source-native identifiers, read from top-level JSON or parsed evidence.
  final String flowId, signatureId;
  // Evidence stays a string; structured values are read only when valid JSON.
  final String evidence, sourceTool, alertOrigin, detectionEngine;
  final String captureId, captureSha256, analysisRunId;
  final List<String> evidenceRefs;
  final List<Map<String, dynamic>> relatedEvents;
  // Structured source event fields when evidence is a JSON object.
  final Map<String, dynamic> sourceFields;

  factory Alert.fromJson(Map<String, dynamic> json) {
    final evidence = _string(json['evidence']);
    final fields = _parseEvidenceFields(evidence);
    Object? field(String name, [String? evidenceName]) =>
        json[name] ?? fields[evidenceName ?? name];
    return Alert(
      alertId: _string(json['alert_id'], 'unknown'),
      timestampUtc: _string(json['timestamp_utc']),
      ruleId: _string(json['rule_id'], 'unknown'),
      ruleName: _firstNonEmpty([
        json['rule_name'],
        fields['rule_name'],
        fields['signature'],
      ]),
      severity: _string(json['severity'], 'unknown'),
      confidence: _string(json['confidence'], 'unknown'),
      title: _string(json['title'], 'Untitled alert'),
      srcIp: _string(json['src_ip']),
      srcPort: field('src_port'),
      dstIp: _string(json['dst_ip']),
      dstPort: field('dst_port'),
      protocol: _string(field('protocol')),
      category: _string(field('category')),
      hostname: _string(field('hostname')),
      url: _string(field('url', 'http_url')),
      uid: _string(json['uid']),
      correlation: _string(json['correlation']),
      relatedRuleId: _string(json['related_rule_id']),
      relatedFuid: _string(json['related_fuid']),
      relatedUid: _string(json['related_uid']),
      flowId: _firstNonEmpty([json['flow_id'], fields['flow_id']]),
      signatureId: _firstNonEmpty([
        json['signature_id'],
        fields['signature_id'],
      ]),
      evidence: evidence,
      sourceTool: _string(json['source_tool'], 'unknown'),
      alertOrigin: _string(json['alert_origin']),
      detectionEngine: _string(json['detection_engine']),
      evidenceRefs: _stringList(json['evidence_refs']),
      relatedEvents: _eventList(json['related_events']),
      captureId: _string(json['capture_id']),
      captureSha256: _string(json['capture_sha256']),
      analysisRunId: _string(json['analysis_run_id']),
      sourceFields: fields,
    );
  }

  String sourceField(String name) {
    final value = sourceFields[name];
    return value == null ? '' : value.toString();
  }

  bool get hasSourceFields => sourceFields.isNotEmpty;

  bool get isSuricata => sourceTool.toLowerCase() == 'suricata';
  bool get isZeek => sourceTool.toLowerCase() == 'zeek';

  /// Suricata flow_id is source-native and is never a Zeek connection UID.
  String get suricataFlowId => isSuricata ? flowId : '';
  String get zeekConnectionUid => isZeek ? uid : '';

  DateTime? get parsedTimestamp => DateTime.tryParse(timestampUtc);

  bool matchesSearch(String query) {
    final normalizedQuery = query.trim().toLowerCase();
    if (normalizedQuery.isEmpty) return true;
    final fields = [
      alertId,
      timestampUtc,
      title,
      ruleId,
      ruleName,
      severity,
      confidence,
      sourceTool,
      srcIp,
      srcPort,
      dstIp,
      dstPort,
      protocol,
      category,
      hostname,
      url,
      uid,
      correlation,
      relatedRuleId,
      relatedFuid,
      relatedUid,
      flowId,
      signatureId,
      alertOrigin,
      detectionEngine,
      captureId,
      captureSha256,
      analysisRunId,
      ...evidenceRefs,
      evidence,
      jsonEncode(relatedEvents),
    ];
    return fields.any(
      (value) =>
          value != null &&
          value.toString().toLowerCase().contains(normalizedQuery),
    );
  }

  static Map<String, dynamic> _parseEvidenceFields(String evidence) {
    if (evidence.isEmpty) return const {};
    try {
      final decoded = jsonDecode(evidence);
      return decoded is Map<String, dynamic> ? decoded : const {};
    } on FormatException {
      return const {};
    }
  }

  static String _string(Object? value, [String fallback = '']) =>
      value == null ? fallback : value.toString();

  static String _firstNonEmpty(Iterable<Object?> values) {
    for (final value in values) {
      final text = _string(value);
      if (text.isNotEmpty) return text;
    }
    return '';
  }

  static List<String> _stringList(Object? value) => value is List
      ? value.whereType<String>().toList(growable: false)
      : const [];

  static List<Map<String, dynamic>> _eventList(Object? value) => value is List
      ? value
            .whereType<Map>()
            .map((event) => Map<String, dynamic>.from(event))
            .toList(growable: false)
      : const [];
}
