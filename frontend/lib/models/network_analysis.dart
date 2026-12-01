class NetworkAnalysis {
  const NetworkAnalysis({
    required this.scope,
    required this.sourceIps,
    required this.destinationIps,
    required this.protocols,
    required this.hostnames,
    required this.pairs,
    required this.topRules,
  });

  final NetworkAnalysisScope scope;
  final List<NetworkValueCount> sourceIps;
  final List<NetworkValueCount> destinationIps;
  final List<NetworkProtocolCount> protocols;
  final List<NetworkHostnameCount> hostnames;
  final List<NetworkPair> pairs;
  final List<NetworkRuleCount> topRules;

  factory NetworkAnalysis.fromJson(Map<String, dynamic> envelope) {
    final raw = envelope['network_analysis'];
    if (raw is! Map<String, dynamic>) {
      throw const FormatException('Invalid network analysis response');
    }
    return NetworkAnalysis(
      scope: NetworkAnalysisScope.fromJson(_map(raw['scope'])),
      sourceIps: _list(raw['source_ips'], NetworkValueCount.fromJson),
      destinationIps: _list(raw['destination_ips'], NetworkValueCount.fromJson),
      protocols: _list(raw['protocols'], NetworkProtocolCount.fromJson),
      hostnames: _list(raw['hostnames'], NetworkHostnameCount.fromJson),
      pairs: _list(raw['pairs'], NetworkPair.fromJson),
      topRules: _list(raw['top_rules'], NetworkRuleCount.fromJson),
    );
  }
}

class NetworkAnalysisScope {
  const NetworkAnalysisScope({
    required this.totalAlerts,
    required this.sourceCounts,
    required this.timestampFirst,
    required this.timestampLast,
    required this.sourceIpMappedAlerts,
    required this.destinationIpMappedAlerts,
    required this.protocolMappedAlerts,
    required this.namedHostnameAlertCount,
    required this.ipLiteralHostAlertCount,
    required this.missingHostnameAlertCount,
    required this.tlsSniAlertCount,
    required this.countingBasis,
  });

  final int totalAlerts;
  final Map<String, int> sourceCounts;
  final String? timestampFirst;
  final String? timestampLast;
  final int sourceIpMappedAlerts;
  final int destinationIpMappedAlerts;
  final int protocolMappedAlerts;
  final int namedHostnameAlertCount;
  final int ipLiteralHostAlertCount;
  final int missingHostnameAlertCount;
  final int tlsSniAlertCount;
  final String countingBasis;

  factory NetworkAnalysisScope.fromJson(Map<String, dynamic> raw) =>
      NetworkAnalysisScope(
        totalAlerts: _int(raw['total_alerts']),
        sourceCounts: _countMap(raw['source_counts']),
        timestampFirst: _stringOrNull(raw['timestamp_first']),
        timestampLast: _stringOrNull(raw['timestamp_last']),
        sourceIpMappedAlerts: _int(raw['source_ip_mapped_alerts']),
        destinationIpMappedAlerts: _int(raw['destination_ip_mapped_alerts']),
        protocolMappedAlerts: _int(raw['protocol_mapped_alerts']),
        namedHostnameAlertCount: _int(raw['named_hostname_alert_count']),
        ipLiteralHostAlertCount: _int(raw['ip_literal_host_alert_count']),
        missingHostnameAlertCount: _int(raw['missing_hostname_alert_count']),
        tlsSniAlertCount: _int(raw['tls_sni_alert_count']),
        countingBasis: _string(raw['counting_basis']),
      );
}

class NetworkValueCount {
  const NetworkValueCount({
    required this.value,
    required this.alertCount,
    required this.percentOfTotal,
  });

  final String value;
  final int alertCount;
  final double percentOfTotal;

  factory NetworkValueCount.fromJson(Map<String, dynamic> raw) =>
      NetworkValueCount(
        value: _string(raw['value']),
        alertCount: _int(raw['alert_count']),
        percentOfTotal: _double(raw['percent_of_total']),
      );
}

class NetworkProtocolCount {
  const NetworkProtocolCount({
    required this.value,
    required this.alertCount,
    required this.percentOfMapped,
    required this.percentOfTotal,
  });

  final String value;
  final int alertCount;
  final double percentOfMapped;
  final double percentOfTotal;

  factory NetworkProtocolCount.fromJson(Map<String, dynamic> raw) =>
      NetworkProtocolCount(
        value: _string(raw['value']),
        alertCount: _int(raw['alert_count']),
        percentOfMapped: _double(raw['percent_of_mapped']),
        percentOfTotal: _double(raw['percent_of_total']),
      );
}

class NetworkHostnameCount {
  const NetworkHostnameCount({
    required this.value,
    required this.source,
    required this.alertCount,
  });

  final String value;
  final String source;
  final int alertCount;

  factory NetworkHostnameCount.fromJson(Map<String, dynamic> raw) =>
      NetworkHostnameCount(
        value: _string(raw['value']),
        source: _string(raw['source']),
        alertCount: _int(raw['alert_count']),
      );
}

class NetworkPair {
  const NetworkPair({
    required this.sourceIp,
    required this.destinationIp,
    required this.alertCount,
  });

  final String sourceIp;
  final String destinationIp;
  final int alertCount;

  factory NetworkPair.fromJson(Map<String, dynamic> raw) => NetworkPair(
    sourceIp: _string(raw['source_ip']),
    destinationIp: _string(raw['destination_ip']),
    alertCount: _int(raw['alert_count']),
  );
}

class NetworkRuleCount {
  const NetworkRuleCount({
    required this.ruleId,
    required this.ruleName,
    required this.severity,
    required this.alertCount,
  });

  final String ruleId;
  final String ruleName;
  final String severity;
  final int alertCount;

  factory NetworkRuleCount.fromJson(Map<String, dynamic> raw) =>
      NetworkRuleCount(
        ruleId: _string(raw['rule_id']),
        ruleName: _string(raw['rule_name']),
        severity: _string(raw['severity']),
        alertCount: _int(raw['alert_count']),
      );
}

Map<String, dynamic> _map(Object? value) =>
    value is Map<String, dynamic> ? value : const {};

List<T> _list<T>(Object? value, T Function(Map<String, dynamic>) parse) =>
    value is List
    ? value.whereType<Map<String, dynamic>>().map(parse).toList(growable: false)
    : <T>[];

int _int(Object? value) => value is num ? value.toInt() : 0;

double _double(Object? value) => value is num ? value.toDouble() : 0;

String _string(Object? value) => value is String ? value : '';

String? _stringOrNull(Object? value) =>
    value is String && value.isNotEmpty ? value : null;

Map<String, int> _countMap(Object? value) => value is Map
    ? value.map<String, int>(
        (key, count) => MapEntry(key.toString(), _int(count)),
      )
    : const <String, int>{};
