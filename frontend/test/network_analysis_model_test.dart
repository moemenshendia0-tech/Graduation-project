import 'package:flutter_test/flutter_test.dart';
import 'package:network_traffic_dashboard/models/network_analysis.dart';

void main() {
  test(
    'null timestamp range remains null instead of becoming an empty string',
    () {
      final analysis = NetworkAnalysis.fromJson({
        'network_analysis': {
          'scope': {
            'total_alerts': 0,
            'source_counts': {},
            'timestamp_first': null,
            'timestamp_last': null,
            'source_ip_mapped_alerts': 0,
            'destination_ip_mapped_alerts': 0,
            'protocol_mapped_alerts': 0,
            'named_hostname_alert_count': 0,
            'ip_literal_host_alert_count': 0,
            'missing_hostname_alert_count': 0,
            'tls_sni_alert_count': 0,
            'counting_basis': 'alert_rows',
          },
          'source_ips': [],
          'destination_ips': [],
          'protocols': [],
          'hostnames': [],
          'pairs': [],
          'top_rules': [],
        },
      });

      expect(analysis.scope.timestampFirst, isNull);
      expect(analysis.scope.timestampLast, isNull);
      expect(analysis.scope.countingBasis, 'alert_rows');
    },
  );
}
