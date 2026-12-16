class RiskEngine {
  static const weights = <int, (int, String)>{
    22: (25, 'medium'),
    23: (55, 'high'),
    445: (45, 'high'),
    3306: (35, 'medium'),
    5432: (30, 'medium'),
    8080: (20, 'low'),
  };

  Map<String, Object?> assess(Map<String, Object?> scan) {
    final findings = <Map<String, Object?>>[];
    final target = scan['target'] as String;
    final results = scan['results'] as List;

    for (final raw in results) {
      final item = raw as Map<String, Object?>;
      if (item['state'] != 'open') continue;

      final port = item['port'] as int;
      final weight = weights[port] ?? (10, 'low');
      findings.add({
        'finding_id': 'NET-${target.replaceAll('.', '-')}-$port',
        'target': target,
        'port': port,
        'service': item['service_hint'],
        'severity': weight.$2,
        'risk_score': weight.$1,
        'evidence': item['evidence'],
        'explanation':
            'The TCP port accepted a connection. This indicates exposure, not a confirmed vulnerability.',
        'remediation':
            'Confirm the service is required, restrict access with network controls, and keep it securely configured and updated.',
        'confidence':
            'High for port reachability; low for vulnerability inference.',
      });
    }

    final score = findings.fold<int>(
      0,
      (current, finding) =>
          (finding['risk_score'] as int) > current
              ? finding['risk_score'] as int
              : current,
    );

    return {
      'target': target,
      'overall_risk_score': score,
      'findings': findings,
      'limitations': scan['limitations'],
    };
  }
}
