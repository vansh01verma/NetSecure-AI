import 'dart:convert';

class ReportRenderer {
  String render(Map<String, Object?> data, String format) {
    switch (format.toLowerCase()) {
      case 'json':
        return const JsonEncoder.withIndent('  ').convert(data);
      case 'csv':
        final findings = (data['findings'] as List).cast<Map<String, Object?>>();
        const fields = [
          'finding_id', 'target', 'port', 'service', 'severity', 'risk_score',
          'evidence', 'explanation', 'remediation', 'confidence'
        ];
        final rows = <List<String>>[
          fields,
          ...findings.map((row) => fields.map((key) => _escape(row[key])).toList()),
        ];
        return rows.map((row) => row.join(',')).join('\n');
      default:
        throw const FormatException('Supported report formats: json, csv.');
    }
  }

  String _escape(Object? value) {
    final text = value?.toString() ?? '';
    return '"${text.replaceAll('"', '""')}"';
  }
}
