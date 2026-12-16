import 'dart:convert';

import 'package:serverpod/serverpod.dart';

import '../services/chat_fallback.dart';
import '../services/report_renderer.dart';
import '../services/risk_engine.dart';
import '../services/target_validator.dart';
import '../services/tcp_scanner.dart';

class NetSecureEndpoint extends Endpoint {
  final _scanner = TcpScanner();
  final _riskEngine = RiskEngine();
  final _reports = ReportRenderer();
  final _chat = ChatFallback();

  Future<String> health(Session session) async =>
      jsonEncode({'status': 'ok', 'service': 'NetSecure AI'});

  Future<String> scan(
    Session session,
    String target,
    bool authorized,
    List<int> ports,
  ) async {
    _requireAuthorization(authorized);
    final address = TargetValidator.validateTarget(target);
    final safePorts = TargetValidator.validatePorts(ports);
    return jsonEncode(await _scanner.scan(address.address, safePorts));
  }

  Future<String> analyze(
    Session session,
    String target,
    bool authorized,
    List<int> ports,
  ) async {
    _requireAuthorization(authorized);
    final address = TargetValidator.validateTarget(target);
    final safePorts = TargetValidator.validatePorts(ports);
    final scanData = await _scanner.scan(address.address, safePorts);
    return jsonEncode(_riskEngine.assess(scanData));
  }

  Future<String> report(
    Session session,
    String target,
    bool authorized,
    List<int> ports,
    String format,
  ) async {
    _requireAuthorization(authorized);
    final address = TargetValidator.validateTarget(target);
    final safePorts = TargetValidator.validatePorts(ports);
    final scanData = await _scanner.scan(address.address, safePorts);
    final assessment = _riskEngine.assess(scanData);
    return _reports.render(assessment, format);
  }

  Future<String> chat(Session session, String message) async =>
      jsonEncode(_chat.reply(message));

  void _requireAuthorization(bool authorized) {
    if (!authorized) {
      throw const FormatException('Explicit authorization is required.');
    }
  }
}
