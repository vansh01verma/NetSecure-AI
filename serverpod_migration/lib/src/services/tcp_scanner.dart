import 'dart:async';
import 'dart:io';

class TcpScanner {
  static const serviceHints = <int, String>{
    22: 'SSH (port-based hint)',
    53: 'DNS (port-based hint)',
    80: 'HTTP (port-based hint)',
    443: 'HTTPS (port-based hint)',
    445: 'SMB (port-based hint)',
    3306: 'MySQL (port-based hint)',
    5432: 'PostgreSQL (port-based hint)',
    8080: 'HTTP alternate (port-based hint)',
  };

  Future<Map<String, Object?>> scan(String target, List<int> ports) async {
    final results = <Map<String, Object?>>[];
    for (final port in ports) {
      var state = 'closed_or_filtered';
      var evidence = 'TCP connection was not established.';
      try {
        final socket = await Socket.connect(
          target,
          port,
          timeout: const Duration(milliseconds: 700),
        );
        socket.destroy();
        state = 'open';
        evidence = 'TCP connection established.';
      } on TimeoutException {
        evidence = 'Connection timed out; closed and filtered cannot be distinguished.';
      } on SocketException catch (error) {
        evidence = 'TCP connection failed: ${error.runtimeType}.';
      }

      results.add({
        'port': port,
        'state': state,
        'service_hint': serviceHints[port] ?? 'Unknown',
        'evidence': evidence,
      });
    }

    return {
      'target': target,
      'results': results,
      'limitations': [
        'Reachability is not proof of a vulnerability.',
        'Service names are port-based hints; versions are not verified.',
        'Closed and filtered ports cannot be distinguished by this check.',
      ],
    };
  }
}
