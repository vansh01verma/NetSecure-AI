class ChatFallback {
  Map<String, Object?> reply(String message) {
    final normalized = message.toLowerCase();
    String answer;

    if (normalized.contains('risk') || normalized.contains('score')) {
      answer =
          'The risk score is a deterministic prioritization indicator based on reachable ports. It is not a CVE match or proof of compromise.';
    } else if (normalized.contains('port') || normalized.contains('open')) {
      answer =
          'An open TCP port means a connection was accepted. Confirm that the service is needed and restrict access to trusted networks.';
    } else if (normalized.contains('remediat') || normalized.contains('secure')) {
      answer =
          'Review exposed services, disable those that are unnecessary, apply vendor updates, and restrict access with firewall rules.';
    } else {
      answer =
          'I can explain TCP reachability results, risk scores, evidence, and defensive remediation. Run an authorized assessment of a private IPv4 target first.';
    }

    return {
      'reply': answer,
      'mode': 'deterministic_fallback',
      'model_connected': false,
    };
  }
}
