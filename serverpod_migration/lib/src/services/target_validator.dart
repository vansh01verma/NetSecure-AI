import 'dart:io';

class TargetValidator {
  static const defaultPorts = <int>[22, 53, 80, 443, 445, 3306, 5432, 8080];

  static InternetAddress validateTarget(String value) {
    final address = InternetAddress.tryParse(value);
    if (address == null || address.type != InternetAddressType.IPv4) {
      throw const FormatException('Target must be a valid IPv4 address.');
    }

    final b = address.rawAddress;
    final private10 = b[0] == 10;
    final private172 = b[0] == 172 && b[1] >= 16 && b[1] <= 31;
    final private192 = b[0] == 192 && b[1] == 168;
    if (!(private10 || private172 || private192)) {
      throw const FormatException(
        'Only RFC1918 private IPv4 addresses are allowed.',
      );
    }
    return address;
  }

  static List<int> validatePorts(List<int> ports) {
    if (ports.isEmpty || ports.length > 20) {
      throw const FormatException('Provide between 1 and 20 ports.');
    }
    if (ports.any((port) => port < 1 || port > 65535)) {
      throw const FormatException('Ports must be between 1 and 65535.');
    }
    if (ports.toSet().length != ports.length) {
      throw const FormatException('Duplicate ports are not allowed.');
    }
    return List<int>.unmodifiable(ports);
  }
}
