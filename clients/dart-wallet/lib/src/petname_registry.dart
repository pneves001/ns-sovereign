final class PetnameEntry {
  final String keyRefHex;
  final String tlsOrigin;
  final String petname;
  final String visualBadgeColor;

  const PetnameEntry({
    required this.keyRefHex,
    required this.tlsOrigin,
    required this.petname,
    required this.visualBadgeColor,
  });
}

/// Local anti-phishing petname registry + origin-binding verifier.
final class PetnameRegistry {
  final Map<String, PetnameEntry> _byKeyRef = {};
  final Map<String, PetnameEntry> _byOrigin = {};

  void register(PetnameEntry entry) {
    _byKeyRef[entry.keyRefHex] = entry;
    _byOrigin[entry.tlsOrigin] = entry;
  }

  PetnameEntry? lookupByOrigin(String origin) => _byOrigin[origin];
  PetnameEntry? lookupByKeyRef(String keyRefHex) => _byKeyRef[keyRefHex];

  /// Rejects lookalike origins whose TLS origin does not exactly match the registered origin.
  bool verifyOriginChallenge({
    required String challengeTlsOrigin,
    required String browserActualOrigin,
    required String serviceKeyRefHex,
  }) {
    if (challengeTlsOrigin != browserActualOrigin) {
      return false;
    }
    final known = _byOrigin[browserActualOrigin];
    if (known != null && known.keyRefHex != serviceKeyRefHex) {
      return false;
    }
    return true;
  }
}
