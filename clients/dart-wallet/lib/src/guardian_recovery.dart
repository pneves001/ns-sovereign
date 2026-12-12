final class WitnessDescriptor {
  final String keyRefHex;
  final String operatorId;
  final int asn;
  final String jurisdictionIso;

  const WitnessDescriptor({
    required this.keyRefHex,
    required this.operatorId,
    required this.asn,
    required this.jurisdictionIso,
  });
}

final class GuardianRecoveryFlow {
  static int requiredQuorum(int n) {
    if (n <= 1) return 1;
    if (n <= 3) return 2;
    return ((2 * n) ~/ 3) + 1;
  }

  static bool verifyFourWordRitual(List<String> expected, List<String> entered) {
    if (expected.length != 4 || entered.length != 4) return false;
    for (var i = 0; i < 4; i++) {
      if (expected[i].trim().toLowerCase() != entered[i].trim().toLowerCase()) {
        return false;
      }
    }
    return true;
  }

  static List<String> evaluateDiversityWarnings(List<WitnessDescriptor> witnesses) {
    final ops = witnesses.map((w) => w.operatorId).toSet();
    final asns = witnesses.map((w) => w.asn).toSet();
    final juris = witnesses.map((w) => w.jurisdictionIso.toUpperCase()).toSet();
    final warnings = <String>[];

    if (witnesses.length > 1 && ops.length < witnesses.length) {
      warnings.add('Operator concentration detected.');
    }
    if (witnesses.length >= 3 && asns.length < 2) {
      warnings.add('ASN concentration detected (fewer than 2 distinct networks).');
    }
    if (witnesses.length >= 3 && juris.length < 2) {
      warnings.add('Jurisdiction concentration detected (fewer than 2 countries).');
    }
    return warnings;
  }
}
