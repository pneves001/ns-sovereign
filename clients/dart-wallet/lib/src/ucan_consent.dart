final class UcanScopeRequest {
  final String subVaultId;
  final String resourcePattern;
  final List<String> actions;
  final int maxUses;

  const UcanScopeRequest({
    required this.subVaultId,
    required this.resourcePattern,
    required this.actions,
    this.maxUses = 1, // Ephemeral single-use default against consent fatigue
  });
}

final class ConsentEvaluation {
  final String humanIntentSummary;
  final List<String> anomalyNudges;
  final bool requiresMobileHardwareApproval;

  const ConsentEvaluation({
    required this.humanIntentSummary,
    required this.anomalyNudges,
    required this.requiresMobileHardwareApproval,
  });
}

/// Anti-consent-fatigue UCAN prompt evaluator for the Dart wallet.
final class UcanConsentEvaluator {
  static const Set<String> _highSensitivityVaults = {
    'financial',
    'medical',
    'identity',
  };

  ConsentEvaluation evaluate(String appPetname, List<UcanScopeRequest> scopes) {
    final nudges = <String>[];
    var needsOobMobile = false;

    for (final s in scopes) {
      if (_highSensitivityVaults.contains(s.subVaultId)) {
        needsOobMobile = true;
        nudges.add('High-sensitivity sub-vault [${s.subVaultId}] requested; out-of-band mobile biometric approval required.');
      }
      if (s.resourcePattern == '*') {
        needsOobMobile = true;
        nudges.add('Wildcard resource access (*) requested in [${s.subVaultId}].');
      }
      if (s.maxUses > 1) {
        nudges.add('Multi-use lease (max_uses=${s.maxUses}) requested instead of single-use default.');
      }
    }

    final summaryParts = scopes
        .map((s) => '${s.actions.join('/')} on ${s.subVaultId}:${s.resourcePattern} (max ${s.maxUses} use)')
        .join('; ');

    return ConsentEvaluation(
      humanIntentSummary: 'Allow $appPetname to perform: $summaryParts',
      anomalyNudges: nudges,
      requiresMobileHardwareApproval: needsOobMobile,
    );
  }
}
