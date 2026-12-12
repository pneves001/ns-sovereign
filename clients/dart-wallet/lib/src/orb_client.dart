import 'package:ns_orb_dart/ns_orb.dart';

final class SovereignOrbCandidate {
  final NamingService naming;
  final String binding;
  final String advertisedKeyRefHex;

  const SovereignOrbCandidate({
    required this.naming,
    required this.binding,
    required this.advertisedKeyRefHex,
  });
}

/// Zero-trust ns_orb_dart wallet client: treats CosNaming strictly as an
/// untrusted routing hint and rejects any ORB whose KeyRef mismatches.
final class SovereignOrbClient {
  final Orb orb;
  const SovereignOrbClient(this.orb);

  ObjectProxy resolveVerifiedProxy({
    required List<SovereignOrbCandidate> candidates,
    required String expectedKeyRefHex,
    List<String>? rejectedLog,
  }) {
    for (final c in candidates) {
      try {
        final iorStr = c.naming.resolve(c.binding);
        if (c.advertisedKeyRefHex != expectedKeyRefHex) {
          rejectedLog?.add(
            'Rejected poisoned CosNaming entry [${c.binding}]: expected KeyRef $expectedKeyRefHex, got ${c.advertisedKeyRefHex}',
          );
          continue;
        }
        return ObjectProxy(orb, Ior.parse(iorStr));
      } catch (e) {
        rejectedLog?.add('Failed candidate [${c.binding}]: $e');
      }
    }

    throw const OrbSystemException(
      OrbSystemException.invObjref,
      'No verified ORB candidate matched expected KeyRef.',
    );
  }
}
