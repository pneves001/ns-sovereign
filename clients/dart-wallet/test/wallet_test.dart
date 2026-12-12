import 'dart:typed_data';
import 'package:ns_orb_dart/ns_orb.dart';
import 'package:sovereign_wallet/sovereign_wallet.dart';
import 'package:test/test.dart';

void main() {
  group('Sovereign Dart Wallet', () {
    test('Deterministic CBOR sorts map keys by canonical encoded byte length then lexicographically', () {
      final a = DeterministicCbor.encode({'bb': 1, 'a': 2, 'z': 3});
      final b = DeterministicCbor.encode({'z': 3, 'a': 2, 'bb': 1});
      expect(a, equals(b));
      // 'a' (0x6161) < 'z' (0x617a) < 'bb' (0x626262)
      expect(a[0], equals(0xA3)); // map(3)
      expect(a[1], equals(0x61)); // text(1)
      expect(a[2], equals(0x61)); // 'a'
    });

    test('Shamir GF(256) and PSS refresh preserve secret while rotating share bytes', () {
      final secret = Uint8List.fromList('sovereign-wallet-master-key-32b!'.codeUnits);
      final shares = ShamirPss.split(secret, 3, 5);
      final refreshed = ShamirPss.refreshPss(shares, 3);

      expect(refreshed[0].y, isNot(equals(shares[0].y)));
      expect(ShamirPss.combine(refreshed.sublist(0, 3)), equals(secret));
      expect(ShamirPss.combine(refreshed.sublist(2, 5)), equals(secret));
    });

    test('PetnameRegistry rejects lookalike origin phishing', () {
      final reg = PetnameRegistry();
      reg.register(const PetnameEntry(
        keyRefHex: 'abcd1234',
        tlsOrigin: 'https://bank.example.com',
        petname: 'My Bank',
        visualBadgeColor: '#00AA55',
      ));

      expect(
        reg.verifyOriginChallenge(
          challengeTlsOrigin: 'https://bank.example.com',
          browserActualOrigin: 'https://b4nk.example.com',
          serviceKeyRefHex: 'abcd1234',
        ),
        isFalse,
      );
      expect(
        reg.verifyOriginChallenge(
          challengeTlsOrigin: 'https://bank.example.com',
          browserActualOrigin: 'https://bank.example.com',
          serviceKeyRefHex: 'abcd1234',
        ),
        isTrue,
      );
    });

    test('UcanConsentEvaluator defaults to max_uses=1 and nudges on broad/sensitive scopes', () {
      final eval = UcanConsentEvaluator().evaluate('Acme Notes', [
        const UcanScopeRequest(
          subVaultId: 'medical',
          resourcePattern: '*',
          actions: ['READ'],
        ),
      ]);
      expect(eval.requiresMobileHardwareApproval, isTrue);
      expect(eval.anomalyNudges.length, equals(2));
      expect(eval.humanIntentSummary, contains('max 1 use'));
    });

    test('Rejects poisoned CosNaming entry and fails over to verified ns-orb peer', () async {
      InMemoryOrbTransport.resetBus('wallet-test-bus');
      final transport = InMemoryOrbTransport('wallet-test-bus');
      final orb = Orb(orbId: 'wallet-orb', transport: transport);

      final rogueIor = orb.activateServant(
        'RogueAuth',
        DynamicServant('IDL:Sovereign/AuthService:1.0', {'ping': (_) => 'rogue'}),
      );
      final honestIor = orb.activateServant(
        'HonestAuth',
        DynamicServant('IDL:Sovereign/AuthService:1.0', {'ping': (_) => 'honest'}),
      );
      await orb.init();

      final poisonedNaming = NamingService()..rebind('AuthService', rogueIor.encode());
      final honestNaming = NamingService()..rebind('AuthService', honestIor.encode());

      final rejected = <String>[];
      final proxy = SovereignOrbClient(orb).resolveVerifiedProxy(
        candidates: [
          SovereignOrbCandidate(
            naming: poisonedNaming,
            binding: 'AuthService',
            advertisedKeyRefHex: 'deadbeef',
          ),
          SovereignOrbCandidate(
            naming: honestNaming,
            binding: 'AuthService',
            advertisedKeyRefHex: 'cafebabe',
          ),
        ],
        expectedKeyRefHex: 'cafebabe',
        rejectedLog: rejected,
      );

      expect(rejected.length, equals(1));
      expect(rejected.first, contains('poisoned'));
      final res = await proxy.invoke('ping');
      expect(res, equals('honest'));

      await orb.shutdown();
    });
  });
}
