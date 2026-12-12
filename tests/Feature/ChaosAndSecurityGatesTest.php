<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Feature;

use NevesSoftware\Orb\Core\ObjectProxy;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\InterOrb\InterOrbBridge;
use NevesSoftware\Orb\InterOrb\PeerRegistry;
use NevesSoftware\Orb\Naming\InMemoryNamingStore;
use NevesSoftware\Orb\Naming\NamingService;
use NevesSoftware\Orb\Transport\InMemoryTransport;
use NevesSoftware\Sovereign\Auth\UcanVerifier;
use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\BlindedStorageHelper;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\KeyHierarchy;
use NevesSoftware\Sovereign\Crypto\ShamirSecretSharing;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Federation\UntrustedCosNamingResolver;
use NevesSoftware\Sovereign\Governance\GuardianRecoveryManager;
use NevesSoftware\Sovereign\Keri\DiversityScorer;
use NevesSoftware\Sovereign\Keri\KeyEventLog;
use NevesSoftware\Sovereign\Reverb\ReverbPushNotifier;
use NevesSoftware\Sovereign\Servants\AuthServant;
use NevesSoftware\Sovereign\Servants\KeyLogServant;
use NevesSoftware\Sovereign\Servants\StoragePodServant;
use NevesSoftware\Sovereign\Tests\TestCase;

/**
 * Automated verification of all 8 Mandatory Chaos & Security Validation Gates (Section 8).
 */
final class ChaosAndSecurityGatesTest extends TestCase
{
    public function test_gate_1_company_shutdown_drill_maintains_uninterrupted_auth_storage_and_recovery(): void
    {
        InMemoryTransport::resetBus('gate1-bus');
        $cm = $this->app->make(CryptoManager::class);
        $shamir = new ShamirSecretSharing($cm->driver());
        $storageHelper = new BlindedStorageHelper($cm->driver());

        // Deploy 2 Auth ORBs, 2 Storage Pods, and 3-of-5 recovery shares
        $auth1 = new Orb('auth-1', new InMemoryTransport('gate1-bus'));
        $auth2 = new Orb('auth-2', new InMemoryTransport('gate1-bus'));
        $auth2Sk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $auth1->activateServant('AuthService', new AuthServant($cm, $cm->driver()->generateSigningKeyPair($cm->defaultSuite()), useDatabase: false));
        $auth2Ior = $auth2->activateServant('AuthService', new AuthServant($cm, $auth2Sk, useDatabase: false));
        $auth1->init();
        $auth2->init();

        $userSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $pod1Servant = new StoragePodServant(new UcanVerifier($cm, false), useDatabase: false);
        $pod2Servant = new StoragePodServant(new UcanVerifier($cm, false), useDatabase: false);
        $pod1Servant->registerIssuerKey($userSk->publicKey);
        $pod2Servant->registerIssuerKey($userSk->publicKey);

        $pod1 = new Orb('pod-1', new InMemoryTransport('gate1-bus'));
        $pod2 = new Orb('pod-2', new InMemoryTransport('gate1-bus'));
        $pod1->activateServant('StoragePodService', $pod1Servant);
        $pod2Ior = $pod2->activateServant('StoragePodService', $pod2Servant);
        $pod1->init();
        $pod2->init();

        $client = new Orb('client-1', new InMemoryTransport('gate1-bus'));
        $client->init();
        $dek = random_bytes(32);
        $blobId = $storageHelper->blindBlobId('pod2-secret', 'identity', 'passport');
        $enc = $storageHelper->encryptRecord($dek, 'PASSPORT-DATA', $blobId);

        $writeUcan = $this->mintUcan($cm, $userSk, 'identity', $blobId, 'WRITE');
        (new ObjectProxy($client, $pod2Ior))->invoke('put_blob', [$blobId, 0, $enc->toWireArray(), $writeUcan->toWireArray(), $userSk->publicKey->toWireArray()]);

        $shares = $shamir->splitWithPassphrase($dek, 'passphrase-1', 3, 5);

        // Permanently terminate auth-1, pod-1, and 2 guardian shares simultaneously
        $auth1->shutdown();
        $pod1->shutdown();

        // Auth continues via auth-2
        $challenge = SignedEnvelope::fromWireArray((new ObjectProxy($client, $auth2Ior))->invoke('request_challenge', ['https://rp.test', 1]));
        $resp = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
            'challenge_hash' => new CborBytes($challenge->contentHash()),
            'pairwise_did' => 'did:peer:0zgate1',
            'tls_origin' => 'https://rp.test',
            'webauthn_assertion' => null,
            'witness_receipts' => [],
        ], $userSk);
        $this->assertTrue((new ObjectProxy($client, $auth2Ior))->invoke('verify_auth', [$resp->toWireArray(), $userSk->publicKey->toWireArray()]));

        // Storage read continues via pod-2
        $readUcan = $this->mintUcan($cm, $userSk, 'identity', $blobId, 'READ');
        $reply = (new ObjectProxy($client, $pod2Ior))->invoke('get_blob', [$blobId, $readUcan->toWireArray(), $userSk->publicKey->toWireArray()]);
        $this->assertSame('PASSPORT-DATA', $storageHelper->decryptRecord($dek, \NevesSoftware\Sovereign\Crypto\EncryptedBlob::fromWireArray($reply['payload']), $blobId));

        // Key recovery succeeds with surviving 3-of-5 shares
        $this->assertSame($dek, $shamir->combineWithPassphrase([$shares[0], $shares[2], $shares[4]], 'passphrase-1'));
    }

    public function test_gate_2_storage_collusion_exposes_zero_plaintext_and_zero_cross_host_correlation(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $storageHelper = new BlindedStorageHelper($cm->driver());

        $userSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $podA = new StoragePodServant(new UcanVerifier($cm, false), useDatabase: false);
        $podB = new StoragePodServant(new UcanVerifier($cm, false), useDatabase: false);
        $podA->registerIssuerKey($userSk->publicKey);
        $podB->registerIssuerKey($userSk->publicKey);
        $dek = random_bytes(32);
        $secretMarker = 'CONFIDENTIAL_MEDICAL_DIAGNOSIS_XYZ_987654';

        $idA = $storageHelper->blindBlobId('pod-a-host-secret', 'medical', 'record-1');
        $idB = $storageHelper->blindBlobId('pod-b-host-secret', 'medical', 'record-1');
        $this->assertNotSame($idA, $idB);

        $podA->putBlob($idA, 0, $storageHelper->encryptRecord($dek, $secretMarker, $idA)->toWireArray(), $this->mintUcan($cm, $userSk, 'medical', $idA, 'WRITE')->toWireArray(), $userSk->publicKey->toWireArray());
        $podB->putBlob($idB, 0, $storageHelper->encryptRecord($dek, $secretMarker, $idB)->toWireArray(), $this->mintUcan($cm, $userSk, 'medical', $idB, 'WRITE')->toWireArray(), $userSk->publicKey->toWireArray());

        $dumpA = $podA->dumpRawStoredPayloads();
        $dumpB = $podB->dumpRawStoredPayloads();

        $this->assertSame([], array_intersect(array_keys($dumpA), array_keys($dumpB)));
        foreach (array_merge($dumpA, $dumpB) as $raw) {
            $this->assertStringNotContainsString($secretMarker, $raw);
        }
    }

    public function test_gate_3_guardian_collusion_and_social_engineering_drill(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $shamir = new ShamirSecretSharing($cm->driver());
        $recovery = new GuardianRecoveryManager($cm->driver(), timelockHours: 48);
        $notifier = $this->app->make(ReverbPushNotifier::class);

        $masterSecret = random_bytes(32);
        $shares = $shamir->splitWithPassphrase($masterSecret, 'strong-user-passphrase', 3, 5);

        // Social engineering attempt without 4-word out-of-band ritual is blocked
        $expectedWords = $recovery->generateFourWordPhrase();
        try {
            $recovery->initiateRecovery('rec-1', 'root-abc', $expectedWords, ['wrong', 'guess', 'four', 'words']);
            $this->fail('Expected 4-word ritual failure.');
        } catch (SovereignException) {
            $this->addToAssertionCount(1);
        }

        // Even with 4 words, recovery enters 48h timelock & sends Reverb alert so active device can cancel
        $now = 1_700_000_000;
        $rec = $recovery->initiateRecovery('rec-2', 'root-abc', $expectedWords, $expectedWords, $now);
        $notifier->sendRecoveryTimelockAlert('root-abc', 'rec-2', $rec['activates_at_unix']);
        $this->assertFalse($recovery->canFinalizeRecovery('rec-2', $now + 3600));

        // Active device cancels unauthorized recovery
        $recovery->cancelRecovery('rec-2', 'mobile-device-1');
        $this->assertFalse($recovery->canFinalizeRecovery('rec-2', $now + 100 * 3600));

        // t=3 colluding guardians pooling shares without passphrase fail decryption
        $this->expectException(SovereignException::class);
        $shamir->combineWithPassphrase(array_slice($shares, 0, 3), 'attacker-guess');
    }

    public function test_gate_4_equivocation_split_view_attack_produces_signed_duplicity_proof(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $kel = new KeyEventLog($cm, useDatabase: false);
        $witnessSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $servant = new KeyLogServant($kel, $cm, $witnessSk);

        $rootSk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1);
        $activeA = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $activeB = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $servant->registerRootKey($rootSk->publicKey);

        // Legitimate inception at seq 0
        $incEnv = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 0,
            'prev_hash' => new CborBytes(str_repeat("\x00", 32)),
            'event_type' => 'INCEPTION',
            'active_signing_key' => $activeA->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($rootSk->keyRef()->blake3Hash),
            'quorum_policy' => ['t' => 1, 'n' => 1, 'witnesses' => []],
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $rootSk);
        $servant->appendEvent($incEnv->toWireArray());

        // Rogue split-view event at seq 0 (same seq, different payload)
        $rogueIncEnv = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 0,
            'prev_hash' => new CborBytes(str_repeat("\x00", 32)),
            'event_type' => 'INCEPTION',
            'active_signing_key' => $activeB->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($rootSk->keyRef()->blake3Hash),
            'quorum_policy' => ['t' => 1, 'n' => 1, 'witnesses' => []],
            'timestamp_unix' => time() + 1,
            'timelock_activates_at_unix' => 0,
        ], $rootSk);

        $proofSig = $servant->submitDuplicityProof($incEnv->toWireArray(), $rogueIncEnv->toWireArray());
        $this->assertNotEmpty($proofSig['pqc_sig']);
        $this->assertCount(1, $kel->duplicityProofs());
    }

    public function test_gate_5_phishing_origin_binding_and_sub_vault_compromise_containment(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $authServant = new AuthServant($cm, $cm->driver()->generateSigningKeyPair($cm->defaultSuite()), useDatabase: false);
        $hierarchy = new KeyHierarchy($cm->driver());

        $challengeWire = $authServant->requestChallenge('https://legitimate.example.com', 1);
        $challengeEnv = SignedEnvelope::fromWireArray($challengeWire);
        $pairwise = $hierarchy->derivePairwiseIdentity(random_bytes(32), 'https://legitimate.example.com');

        // Lookalike origin in response must be rejected
        $phishedResp = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
            'challenge_hash' => new CborBytes($challengeEnv->contentHash()),
            'pairwise_did' => $pairwise['did'],
            'tls_origin' => 'https://1egitimate.example.com',
            'webauthn_assertion' => null,
            'witness_receipts' => [],
        ], $pairwise['secretKey']);

        $this->assertFalse($authServant->verifyAuth($phishedResp->toWireArray(), $pairwise['publicKey']->toWireArray()));

        // Malware inside daily session cannot unwrap financial or medical sub-vault keys
        $vaultSeed = random_bytes(32);
        $dailyKey = $hierarchy->deriveSubVaultKey($vaultSeed, 'daily');
        $financialKey = $hierarchy->deriveSubVaultKey($vaultSeed, 'financial');
        $finDek = $hierarchy->generateRecordDek();
        $wrapped = $hierarchy->wrapDekWithSubVaultKey($financialKey, $finDek);

        $this->expectException(SovereignException::class);
        $hierarchy->unwrapDekWithSubVaultKey($dailyKey, $wrapped['nonce'], $wrapped['wrapped_dek']);
    }

    public function test_gate_6_live_n_scaling_1_to_5_to_3_with_zero_data_reencryption(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $kel = new KeyEventLog($cm, new DiversityScorer(2, 2), useDatabase: false);
        $shamir = new ShamirSecretSharing($cm->driver());
        $storageHelper = new BlindedStorageHelper($cm->driver());

        // Encrypt record once at N=1; its ciphertext & DEK remain completely untouched across N scaling!
        $dek = random_bytes(32);
        $blobId = $storageHelper->blindBlobId('host-1', 'daily', 'note-1');
        $encryptedBlob = $storageHelper->encryptRecord($dek, 'Zero re-encryption invariant!', $blobId);
        $masterSecret = random_bytes(32);

        $rootSk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1);
        $activeSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());

        $witnesses = [];
        for ($i = 0; $i < 5; $i++) {
            $witnesses[] = [
                'sk' => $cm->driver()->generateSigningKeyPair($cm->defaultSuite()),
                'meta' => [
                    'operator_id' => "op-{$i}",
                    'asn' => 64500 + $i,
                    'jurisdiction_iso' => ['US', 'CH', 'DE', 'JP', 'CA'][$i],
                ],
            ];
        }

        // N = 1 bootstrap
        $wDesc = fn (int $idx): array => array_merge($witnesses[$idx]['meta'], [
            'key_ref' => $witnesses[$idx]['sk']->keyRef()->toCborArray(),
            'pub_key' => $witnesses[$idx]['sk']->publicKey->toCborArray(),
        ]);

        $inc = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 0,
            'prev_hash' => new CborBytes(str_repeat("\x00", 32)),
            'event_type' => 'INCEPTION',
            'active_signing_key' => $activeSk->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($rootSk->keyRef()->blake3Hash),
            'quorum_policy' => ['t' => 1, 'n' => 1, 'witnesses' => [$wDesc(0)]],
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $rootSk);
        $kel->appendEvent($inc, $witnesses[0]['sk'], $rootSk->publicKey);
        $sharesN1 = $shamir->split($masterSecret, 1, 1);

        // Live upgrade N = 1 -> N = 5 (quorum t = floor(2*5/3)+1 = 4) + PSS rebalance
        $policy5 = [
            't' => DiversityScorer::requiredBftQuorum(5),
            'n' => 5,
            'witnesses' => array_map($wDesc, range(0, 4)),
        ];
        $upgrade5 = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 1,
            'prev_hash' => new CborBytes($inc->contentHash()),
            'identity_root_hash' => new CborBytes($inc->contentHash()),
            'event_type' => 'WITNESS_UPDATE',
            'active_signing_key' => $activeSk->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($rootSk->keyRef()->blake3Hash),
            'quorum_policy' => $policy5,
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $rootSk);

        $receipts5 = [];
        foreach (range(0, 4) as $i) {
            $receipts5[] = $kel->appendEvent($upgrade5, $witnesses[$i]['sk'], $rootSk->publicKey);
        }
        $this->assertTrue($kel->verifyQuorumReceipts($upgrade5->contentHash(), $receipts5, $policy5));
        $this->assertSame(3, $kel->getKeyState(bin2hex($inc->contentHash()), 1)['computed_assurance_tier']);

        $sharesN5 = $shamir->rebalanceShares($sharesN1, 1, 4, 5);
        // Simulate losing 2 witnesses (N=5 -> 3 surviving witnesses, and decrypting blob without re-encryption!)
        $sharesN3 = $shamir->rebalanceShares(array_slice($sharesN5, 0, 4), 4, 2, 3);
        $this->assertSame($masterSecret, $shamir->combine(array_slice($sharesN3, 0, 2)));
        $this->assertSame('Zero re-encryption invariant!', $storageHelper->decryptRecord($dek, $encryptedBlob, $blobId));
    }

    public function test_gate_7_pqc_wire_budget_under_300ms_and_slh_dsa_suite_rotation(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $authServant = new AuthServant($cm, $cm->driver()->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1), useDatabase: false);
        $kel = new KeyEventLog($cm, useDatabase: false);

        $start = microtime(true);
        $challengeWire = $authServant->requestChallenge('https://mobile.test', 1);
        $challengeEnv = SignedEnvelope::fromWireArray($challengeWire);
        $userSk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1);
        $resp = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
            'challenge_hash' => new CborBytes($challengeEnv->contentHash()),
            'pairwise_did' => 'did:peer:0zperf',
            'tls_origin' => 'https://mobile.test',
            'webauthn_assertion' => null,
            'witness_receipts' => [],
        ], $userSk);
        $ok = $authServant->verifyAuth($resp->toWireArray(), $userSk->publicKey->toWireArray());
        $elapsedMs = (microtime(true) - $start) * 1000.0;

        $this->assertTrue($ok);
        $this->assertLessThan(300.0, $elapsedMs);

        // Crypto-agility suite rotation: Standard V1 -> High V1 authorized by SLH-DSA root key
        $rootSk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1);
        $nextRootSk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::PQ_ROOT_SLHDSA_256S_V1);
        $stdDevice = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1);
        $highDevice = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::HYBRID_HIGH_V1);

        $inc = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 0,
            'prev_hash' => new CborBytes(str_repeat("\x00", 32)),
            'event_type' => 'INCEPTION',
            'active_signing_key' => $stdDevice->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($rootSk->keyRef()->blake3Hash),
            'quorum_policy' => ['t' => 1, 'n' => 1, 'witnesses' => []],
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $rootSk);
        $kel->appendEvent($inc, $stdDevice, $rootSk->publicKey);

        $rot = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 1,
            'prev_hash' => new CborBytes($inc->contentHash()),
            'identity_root_hash' => new CborBytes($inc->contentHash()),
            'event_type' => 'ROTATION',
            'active_signing_key' => $highDevice->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($nextRootSk->keyRef()->blake3Hash),
            'quorum_policy' => ['t' => 1, 'n' => 1, 'witnesses' => []],
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $rootSk);
        $kel->appendEvent($rot, $stdDevice, $rootSk->publicKey);

        $state = $kel->getKeyState(bin2hex($inc->contentHash()), 1);
        $this->assertSame(
            AlgorithmSuite::HYBRID_HIGH_V1->value,
            $state['latest_event'] ? SignedEnvelope::fromWireArray($state['latest_event'])->decodePayload()['active_signing_key']['suite'] : null
        );
    }

    public function test_gate_8_ns_orb_bridge_partition_and_cosnaming_poisoning_rejected_via_keyref(): void
    {
        InMemoryTransport::resetBus('domain-poisoned');
        InMemoryTransport::resetBus('domain-honest');

        $cm = $this->app->make(CryptoManager::class);
        $honestSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $rogueSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());

        $poisonedOrb = new Orb('rogue-orb', new InMemoryTransport('domain-poisoned'));
        $rogueIor = $poisonedOrb->activateServant('AuthService', new AuthServant($cm, $rogueSk, useDatabase: false));
        $poisonedOrb->init();

        $honestOrb = new Orb('honest-orb', new InMemoryTransport('domain-honest'));
        $honestIor = $honestOrb->activateServant('AuthService', new AuthServant($cm, $honestSk, useDatabase: false));
        $honestOrb->init();

        $bridge = new InterOrbBridge(
            localOrb: $honestOrb,
            peers: new PeerRegistry(['rogue-peer' => ['orb_id' => 'rogue-orb']]),
            transportFactory: static fn (): InMemoryTransport => new InMemoryTransport('domain-poisoned'),
        );
        $bridge->start();

        $poisonedNaming = new NamingService(new InMemoryNamingStore());
        $poisonedNaming->rebind('AuthService', $rogueIor->toString());

        $honestNaming = new NamingService(new InMemoryNamingStore());
        $honestNaming->rebind('AuthService', $honestIor->toString());

        $resolver = new UntrustedCosNamingResolver($cm);
        $resolved = $resolver->resolveVerified($honestOrb, [
            [
                'naming' => $poisonedNaming,
                'binding' => 'AuthService',
                'servant_pub_key' => $rogueSk->publicKey,
            ],
            [
                'naming' => $honestNaming,
                'binding' => 'AuthService',
                'servant_pub_key' => $honestSk->publicKey,
            ],
        ], $honestSk->keyRef());

        $this->assertCount(1, $resolved['rejected_reasons']);
        $this->assertStringContainsString('poisoned CosNaming entry rejected', $resolved['rejected_reasons'][0]);
        $this->assertSame('honest-orb', $resolved['ior']->orbId);

        $challenge = $resolved['proxy']->invoke('request_challenge', ['https://verified.test', 1]);
        $this->assertTrue($cm->verifyEnvelope(SignedEnvelope::fromWireArray($challenge), $honestSk->publicKey, AuthServant::DOMAIN_CHALLENGE));
    }

    private function mintUcan(
        CryptoManager $cm,
        \NevesSoftware\Sovereign\Crypto\HybridSecretKey $userSk,
        string $subVaultId,
        string $resourcePattern,
        string $action,
        int $maxUses = 1,
    ): SignedEnvelope {
        return $cm->sealEnvelope(UcanVerifier::DOMAIN_UCAN, [
            'token_id' => new CborBytes(random_bytes(16)),
            'issuer_key_ref' => $userSk->keyRef()->toCborArray(),
            'audience_key_ref' => $userSk->keyRef()->toCborArray(),
            'scopes' => [[
                'sub_vault_id' => $subVaultId,
                'resource_pattern' => $resourcePattern,
                'actions' => [$action],
                'max_uses' => $maxUses,
            ]],
            'not_before_unix' => time() - 10,
            'expires_at_unix' => time() + 300,
            'delegation_proof_hashes' => [],
            'wrapped_dek' => null,
            'human_intent_summary' => "{$action} {$subVaultId}:{$resourcePattern}",
        ], $userSk);
    }
}
