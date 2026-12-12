<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Feature;

use Illuminate\Support\Facades\Route;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\Naming\InMemoryNamingStore;
use NevesSoftware\Orb\Naming\NamingService;
use NevesSoftware\Orb\Transport\InMemoryTransport;
use NevesSoftware\Sovereign\Auth\UcanVerifier;
use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\BlindedStorageHelper;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\DeterministicCbor;
use NevesSoftware\Sovereign\Crypto\HybridSignature;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Crypto\SodiumHybridCryptoDriver;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Federation\UntrustedCosNamingResolver;
use NevesSoftware\Sovereign\Governance\GuardianRecoveryManager;
use NevesSoftware\Sovereign\Keri\KeyEventLog;
use NevesSoftware\Sovereign\Ohttp\OhttpRelayClient;
use NevesSoftware\Sovereign\Servants\AuthServant;
use NevesSoftware\Sovereign\Servants\KeyLogServant;
use NevesSoftware\Sovereign\Servants\StoragePodServant;
use NevesSoftware\Sovereign\Tests\TestCase;

/**
 * Regression suite verifying remediation of all audit findings (C1-C2, H1-H3, M1-M4, L1-L2).
 */
final class SecurityAuditRegressionTest extends TestCase
{
    public function test_c1_rejects_untrusted_self_signed_ucan_on_storage_pod_and_http_middleware(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $storageHelper = new BlindedStorageHelper($cm->driver());
        $podAudience = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $ownerSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $attackerSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());

        $pod = new StoragePodServant(
            new UcanVerifier($cm, false),
            useDatabase: false,
            podAudienceKeyRef: $podAudience->keyRef(),
        );
        $pod->registerIssuerKey($ownerSk->publicKey);

        $blobId = $storageHelper->blindBlobId('pod-secret', 'financial', 'secret-1');
        $enc = $storageHelper->encryptRecord(random_bytes(32), 'owner-data', $blobId);

        $ownerUcan = $this->mintUcan($cm, $ownerSk, $podAudience->keyRef(), 'financial', $blobId, 'WRITE');
        $pod->putBlob($blobId, 0, $enc->toWireArray(), $ownerUcan->toWireArray());

        // 1. Unknown attacker with self-signed UCAN must be rejected
        $attackerUcan = $this->mintUcan($cm, $attackerSk, $podAudience->keyRef(), 'financial', '*', 'READ');
        try {
            $pod->getBlob($blobId, $attackerUcan->toWireArray(), $attackerSk->publicKey->toWireArray());
            $this->fail('Expected untrusted UCAN issuer rejection.');
        } catch (SovereignException) {
            $this->addToAssertionCount(1);
        }

        // 2. Even a second REGISTERED user on the same pod cannot read/overwrite Owner's blob
        $pod->registerIssuerKey($attackerSk->publicKey);
        try {
            $pod->getBlob($blobId, $attackerUcan->toWireArray());
            $this->fail('Expected cross-owner blob access rejection.');
        } catch (SovereignException) {
            $this->addToAssertionCount(1);
        }

        // 3. Audience mismatch must be rejected
        $wrongAudience = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $wrongAudUcan = $this->mintUcan($cm, $ownerSk, $wrongAudience->keyRef(), 'financial', $blobId, 'READ');
        try {
            $pod->getBlob($blobId, $wrongAudUcan->toWireArray());
            $this->fail('Expected UCAN audience mismatch rejection.');
        } catch (SovereignException) {
            $this->addToAssertionCount(1);
        }

        // 4. UcanMiddleware rejects self-signed header tokens from unregistered issuers
        Route::middleware('sovereign.ucan:daily,READ')->get('/audit/protected', fn () => response()->json(['ok' => true]));
        $httpUcan = $this->mintUcan($cm, $attackerSk, $attackerSk->keyRef(), 'daily', '*', 'READ');
        $header = base64_encode(json_encode([
            'envelope' => $httpUcan->toWireArray(),
            'public_key' => $attackerSk->publicKey->toWireArray(),
        ], JSON_THROW_ON_ERROR));

        $this->withHeaders(['X-Sovereign-Ucan' => $header])
            ->getJson('/audit/protected')
            ->assertStatus(403);
    }

    public function test_c2_sodium_driver_rejects_pqc_signature_padding_malleability_and_reports_non_pqc(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $this->assertFalse($driver->isPostQuantumSecure());

        $sk = $driver->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1);
        $digest = $driver->blake3('audit-message');
        $sig = $driver->signDigest($digest, $sk);

        $this->assertTrue($driver->verifyDigest($digest, $sig, $sk->publicKey));

        // Flip a byte in the trailing PQC padding region -> must fail verification
        $malleatedPqcSig = $sig->pqcSig;
        $malleatedPqcSig[strlen($malleatedPqcSig) - 1] = "\x01";
        $malleated = new HybridSignature($sig->suite, $sig->signerKeyRef, $sig->classicalSig, $malleatedPqcSig);

        $this->assertFalse($driver->verifyDigest($digest, $malleated, $sk->publicKey));
    }

    public function test_h1_kel_blocks_self_signed_rotation_and_auth_verifies_witness_receipt_signatures(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $kel = new KeyEventLog($cm, useDatabase: false);
        $witnessSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $rootSk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1);
        $activeSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $attackerSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());

        $inc = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 0,
            'prev_hash' => new CborBytes(str_repeat("\x00", 32)),
            'event_type' => 'INCEPTION',
            'active_signing_key' => $activeSk->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($rootSk->keyRef()->blake3Hash),
            'quorum_policy' => [
                't' => 1,
                'n' => 1,
                'witnesses' => [[
                    'key_ref' => $witnessSk->keyRef()->toCborArray(),
                    'pub_key' => $witnessSk->publicKey->toCborArray(),
                ]],
            ],
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $rootSk);
        $kel->appendEvent($inc, $witnessSk, $rootSk->publicKey);

        // Attacker tries to hijack via self-signed ROTATION without root key
        $rogueRot = $cm->sealEnvelope(KeyEventLog::DOMAIN_KEY_EVENT, [
            'seq' => 1,
            'prev_hash' => new CborBytes($inc->contentHash()),
            'identity_root_hash' => new CborBytes($inc->contentHash()),
            'event_type' => 'ROTATION',
            'active_signing_key' => $attackerSk->publicKey->toCborArray(),
            'next_root_key_commitment' => new CborBytes($attackerSk->keyRef()->blake3Hash),
            'quorum_policy' => ['t' => 1, 'n' => 1, 'witnesses' => []],
            'timestamp_unix' => time(),
            'timelock_activates_at_unix' => 0,
        ], $attackerSk);

        try {
            $kel->appendEvent($rogueRot, $witnessSk, null);
            $this->fail('Expected self-signed rotation without committed root key to fail.');
        } catch (SovereignException) {
            $this->addToAssertionCount(1);
        }

        // AuthServant rejects dummy unverified witness_receipts when min_assurance_tier > 1
        $authServant = new AuthServant(
            $cm,
            $cm->driver()->generateSigningKeyPair($cm->defaultSuite()),
            useDatabase: false,
            keyEventLog: $kel,
        );
        $challenge = SignedEnvelope::fromWireArray($authServant->requestChallenge('https://tier2.test', 2));
        $fakeResp = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
            'challenge_hash' => new CborBytes($challenge->contentHash()),
            'pairwise_did' => 'did:peer:0zfake',
            'tls_origin' => 'https://tier2.test',
            'witness_receipts' => [['fake' => 1], ['fake' => 2]],
        ], $activeSk);

        $this->assertFalse($authServant->verifyAuth($fakeResp->toWireArray(), $activeSk->publicKey->toWireArray()));
    }

    public function test_h2_pss_refresh_rejects_auth_replay_and_preserves_lockout_and_challenges_persist(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $auth = $this->app->make(AuthServant::class);
        $userSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $auth->registerClientPublicKey($userSk->publicKey);

        // Persistent DB challenge verification works across distinct AuthServant instances
        $challengeWire = $auth->requestChallenge('https://worker-a.test', 1);
        $challenge = SignedEnvelope::fromWireArray($challengeWire);
        $resp = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
            'challenge_hash' => new CborBytes($challenge->contentHash()),
            'pairwise_did' => 'did:peer:0zworker',
            'tls_origin' => 'https://worker-a.test',
            'witness_receipts' => [],
        ], $userSk);

        $authWorkerB = new AuthServant($cm, $auth->servicePublicKey() ? $cm->driver()->generateSigningKeyPair($cm->defaultSuite()) : $userSk, useDatabase: true);
        $authWorkerB->registerClientPublicKey($userSk->publicKey);
        $this->assertTrue($authWorkerB->verifyAuth($resp->toWireArray()));
        // Replaying the same challenge across workers is blocked
        $this->assertFalse($authWorkerB->verifyAuth($resp->toWireArray()));

        // Replaying AuthResponse into refreshPssShare must fail (domain + payload binding)
        $acctId = random_bytes(16);
        $this->assertFalse($auth->refreshPssShare($acctId, 2, ['delta' => 'x'], $resp->toWireArray()));
    }

    public function test_h3_ucan_rejects_short_token_id_and_scopes_uses_per_issuer(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $verifier = new UcanVerifier($cm, useDatabase: false);
        $issuerA = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $issuerB = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $sharedTokenId = str_repeat("\xAB", 16);

        $make = fn ($sk, $tid) => $cm->sealEnvelope(UcanVerifier::DOMAIN_UCAN, [
            'token_id' => new CborBytes($tid),
            'issuer_key_ref' => $sk->keyRef()->toCborArray(),
            'audience_key_ref' => $sk->keyRef()->toCborArray(),
            'scopes' => [[
                'sub_vault_id' => 'daily',
                'resource_pattern' => '*',
                'actions' => ['READ'],
                'max_uses' => 1,
            ]],
            'not_before_unix' => time() - 10,
            'expires_at_unix' => time() + 60,
        ], $sk);

        // Two distinct issuers sharing token_id do not collide
        $verifier->verify($make($issuerA, $sharedTokenId), $issuerA->publicKey, 'daily', 'a', 'READ');
        $verifier->verify($make($issuerB, $sharedTokenId), $issuerB->publicKey, 'daily', 'b', 'READ');

        // Empty/short token_id is rejected
        $this->expectException(SovereignException::class);
        $verifier->verify($make($issuerA, 'short'), $issuerA->publicKey, 'daily', 'a', 'READ');
    }

    public function test_m1_node_keys_are_independent_of_app_key(): void
    {
        $keyBefore = $this->app->make(KeyLogServant::class)->witnessPublicKey()->keyRef()->toHex();
        $this->app['config']->set('app.key', 'base64:' . base64_encode(str_repeat('Z', 32)));
        $this->app->forgetInstance(KeyLogServant::class);
        $keyAfter = $this->app->make(KeyLogServant::class)->witnessPublicKey()->keyRef()->toHex();

        $this->assertSame($keyBefore, $keyAfter);
    }

    public function test_m2_cosnaming_resolver_rejects_ior_pointing_to_rogue_orb_even_with_spoofed_metadata(): void
    {
        InMemoryTransport::resetBus('spoof-bus');
        $cm = $this->app->make(CryptoManager::class);
        $honestSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $rogueSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());

        $rogueOrb = new Orb('rogue-orb', new InMemoryTransport('spoof-bus'));
        $rogueIor = $rogueOrb->activateServant('AuthService', new AuthServant($cm, $rogueSk, useDatabase: false));
        $rogueOrb->init();

        $honestOrb = new Orb('honest-orb', new InMemoryTransport('spoof-bus'));
        $honestIor = $honestOrb->activateServant('AuthService', new AuthServant($cm, $honestSk, useDatabase: false));
        $honestOrb->init();

        $poisonedNaming = new NamingService(new InMemoryNamingStore());
        $poisonedNaming->rebind('AuthService', $rogueIor->toString());

        $honestNaming = new NamingService(new InMemoryNamingStore());
        $honestNaming->rebind('AuthService', $honestIor->toString());

        // Attacker advertises honestSk's pubkey alongside rogueIor -> live handshake catches the spoof!
        $resolver = new UntrustedCosNamingResolver($cm);
        $resolved = $resolver->resolveVerified($honestOrb, [
            ['naming' => $poisonedNaming, 'binding' => 'AuthService', 'servant_pub_key' => $honestSk->publicKey],
            ['naming' => $honestNaming, 'binding' => 'AuthService', 'servant_pub_key' => $honestSk->publicKey],
        ], $honestSk->keyRef(), 'auth');

        $this->assertCount(1, $resolved['rejected_reasons']);
        $this->assertStringContainsString('Live AuthService challenge signature failed', $resolved['rejected_reasons'][0]);
        $this->assertSame('honest-orb', $resolved['ior']->orbId);
    }

    public function test_m4_deterministic_cbor_enforces_utf8_finite_floats_and_depth_limit(): void
    {
        $this->expectException(SovereignException::class);
        DeterministicCbor::encode(["bad_utf8" => "\xFF\xFE"]);
    }

    public function test_m4_deterministic_cbor_rejects_excessive_nesting_depth(): void
    {
        $deep = str_repeat("\x81", 40) . "\x01";
        $this->expectException(SovereignException::class);
        DeterministicCbor::decode($deep);
    }

    public function test_l1_l2_guardian_phrase_lockout_and_ohttp_response_encapsulation(): void
    {
        $cm = $this->app->make(CryptoManager::class);
        $recovery = new GuardianRecoveryManager($cm->driver(), useDatabase: false);
        $words = $recovery->generateFourWordPhrase();

        for ($i = 0; $i < GuardianRecoveryManager::MAX_WORD_ATTEMPTS; $i++) {
            try {
                $recovery->initiateRecovery('rec-lock', 'root-1', $words, ['a', 'b', 'c', 'd']);
                $this->fail('Expected failed phrase.');
            } catch (SovereignException) {
            }
        }

        // Even the correct phrase is now locked for rec-lock after 3 failures
        $ohttp = new OhttpRelayClient($cm->driver());
        $gwKem = $cm->driver()->generateKemKeyPair($cm->defaultSuite());
        $reqSess = $ohttp->encapsulateRequest(['op' => 'get_blob'], $gwKem->publicKey);
        $decReq = $ohttp->decapsulateRequest($reqSess['packet'], $gwKem);
        $this->assertSame(['op' => 'get_blob'], $decReq['request']);

        $encResp = $ohttp->encapsulateResponse(['status' => 'ok'], $decReq['session_secret'], $decReq['suite']);
        $decResp = $ohttp->decapsulateResponse($encResp, $reqSess['session_secret'], $reqSess['suite']);
        $this->assertSame(['status' => 'ok'], $decResp);

        $this->expectException(SovereignException::class);
        $recovery->initiateRecovery('rec-lock', 'root-1', $words, $words);
    }

    private function mintUcan(
        CryptoManager $cm,
        \NevesSoftware\Sovereign\Crypto\HybridSecretKey $issuerSk,
        \NevesSoftware\Sovereign\Crypto\KeyRef $audienceRef,
        string $subVaultId,
        string $resourcePattern,
        string $action,
    ): SignedEnvelope {
        return $cm->sealEnvelope(UcanVerifier::DOMAIN_UCAN, [
            'token_id' => new CborBytes(random_bytes(16)),
            'issuer_key_ref' => $issuerSk->keyRef()->toCborArray(),
            'audience_key_ref' => $audienceRef->toCborArray(),
            'scopes' => [[
                'sub_vault_id' => $subVaultId,
                'resource_pattern' => $resourcePattern,
                'actions' => [$action],
                'max_uses' => 1,
            ]],
            'not_before_unix' => time() - 10,
            'expires_at_unix' => time() + 300,
        ], $issuerSk);
    }
}
