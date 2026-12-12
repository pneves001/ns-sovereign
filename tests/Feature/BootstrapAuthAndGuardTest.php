<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Feature;

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use NevesSoftware\Orb\Core\ObjectProxy;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\Transport\InMemoryTransport;
use NevesSoftware\Sovereign\Auth\SovereignUser;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\KeyHierarchy;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Servants\AuthServant;
use NevesSoftware\Sovereign\Tests\TestCase;

final class BootstrapAuthAndGuardTest extends TestCase
{
    public function test_three_independent_relying_party_orbs_authenticate_with_unlinkable_pairwise_dids(): void
    {
        InMemoryTransport::resetBus('sovereign-auth-bus');

        $cm = $this->app->make(CryptoManager::class);
        $hierarchy = new KeyHierarchy($cm->driver());
        $masterSeed = random_bytes(32);

        $authOrb = new Orb('auth-orb-1', new InMemoryTransport('sovereign-auth-bus'));
        $authSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $authServant = new AuthServant($cm, $authSk, useDatabase: false);
        $authIor = $authOrb->activateServant('AuthService', $authServant);
        $authOrb->init();

        $origins = [
            'https://app-one.test',
            'https://app-two.test',
            'https://app-three.test',
        ];
        $seenDids = [];

        foreach ($origins as $idx => $origin) {
            $rpOrb = new Orb("rp-orb-{$idx}", new InMemoryTransport('sovereign-auth-bus'));
            $rpOrb->init();
            $proxy = new ObjectProxy($rpOrb, $authIor);

            $challengeWire = $proxy->invoke('request_challenge', [$origin, 1]);
            $challengeEnv = SignedEnvelope::fromWireArray($challengeWire);
            $this->assertTrue($cm->verifyEnvelope($challengeEnv, $authSk->publicKey, AuthServant::DOMAIN_CHALLENGE));

            $pairwise = $hierarchy->derivePairwiseIdentity($masterSeed, $origin);
            $seenDids[] = $pairwise['did'];

            $responseEnv = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
                'challenge_hash' => new CborBytes($challengeEnv->contentHash()),
                'pairwise_did' => $pairwise['did'],
                'tls_origin' => $origin,
                'webauthn_assertion' => null,
                'witness_receipts' => [],
            ], $pairwise['secretKey']);

            $verified = $proxy->invoke('verify_auth', [
                $responseEnv->toWireArray(),
                $pairwise['publicKey']->toWireArray(),
            ]);
            $this->assertTrue($verified);
        }

        // Zero shared user IDs across the 3 relying parties
        $this->assertCount(3, array_unique($seenDids));
    }

    public function test_laravel_sovereign_auth_guard_authenticates_origin_bound_request(): void
    {
        $this->app['config']->set('auth.guards.sovereign', ['driver' => 'sovereign']);

        Route::middleware('auth:sovereign')->get('/sovereign/profile', function () {
            /** @var SovereignUser $user */
            $user = Auth::guard('sovereign')->user();

            return response()->json([
                'did' => $user->pairwiseDid,
                'key_ref' => $user->keyRefHex,
            ]);
        });

        $cm = $this->app->make(CryptoManager::class);
        $authServant = $this->app->make(AuthServant::class);
        $hierarchy = new KeyHierarchy($cm->driver());

        $origin = 'http://localhost';
        $challengeWire = $authServant->requestChallenge($origin, 1);
        $challengeEnv = SignedEnvelope::fromWireArray($challengeWire);
        $pairwise = $hierarchy->derivePairwiseIdentity(random_bytes(32), $origin);

        $responseEnv = $cm->sealEnvelope(AuthServant::DOMAIN_RESPONSE, [
            'challenge_hash' => new CborBytes($challengeEnv->contentHash()),
            'pairwise_did' => $pairwise['did'],
            'tls_origin' => $origin,
            'webauthn_assertion' => null,
            'witness_receipts' => [],
        ], $pairwise['secretKey']);

        $token = base64_encode(json_encode([
            'envelope' => $responseEnv->toWireArray(),
            'public_key' => $pairwise['publicKey']->toWireArray(),
        ], JSON_THROW_ON_ERROR));

        $res = $this->withHeaders(['Authorization' => "Sovereign {$token}"])
            ->getJson('/sovereign/profile');

        $res->assertStatus(200)
            ->assertJsonPath('did', $pairwise['did']);
    }
}
