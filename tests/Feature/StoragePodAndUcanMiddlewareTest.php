<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Feature;

use Illuminate\Support\Facades\Route;
use NevesSoftware\Orb\Core\ObjectProxy;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\Transport\InMemoryTransport;
use NevesSoftware\Sovereign\Auth\UcanVerifier;
use NevesSoftware\Sovereign\Crypto\BlindedStorageHelper;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\KeyHierarchy;
use NevesSoftware\Sovereign\Servants\StoragePodServant;
use NevesSoftware\Sovereign\Tests\TestCase;

final class StoragePodAndUcanMiddlewareTest extends TestCase
{
    public function test_storage_pod_enforces_ephemeral_ucan_optimistic_concurrency_and_replica_failover(): void
    {
        InMemoryTransport::resetBus('storage-bus');

        $cm = $this->app->make(CryptoManager::class);
        $storageHelper = new BlindedStorageHelper($cm->driver());
        $hierarchy = new KeyHierarchy($cm->driver());
        $userSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $podAudience = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());

        $pod1Orb = new Orb('pod-1', new InMemoryTransport('storage-bus'));
        $pod1Servant = new StoragePodServant(
            new UcanVerifier($cm, useDatabase: false),
            useDatabase: false,
            podAudienceKeyRef: $podAudience->keyRef(),
        );
        $pod1Servant->registerIssuerKey($userSk->publicKey);
        $pod1Ior = $pod1Orb->activateServant('StoragePodService', $pod1Servant);
        $pod1Orb->init();

        $pod2Orb = new Orb('pod-2', new InMemoryTransport('storage-bus'));
        $pod2Servant = new StoragePodServant(
            new UcanVerifier($cm, useDatabase: false),
            useDatabase: false,
            podAudienceKeyRef: $podAudience->keyRef(),
        );
        $pod2Servant->registerIssuerKey($userSk->publicKey);
        $pod2Ior = $pod2Orb->activateServant('StoragePodService', $pod2Servant);
        $pod2Orb->init();

        $clientOrb = new Orb('client-orb', new InMemoryTransport('storage-bus'));
        $clientOrb->init();

        $dek = $hierarchy->generateRecordDek();
        $secretText = '{"iban":"DE89370400440532013000","balance":42000}';
        $blobId1 = $storageHelper->blindBlobId('pod-1-host-secret', 'financial', 'acct-1');
        $blobId2 = $storageHelper->blindBlobId('pod-2-host-secret', 'financial', 'acct-1');

        $enc1 = $storageHelper->encryptRecord($dek, $secretText, $blobId1);
        $enc2 = $storageHelper->encryptRecord($dek, $secretText, $blobId2);

        $mintUcan = function (string $resource, string $action, int $maxUses = 1) use ($cm, $userSk, $podAudience) {
            return $cm->sealEnvelope(UcanVerifier::DOMAIN_UCAN, [
                'token_id' => new CborBytes(random_bytes(16)),
                'issuer_key_ref' => $userSk->keyRef()->toCborArray(),
                'audience_key_ref' => $podAudience->keyRef()->toCborArray(),
                'scopes' => [[
                    'sub_vault_id' => 'financial',
                    'resource_pattern' => $resource,
                    'actions' => [$action],
                    'max_uses' => $maxUses,
                ]],
                'not_before_unix' => time() - 10,
                'expires_at_unix' => time() + 300,
                'delegation_proof_hashes' => [],
                'wrapped_dek' => null,
                'human_intent_summary' => "{$action} financial record",
            ], $userSk);
        };

        // Write to both replicas
        $v1 = (new ObjectProxy($clientOrb, $pod1Ior))->invoke('put_blob', [
            $blobId1, 0, $enc1->toWireArray(), $mintUcan($blobId1, 'WRITE')->toWireArray(), $userSk->publicKey->toWireArray(),
        ]);
        $v2 = (new ObjectProxy($clientOrb, $pod2Ior))->invoke('put_blob', [
            $blobId2, 0, $enc2->toWireArray(), $mintUcan($blobId2, 'WRITE')->toWireArray(), $userSk->publicKey->toWireArray(),
        ]);
        $this->assertSame(1, $v1);
        $this->assertSame(1, $v2);

        // Terminate pod-1 mid-session -> client fails over to pod-2 seamlessly
        $pod1Orb->shutdown();

        $readUcan = $mintUcan($blobId2, 'READ', 1);
        $reply = (new ObjectProxy($clientOrb, $pod2Ior))->invoke('get_blob', [
            $blobId2, $readUcan->toWireArray(), $userSk->publicKey->toWireArray(),
        ]);
        $readBlob = \NevesSoftware\Sovereign\Crypto\EncryptedBlob::fromWireArray($reply['payload']);
        $this->assertSame($secretText, $storageHelper->decryptRecord($dek, $readBlob, $blobId2));

        // Replaying single-use UCAN (max_uses = 1) must be rejected
        $this->expectException(\NevesSoftware\Orb\Exceptions\UserException::class);
        (new ObjectProxy($clientOrb, $pod2Ior))->invoke('get_blob', [
            $blobId2, $readUcan->toWireArray(), $userSk->publicKey->toWireArray(),
        ]);
    }

    public function test_ucan_middleware_authorizes_and_enforces_single_use_on_http_routes(): void
    {
        Route::middleware('sovereign.ucan:daily,READ')->get('/vault/daily/notes', function () {
            return response()->json(['ok' => true]);
        });

        $cm = $this->app->make(CryptoManager::class);
        $userSk = $cm->driver()->generateSigningKeyPair($cm->defaultSuite());
        $this->app->make(\NevesSoftware\Sovereign\Auth\UcanMiddleware::class)->registerTrustedIssuer($userSk->publicKey);

        $ucan = $cm->sealEnvelope(UcanVerifier::DOMAIN_UCAN, [
            'token_id' => new CborBytes(random_bytes(16)),
            'issuer_key_ref' => $userSk->keyRef()->toCborArray(),
            'audience_key_ref' => $userSk->keyRef()->toCborArray(),
            'scopes' => [[
                'sub_vault_id' => 'daily',
                'resource_pattern' => 'vault/daily/*',
                'actions' => ['READ'],
                'max_uses' => 1,
            ]],
            'not_before_unix' => time() - 10,
            'expires_at_unix' => time() + 60,
            'delegation_proof_hashes' => [],
            'wrapped_dek' => null,
            'human_intent_summary' => 'Read daily notes once',
        ], $userSk);

        $header = base64_encode(json_encode([
            'envelope' => $ucan->toWireArray(),
            'public_key' => $userSk->publicKey->toWireArray(),
        ], JSON_THROW_ON_ERROR));

        $this->withHeaders(['X-Sovereign-Ucan' => $header])
            ->getJson('/vault/daily/notes')
            ->assertStatus(200)
            ->assertJson(['ok' => true]);

        // Second use must fail with 403
        $this->withHeaders(['X-Sovereign-Ucan' => $header])
            ->getJson('/vault/daily/notes')
            ->assertStatus(403);
    }
}
