<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Crypto\BlindedStorageHelper;
use NevesSoftware\Sovereign\Crypto\KeyHierarchy;
use NevesSoftware\Sovereign\Crypto\SodiumHybridCryptoDriver;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use PHPUnit\Framework\TestCase;

final class KeyHierarchyAndSubVaultTest extends TestCase
{
    public function test_pairwise_did_is_unlinkable_across_origins_and_sub_vaults_are_isolated(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $hierarchy = new KeyHierarchy($driver);
        $seed = random_bytes(32);

        $siteA = $hierarchy->derivePairwiseIdentity($seed, 'https://alpha.example.com');
        $siteB = $hierarchy->derivePairwiseIdentity($seed, 'https://beta.example.com');

        $this->assertStringStartsWith('did:peer:0z', $siteA['did']);
        $this->assertNotSame($siteA['did'], $siteB['did']);
        $this->assertFalse($siteA['publicKey']->keyRef()->equals($siteB['publicKey']->keyRef()));

        $dailyKey = $hierarchy->deriveSubVaultKey($seed, 'daily');
        $medicalKey = $hierarchy->deriveSubVaultKey($seed, 'medical');
        $this->assertNotSame($dailyKey, $medicalKey);

        $dek = $hierarchy->generateRecordDek();
        $wrapped = $hierarchy->wrapDekWithSubVaultKey($medicalKey, $dek);
        $this->assertSame($dek, $hierarchy->unwrapDekWithSubVaultKey($medicalKey, $wrapped['nonce'], $wrapped['wrapped_dek']));

        $this->expectException(SovereignException::class);
        $hierarchy->unwrapDekWithSubVaultKey($dailyKey, $wrapped['nonce'], $wrapped['wrapped_dek']);
    }

    public function test_blinded_blob_ids_and_fixed_padding_buckets_hide_host_correlation_and_size(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $storage = new BlindedStorageHelper($driver);

        $idHost1 = $storage->blindBlobId('host-1-secret', 'financial', 'tax-2026');
        $idHost2 = $storage->blindBlobId('host-2-secret', 'financial', 'tax-2026');
        $this->assertNotSame($idHost1, $idHost2);

        $dek = random_bytes(32);
        $blob = $storage->encryptRecord($dek, 'sensitive payload', $idHost1);
        $this->assertSame(4096, $blob->paddedBucketBytes);
        $this->assertGreaterThanOrEqual(4096, strlen($blob->ciphertext));
        $this->assertSame('sensitive payload', $storage->decryptRecord($dek, $blob, $idHost1));
    }
}
