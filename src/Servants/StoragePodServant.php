<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Servants;

use Illuminate\Contracts\Filesystem\Factory as FilesystemFactory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use NevesSoftware\Orb\Contracts\ServantInterface;
use NevesSoftware\Orb\Exceptions\SystemException;
use NevesSoftware\Orb\Exceptions\UserException;
use NevesSoftware\Sovereign\Auth\UcanVerifier;
use NevesSoftware\Sovereign\Crypto\EncryptedBlob;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Crypto\WireCodec;
use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * ns-orb Servant implementing IDL:Sovereign/StoragePodService:1.0.
 * Zero-Knowledge storage pod: stores only opaque AEAD EncryptedBlobs via
 * Laravel Flysystem, authorized purely by ephemeral UCAN SignedEnvelopes,
 * with optimistic concurrency control.
 */
final class StoragePodServant implements ServantInterface
{
    public const IDL_ID = 'IDL:Sovereign/StoragePodService:1.0';

    /** @var array<string, HybridPublicKey> Registered issuer public keys indexed by KeyRef hex */
    private array $trustedIssuers = [];

    /** @var array<string, array{version: int, prefix: string, owner_key_ref: string, blob: EncryptedBlob, deleted: bool, updated_at: int}> */
    private array $memoryBlobs = [];

    /** @var array<string, string> Map of sub_vault_blinded_prefix => owner_key_ref */
    private array $memoryPrefixOwners = [];

    public function __construct(
        private readonly UcanVerifier $ucanVerifier,
        private readonly ?FilesystemFactory $filesystemFactory = null,
        private readonly string $disk = 'local',
        private readonly string $storagePrefix = 'sovereign-blobs',
        private readonly bool $useDatabase = true,
        private readonly ?\NevesSoftware\Sovereign\Crypto\KeyRef $podAudienceKeyRef = null,
        private readonly bool $requireRegisteredIssuers = true,
    ) {
    }

    public function registerIssuerKey(HybridPublicKey $issuerPublicKey): void
    {
        $this->trustedIssuers[$issuerPublicKey->keyRef()->toHex()] = $issuerPublicKey;
    }

    public function interfaceId(): string
    {
        return self::IDL_ID;
    }

    public function dispatch(string $operation, array $arguments = [], array $context = []): mixed
    {
        $args = array_values($arguments);

        try {
            return match ($operation) {
                'put_blob' => $this->putBlob(
                    $args[0] ?? '',
                    (int) ($args[1] ?? 0),
                    (array) ($args[2] ?? []),
                    (array) ($args[3] ?? []),
                    isset($args[4]) && is_array($args[4]) ? $args[4] : null,
                ),
                'get_blob' => $this->getBlob(
                    $args[0] ?? '',
                    (array) ($args[1] ?? []),
                    isset($args[2]) && is_array($args[2]) ? $args[2] : null,
                ),
                'delete_blob' => $this->deleteBlob(
                    $args[0] ?? '',
                    (int) ($args[1] ?? 0),
                    (array) ($args[2] ?? []),
                    isset($args[3]) && is_array($args[3]) ? $args[3] : null,
                ),
                'list_blinded_changes' => $this->listBlindedChanges(
                    $args[0] ?? '',
                    (int) ($args[1] ?? 0),
                    (array) ($args[2] ?? []),
                    isset($args[3]) && is_array($args[3]) ? $args[3] : null,
                ),
                default => throw new SystemException(SystemException::BAD_OPERATION, "Unknown operation [{$operation}] on StoragePodService."),
            };
        } catch (SovereignException $e) {
            throw new UserException('IDL:Sovereign/StorageError:1.0', $e->getMessage(), ['reason' => $e->getMessage()]);
        }
    }

    /**
     * @param  array<string, mixed>  $blobWire
     * @param  array<string, mixed>  $ucanWire
     * @param  array<string, mixed>|null  $issuerPubWire
     */
    public function putBlob(
        mixed $blindedBlobId,
        int $expectedVersion,
        array $blobWire,
        array $ucanWire,
        ?array $issuerPubWire = null,
    ): int {
        $blobIdHex = $this->normalizeId($blindedBlobId);
        $ucanPayload = $this->authorizeUcan($ucanWire, $blobIdHex, 'WRITE', $issuerPubWire);
        $issuerHex = bin2hex(\NevesSoftware\Sovereign\Crypto\KeyRef::fromWireArray((array) ($ucanPayload['issuer_key_ref'] ?? []))->blake3Hash);

        $blob = EncryptedBlob::fromWireArray($blobWire);
        $prefix = $this->extractPrefix($blobIdHex, $ucanPayload);
        $now = time();

        if (! $this->useDatabase || ! $this->hasBlobsTable()) {
            if (isset($this->memoryPrefixOwners[$prefix]) && ! hash_equals($this->memoryPrefixOwners[$prefix], $issuerHex)) {
                throw new SovereignException('Unauthorized: sub-vault prefix belongs to another owner.');
            }
            $existing = $this->memoryBlobs[$blobIdHex] ?? null;
            if ($existing !== null && ! hash_equals($existing['owner_key_ref'], $issuerHex)) {
                throw new SovereignException('Unauthorized: blinded blob belongs to another owner.');
            }
            $currentVer = $existing['version'] ?? 0;
            if ($currentVer !== $expectedVersion) {
                throw new SovereignException("Optimistic concurrency conflict for blob [{$blobIdHex}]: expected v{$expectedVersion}, found v{$currentVer}.");
            }
            $newVersion = $currentVer + 1;
            $this->memoryPrefixOwners[$prefix] = $issuerHex;
            $this->memoryBlobs[$blobIdHex] = [
                'version' => $newVersion,
                'prefix' => $prefix,
                'owner_key_ref' => $issuerHex,
                'blob' => $blob,
                'deleted' => false,
                'updated_at' => $now,
            ];
            $this->writeDiskBlob($blobIdHex, $blob);

            return $newVersion;
        }

        return DB::transaction(function () use ($blobIdHex, $expectedVersion, $blob, $prefix, $issuerHex, $now): int {
            $prefixOwner = DB::table('sovereign_blobs')
                ->where('sub_vault_blinded_prefix', $prefix)
                ->where('owner_key_ref', '!=', '')
                ->value('owner_key_ref');
            if ($prefixOwner !== null && ! hash_equals((string) $prefixOwner, $issuerHex)) {
                throw new SovereignException('Unauthorized: sub-vault prefix belongs to another owner.');
            }

            $row = DB::table('sovereign_blobs')->where('blinded_blob_id', $blobIdHex)->lockForUpdate()->first();
            if ($row !== null && (string) ($row->owner_key_ref ?? '') !== '' && ! hash_equals((string) $row->owner_key_ref, $issuerHex)) {
                throw new SovereignException('Unauthorized: blinded blob belongs to another owner.');
            }

            $currentVer = $row !== null ? (int) $row->version : 0;

            if ($currentVer !== $expectedVersion) {
                throw new SovereignException("Optimistic concurrency conflict for blob [{$blobIdHex}]: expected v{$expectedVersion}, found v{$currentVer}.");
            }

            $newVersion = $currentVer + 1;
            $storagePath = $this->writeDiskBlob($blobIdHex, $blob);

            if ($row === null) {
                DB::table('sovereign_blobs')->insert([
                    'blinded_blob_id' => $blobIdHex,
                    'sub_vault_blinded_prefix' => $prefix,
                    'owner_key_ref' => $issuerHex,
                    'version' => $newVersion,
                    'suite' => $blob->suite->value,
                    'nonce_b64' => base64_encode($blob->nonce),
                    'storage_path' => $storagePath,
                    'associated_data_hash_hex' => bin2hex($blob->associatedDataHash),
                    'padded_bucket_bytes' => $blob->paddedBucketBytes,
                    'deleted' => false,
                    'updated_at_unix' => $now,
                    'created_at' => date('Y-m-d H:i:s'),
                    'updated_at' => date('Y-m-d H:i:s'),
                ]);
            } else {
                DB::table('sovereign_blobs')->where('id', $row->id)->update([
                    'owner_key_ref' => $issuerHex,
                    'version' => $newVersion,
                    'suite' => $blob->suite->value,
                    'nonce_b64' => base64_encode($blob->nonce),
                    'storage_path' => $storagePath,
                    'associated_data_hash_hex' => bin2hex($blob->associatedDataHash),
                    'padded_bucket_bytes' => $blob->paddedBucketBytes,
                    'deleted' => false,
                    'updated_at_unix' => $now,
                    'updated_at' => date('Y-m-d H:i:s'),
                ]);
            }

            return $newVersion;
        });
    }

    /**
     * @param  array<string, mixed>  $ucanWire
     * @param  array<string, mixed>|null  $issuerPubWire
     * @return array<string, mixed>
     */
    public function getBlob(
        mixed $blindedBlobId,
        array $ucanWire,
        ?array $issuerPubWire = null,
    ): array {
        $blobIdHex = $this->normalizeId($blindedBlobId);
        $ucanPayload = $this->authorizeUcan($ucanWire, $blobIdHex, 'READ', $issuerPubWire);
        $issuerHex = bin2hex(\NevesSoftware\Sovereign\Crypto\KeyRef::fromWireArray((array) ($ucanPayload['issuer_key_ref'] ?? []))->blake3Hash);

        if (! $this->useDatabase || ! $this->hasBlobsTable()) {
            $rec = $this->memoryBlobs[$blobIdHex] ?? null;
            if ($rec === null || $rec['deleted']) {
                throw new SovereignException("Blinded blob [{$blobIdHex}] not found.");
            }
            if (! hash_equals($rec['owner_key_ref'], $issuerHex)) {
                throw new SovereignException('Unauthorized: blinded blob belongs to another owner.');
            }

            return [
                'blinded_blob_id' => WireCodec::encodeBytes($this->rawOrHexBytes($blobIdHex)),
                'version' => $rec['version'],
                'payload' => $rec['blob']->toWireArray(),
                'stored_at_unix' => $rec['updated_at'],
            ];
        }

        $row = DB::table('sovereign_blobs')->where('blinded_blob_id', $blobIdHex)->first();
        if ($row === null || (bool) $row->deleted) {
            throw new SovereignException("Blinded blob [{$blobIdHex}] not found.");
        }
        if ((string) ($row->owner_key_ref ?? '') !== '' && ! hash_equals((string) $row->owner_key_ref, $issuerHex)) {
            throw new SovereignException('Unauthorized: blinded blob belongs to another owner.');
        }

        $ciphertext = $this->readDiskBlob((string) $row->storage_path);
        $blob = new EncryptedBlob(
            suite: \NevesSoftware\Sovereign\Crypto\AlgorithmSuite::from((string) $row->suite),
            nonce: base64_decode((string) $row->nonce_b64, true) ?: '',
            ciphertext: $ciphertext,
            associatedDataHash: hex2bin((string) $row->associated_data_hash_hex) ?: '',
            paddedBucketBytes: (int) $row->padded_bucket_bytes,
        );

        return [
            'blinded_blob_id' => WireCodec::encodeBytes($this->rawOrHexBytes($blobIdHex)),
            'version' => (int) $row->version,
            'payload' => $blob->toWireArray(),
            'stored_at_unix' => (int) $row->updated_at_unix,
        ];
    }

    /**
     * @param  array<string, mixed>  $ucanWire
     * @param  array<string, mixed>|null  $issuerPubWire
     */
    public function deleteBlob(
        mixed $blindedBlobId,
        int $expectedVersion,
        array $ucanWire,
        ?array $issuerPubWire = null,
    ): bool {
        $blobIdHex = $this->normalizeId($blindedBlobId);
        $ucanPayload = $this->authorizeUcan($ucanWire, $blobIdHex, 'DELETE', $issuerPubWire);
        $issuerHex = bin2hex(\NevesSoftware\Sovereign\Crypto\KeyRef::fromWireArray((array) ($ucanPayload['issuer_key_ref'] ?? []))->blake3Hash);
        $now = time();

        if (! $this->useDatabase || ! $this->hasBlobsTable()) {
            $rec = $this->memoryBlobs[$blobIdHex] ?? null;
            if ($rec === null || $rec['deleted'] || $rec['version'] !== $expectedVersion) {
                throw new SovereignException("Delete conflict or missing blob [{$blobIdHex}].");
            }
            if (! hash_equals($rec['owner_key_ref'], $issuerHex)) {
                throw new SovereignException('Unauthorized: blinded blob belongs to another owner.');
            }
            $this->memoryBlobs[$blobIdHex]['deleted'] = true;
            $this->memoryBlobs[$blobIdHex]['version'] = $rec['version'] + 1;
            $this->memoryBlobs[$blobIdHex]['updated_at'] = $now;
            $this->deleteDiskBlob("{$this->storagePrefix}/{$blobIdHex}.bin");

            return true;
        }

        return DB::transaction(function () use ($blobIdHex, $expectedVersion, $issuerHex, $now): bool {
            $row = DB::table('sovereign_blobs')->where('blinded_blob_id', $blobIdHex)->lockForUpdate()->first();
            if ($row === null || (bool) $row->deleted || (int) $row->version !== $expectedVersion) {
                throw new SovereignException("Delete conflict or missing blob [{$blobIdHex}].");
            }
            if ((string) ($row->owner_key_ref ?? '') !== '' && ! hash_equals((string) $row->owner_key_ref, $issuerHex)) {
                throw new SovereignException('Unauthorized: blinded blob belongs to another owner.');
            }

            $this->deleteDiskBlob((string) $row->storage_path);
            DB::table('sovereign_blobs')->where('id', $row->id)->update([
                'version' => (int) $row->version + 1,
                'deleted' => true,
                'updated_at_unix' => $now,
                'updated_at' => date('Y-m-d H:i:s'),
            ]);

            return true;
        });
    }

    /**
     * @param  array<string, mixed>  $ucanWire
     * @param  array<string, mixed>|null  $issuerPubWire
     * @return list<array<string, mixed>>
     */
    public function listBlindedChanges(
        mixed $subVaultBlindedPrefix,
        int $sinceUnix,
        array $ucanWire,
        ?array $issuerPubWire = null,
    ): array {
        $prefixHex = $this->normalizeId($subVaultBlindedPrefix);
        $ucanPayload = $this->authorizeUcan($ucanWire, $prefixHex, 'READ', $issuerPubWire);
        $issuerHex = bin2hex(\NevesSoftware\Sovereign\Crypto\KeyRef::fromWireArray((array) ($ucanPayload['issuer_key_ref'] ?? []))->blake3Hash);

        if (! $this->useDatabase || ! $this->hasBlobsTable()) {
            if (isset($this->memoryPrefixOwners[$prefixHex]) && ! hash_equals($this->memoryPrefixOwners[$prefixHex], $issuerHex)) {
                throw new SovereignException('Unauthorized: sub-vault prefix belongs to another owner.');
            }
            $changes = [];
            foreach ($this->memoryBlobs as $blobIdHex => $rec) {
                if ($rec['prefix'] === $prefixHex && $rec['updated_at'] >= $sinceUnix && hash_equals($rec['owner_key_ref'], $issuerHex)) {
                    $changes[] = [
                        'blinded_blob_id' => WireCodec::encodeBytes($this->rawOrHexBytes($blobIdHex)),
                        'version' => $rec['version'],
                        'deleted' => $rec['deleted'],
                        'updated_at_unix' => $rec['updated_at'],
                    ];
                }
            }

            return $changes;
        }

        return DB::table('sovereign_blobs')
            ->where('sub_vault_blinded_prefix', $prefixHex)
            ->where('owner_key_ref', $issuerHex)
            ->where('updated_at_unix', '>=', $sinceUnix)
            ->orderBy('updated_at_unix')
            ->get()
            ->map(fn (object $row): array => [
                'blinded_blob_id' => WireCodec::encodeBytes($this->rawOrHexBytes((string) $row->blinded_blob_id)),
                'version' => (int) $row->version,
                'deleted' => (bool) $row->deleted,
                'updated_at_unix' => (int) $row->updated_at_unix,
            ])
            ->all();
    }

    /**
     * Dump all stored ciphertext payloads for storage-collusion verification tests.
     *
     * @return array<string, string>
     */
    public function dumpRawStoredPayloads(): array
    {
        $dump = [];
        if ($this->filesystemFactory !== null) {
            $disk = $this->filesystemFactory->disk($this->disk);
            foreach ($disk->files($this->storagePrefix) as $file) {
                $dump[$file] = (string) $disk->get($file);
            }
        }
        foreach ($this->memoryBlobs as $id => $rec) {
            $dump["memory:{$id}"] = $rec['blob']->ciphertext;
        }

        return $dump;
    }

    /**
     * @param  array<string, mixed>  $ucanWire
     * @param  array<string, mixed>|null  $issuerPubWire
     * @return array<string, mixed>
     */
    private function authorizeUcan(array $ucanWire, string $resource, string $action, ?array $issuerPubWire): array
    {
        $envelope = SignedEnvelope::fromWireArray($ucanWire);
        $issuerRefHex = $envelope->signature->signerKeyRef->toHex();
        $issuerPub = $this->trustedIssuers[$issuerRefHex] ?? null;

        if ($issuerPub === null && ! $this->requireRegisteredIssuers && $issuerPubWire !== null) {
            $candidate = HybridPublicKey::fromWireArray($issuerPubWire);
            if ($candidate->keyRef()->equals($envelope->signature->signerKeyRef)) {
                $issuerPub = $candidate;
            }
        }

        if ($issuerPub === null) {
            throw new SovereignException("Untrusted or unregistered UCAN issuer [{$issuerRefHex}].");
        }

        $payload = $envelope->decodePayload();
        $scopes = (array) ($payload['scopes'] ?? []);
        if ($scopes === []) {
            throw new SovereignException('UCAN contains no scopes.');
        }

        $lastError = null;
        foreach ($scopes as $scope) {
            $subVault = (string) ($scope['sub_vault_id'] ?? '');
            if ($subVault === '') {
                continue;
            }
            try {
                $verified = $this->ucanVerifier->verify(
                    ucanEnvelope: $envelope,
                    issuerPublicKey: $issuerPub,
                    requiredSubVaultId: $subVault,
                    requiredResource: $resource,
                    requiredAction: $action,
                    expectedAudience: $this->podAudienceKeyRef,
                );
                $this->trustedIssuers[$issuerRefHex] = $issuerPub;

                return $verified;
            } catch (SovereignException $e) {
                $lastError = $e;
            }
        }

        throw $lastError ?? new SovereignException("UCAN does not authorize [{$action}] on [{$resource}].");
    }

    private function normalizeId(mixed $id): string
    {
        $decoded = WireCodec::decodeBytes($id);
        if (ctype_xdigit($decoded) && strlen($decoded) >= 16) {
            return strtolower($decoded);
        }

        return bin2hex($decoded);
    }

    private function rawOrHexBytes(string $hex): string
    {
        $bin = @hex2bin($hex);

        return $bin !== false ? $bin : $hex;
    }

    /**
     * @param  array<string, mixed>  $ucanPayload
     */
    private function extractPrefix(string $blobIdHex, array $ucanPayload): string
    {
        if (! empty($ucanPayload['sub_vault_blinded_prefix'])) {
            return (string) $ucanPayload['sub_vault_blinded_prefix'];
        }

        return substr($blobIdHex, 0, 16);
    }

    private function writeDiskBlob(string $blobIdHex, EncryptedBlob $blob): string
    {
        $path = "{$this->storagePrefix}/{$blobIdHex}.bin";
        if ($this->filesystemFactory !== null) {
            $this->filesystemFactory->disk($this->disk)->put($path, $blob->ciphertext);
        }

        return $path;
    }

    private function readDiskBlob(string $path): string
    {
        if ($this->filesystemFactory === null) {
            throw new SovereignException('Flysystem factory not configured.');
        }

        $content = $this->filesystemFactory->disk($this->disk)->get($path);
        if ($content === null) {
            throw new SovereignException("Stored ciphertext missing at [{$path}].");
        }

        return $content;
    }

    private function deleteDiskBlob(string $path): void
    {
        if ($this->filesystemFactory !== null) {
            $this->filesystemFactory->disk($this->disk)->delete($path);
        }
    }

    private function hasBlobsTable(): bool
    {
        try {
            return Schema::hasTable('sovereign_blobs');
        } catch (\Throwable) {
            return false;
        }
    }
}
