<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Zero-Knowledge Storage Pod client-side helpers:
 * - Per-host blinded blob IDs: HMAC-SHA3-256(host_secret, record_id)
 * - Fixed-size padding buckets (4KB, 16KB, 64KB, 256KB, 1MB)
 * - Per-record AEAD encryption with length-framed padding
 */
final class BlindedStorageHelper
{
    public const DEFAULT_BUCKETS = [4096, 16384, 65536, 262144, 1048576];

    public function __construct(
        private readonly CryptoDriverInterface $crypto,
    ) {
    }

    public function blindBlobId(string $hostSecret, string $subVaultId, string $recordId): string
    {
        $prefix = $this->subVaultBlindedPrefix($hostSecret, $subVaultId);
        $mac = hash_hmac('sha3-256', "{$subVaultId}\x00{$recordId}", $hostSecret, true);

        return $prefix . substr(bin2hex($mac), 0, 48);
    }

    public function subVaultBlindedPrefix(string $hostSecret, string $subVaultId): string
    {
        return substr(bin2hex(hash_hmac('sha3-256', "prefix\x00{$subVaultId}", $hostSecret, true)), 0, 16);
    }

    /**
     * Pad plaintext to a fixed bucket size with a 4-byte length header + random padding.
     *
     * @param  list<int>  $buckets
     * @return array{padded: string, bucketBytes: int}
     */
    public function padToBucket(string $plaintext, array $buckets = self::DEFAULT_BUCKETS): array
    {
        $len = strlen($plaintext);
        $needed = 4 + $len;

        $bucketBytes = null;
        foreach ($buckets as $candidate) {
            if ($candidate >= $needed) {
                $bucketBytes = $candidate;
                break;
            }
        }

        if ($bucketBytes === null) {
            // Round up to next multiple of largest bucket
            $largest = max($buckets);
            $bucketBytes = (int) (ceil($needed / $largest) * $largest);
        }

        $padLen = $bucketBytes - $needed;
        $padded = pack('N', $len) . $plaintext . ($padLen > 0 ? random_bytes($padLen) : '');

        return [
            'padded' => $padded,
            'bucketBytes' => $bucketBytes,
        ];
    }

    public function unpadFromBucket(string $padded): string
    {
        if (strlen($padded) < 4) {
            throw new SovereignException('Invalid padded blob frame.');
        }

        $unpacked = unpack('Nlen', substr($padded, 0, 4));
        $len = (int) ($unpacked['len'] ?? -1);
        if ($len < 0 || (4 + $len) > strlen($padded)) {
            throw new SovereignException('Corrupted padded blob length header.');
        }

        return substr($padded, 4, $len);
    }

    public function encryptRecord(
        string $dek,
        string $plaintext,
        string $blindedBlobId,
        AlgorithmSuite $suite = AlgorithmSuite::HYBRID_STANDARD_V1,
        array $buckets = self::DEFAULT_BUCKETS,
    ): EncryptedBlob {
        $frame = $this->padToBucket($plaintext, $buckets);
        $nonce = random_bytes($suite->aeadNonceBytes());
        $aadHash = $this->crypto->blake3("sovereign.v1.blob_aad\x00{$blindedBlobId}");
        $ciphertext = $this->crypto->aeadEncrypt($suite, $dek, $nonce, $frame['padded'], $aadHash);

        return new EncryptedBlob(
            suite: $suite,
            nonce: $nonce,
            ciphertext: $ciphertext,
            associatedDataHash: $aadHash,
            paddedBucketBytes: $frame['bucketBytes'],
        );
    }

    public function decryptRecord(string $dek, EncryptedBlob $blob, string $blindedBlobId): string
    {
        $expectedAad = $this->crypto->blake3("sovereign.v1.blob_aad\x00{$blindedBlobId}");
        if (! hash_equals($expectedAad, $blob->associatedDataHash)) {
            throw new SovereignException('Blob associated data hash mismatch.');
        }

        $padded = $this->crypto->aeadDecrypt(
            $blob->suite,
            $dek,
            $blob->nonce,
            $blob->ciphertext,
            $blob->associatedDataHash,
        );

        return $this->unpadFromBucket($padded);
    }
}
