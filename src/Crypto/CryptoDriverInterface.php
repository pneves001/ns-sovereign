<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

interface CryptoDriverInterface
{
    public function driverName(): string;

    public function isPostQuantumSecure(): bool;

    public function blake3(string $data, int $length = 32): string;

    public function hkdfSha3(string $ikm, string $salt, string $info, int $length = 32): string;

    public function argon2id(string $passphrase, string $salt, int $length = 32): string;

    public function aeadEncrypt(
        AlgorithmSuite $suite,
        string $key,
        string $nonce,
        string $plaintext,
        string $associatedData = '',
    ): string;

    public function aeadDecrypt(
        AlgorithmSuite $suite,
        string $key,
        string $nonce,
        string $ciphertext,
        string $associatedData = '',
    ): string;

    public function generateSigningKeyPair(AlgorithmSuite $suite, ?string $seed = null): HybridSecretKey;

    public function signDigest(string $digest, HybridSecretKey $secretKey): HybridSignature;

    public function verifyDigest(string $digest, HybridSignature $signature, HybridPublicKey $publicKey): bool;

    public function generateKemKeyPair(AlgorithmSuite $suite, ?string $seed = null): HybridSecretKey;

    public function kemEncapsulate(HybridPublicKey $recipientPublicKey, string $dek): HybridKemCiphertext;

    public function kemDecapsulate(HybridKemCiphertext $ciphertext, HybridSecretKey $recipientSecretKey): string;
}
