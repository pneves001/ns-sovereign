<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Key Hierarchy & Compartmentalized Sub-Vault Derivation:
 * - Root Pre-Rotation Key (SLH-DSA)
 * - Device Signing Key (Ed25519 + ML-DSA-65/87)
 * - Pairwise Service Keys (did:peer) per relying-party origin
 * - Compartmentalized Sub-Vault Keys (daily, social, financial, medical, identity)
 * - Duress Decoy Vault derivation
 */
final class KeyHierarchy
{
    public const STANDARD_SUB_VAULTS = [
        'daily',
        'social',
        'financial',
        'medical',
        'identity',
    ];

    public function __construct(
        private readonly CryptoDriverInterface $crypto,
    ) {
    }

    public function generateRootKey(
        AlgorithmSuite $suite = AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1,
        ?string $seed = null,
    ): HybridSecretKey {
        if (! $suite->isRootPreRotationSuite()) {
            throw new SovereignException("Root key must use an SLH-DSA suite, got [{$suite->value}].");
        }

        return $this->crypto->generateSigningKeyPair($suite, $seed);
    }

    public function generateDeviceKey(
        AlgorithmSuite $suite = AlgorithmSuite::HYBRID_STANDARD_V1,
        ?string $seed = null,
    ): HybridSecretKey {
        if ($suite->isRootPreRotationSuite()) {
            throw new SovereignException('Device operational key must use a hybrid Ed25519+ML-DSA suite.');
        }

        return $this->crypto->generateSigningKeyPair($suite, $seed);
    }

    /**
     * Derive a deterministic, unlinkable pairwise service keypair and did:peer identifier
     * per service origin so no two relying parties share a user identifier.
     *
     * @return array{did: string, secretKey: HybridSecretKey, publicKey: HybridPublicKey}
     */
    public function derivePairwiseIdentity(
        string $masterSeed,
        string $tlsOrigin,
        AlgorithmSuite $suite = AlgorithmSuite::HYBRID_STANDARD_V1,
    ): array {
        $pairwiseSeed = $this->crypto->hkdfSha3(
            $masterSeed,
            $tlsOrigin,
            'sovereign.v1.pairwise_did',
            32
        );
        $secretKey = $this->crypto->generateSigningKeyPair($suite, $pairwiseSeed);
        $did = 'did:peer:0z' . rtrim(strtr(base64_encode($secretKey->keyRef()->blake3Hash), '+/', '-_'), '=');

        return [
            'did' => $did,
            'secretKey' => $secretKey,
            'publicKey' => $secretKey->publicKey,
        ];
    }

    /**
     * Derive an isolated 32-byte Sub-Vault Key. Compromising `daily` never exposes
     * `medical`, `financial`, or `identity` keys.
     */
    public function deriveSubVaultKey(string $masterVaultSeed, string $subVaultId): string
    {
        if ($subVaultId === '') {
            throw new SovereignException('Sub-vault ID cannot be empty.');
        }

        return $this->crypto->hkdfSha3(
            $masterVaultSeed,
            '',
            "sovereign.v1.sub_vault.{$subVaultId}",
            32
        );
    }

    /**
     * Derive a plausible duress decoy sub-vault seed + blinded prefix from a duress passphrase.
     *
     * @return array{decoy_seed: string, sub_vault_blinded_prefix: string}
     */
    public function deriveDuressVault(string $masterSalt, string $duressPassphrase): array
    {
        $decoySeed = $this->crypto->argon2id($duressPassphrase, $masterSalt . ':duress', 32);
        $prefix = $this->crypto->hkdfSha3($decoySeed, '', 'sovereign.v1.duress_prefix', 16);

        return [
            'decoy_seed' => $decoySeed,
            'sub_vault_blinded_prefix' => bin2hex($prefix),
        ];
    }

    public function generateRecordDek(): string
    {
        return random_bytes(32);
    }

    /**
     * Wrap a per-record 256-bit DEK with a Sub-Vault Key.
     *
     * @return array{nonce: string, wrapped_dek: string}
     */
    public function wrapDekWithSubVaultKey(
        string $subVaultKey,
        string $dek,
        AlgorithmSuite $suite = AlgorithmSuite::HYBRID_STANDARD_V1,
    ): array {
        $nonce = random_bytes($suite->aeadNonceBytes());
        $wrapped = $this->crypto->aeadEncrypt($suite, $subVaultKey, $nonce, $dek, 'sovereign.v1.dek_wrap');

        return [
            'nonce' => $nonce,
            'wrapped_dek' => $wrapped,
        ];
    }

    public function unwrapDekWithSubVaultKey(
        string $subVaultKey,
        string $nonce,
        string $wrappedDek,
        AlgorithmSuite $suite = AlgorithmSuite::HYBRID_STANDARD_V1,
    ): string {
        return $this->crypto->aeadDecrypt($suite, $subVaultKey, $nonce, $wrappedDek, 'sovereign.v1.dek_wrap');
    }
}
