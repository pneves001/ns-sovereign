<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

/**
 * Coordinates the active CryptoDriverInterface, Canonical Signing Rule
 * (Deterministic CBOR + BLAKE3(domain || 0x00 || cbor)), and SignedEnvelopes.
 */
final class CryptoManager
{
    public function __construct(
        private readonly CryptoDriverInterface $driver,
        private readonly AlgorithmSuite $defaultSuite = AlgorithmSuite::HYBRID_STANDARD_V1,
    ) {
    }

    public function driver(): CryptoDriverInterface
    {
        return $this->driver;
    }

    public function defaultSuite(): AlgorithmSuite
    {
        return $this->defaultSuite;
    }

    /**
     * Canonical Serialization & Signing Rule:
     * 1. Encode inner payload using Deterministic CBOR (RFC 8949 Sec 4.2)
     * 2. digest = BLAKE3(domain_separator || 0x00 || canonical_cbor_bytes)
     * 3. Sign digest with classical + PQC keys
     *
     * @param  array<mixed>  $payload
     */
    public function sealEnvelope(string $domainSeparator, array $payload, HybridSecretKey $secretKey): SignedEnvelope
    {
        $canonicalCbor = DeterministicCbor::encode($payload);
        $digest = $this->driver->blake3($domainSeparator . "\x00" . $canonicalCbor);
        $sig = $this->driver->signDigest($digest, $secretKey);

        return new SignedEnvelope($domainSeparator, $canonicalCbor, $sig);
    }

    public function verifyEnvelope(SignedEnvelope $envelope, HybridPublicKey $publicKey, ?string $expectedDomain = null): bool
    {
        if ($expectedDomain !== null && $envelope->domainSeparator !== $expectedDomain) {
            return false;
        }

        // Enforce strict RFC 8949 canonical CBOR before trusting payload
        try {
            $decoded = DeterministicCbor::decode($envelope->canonicalPayload);
            if (DeterministicCbor::encode($decoded) !== $envelope->canonicalPayload) {
                return false;
            }
        } catch (\Throwable) {
            return false;
        }

        $digest = $this->driver->blake3($envelope->domainSeparator . "\x00" . $envelope->canonicalPayload);

        return $this->driver->verifyDigest($digest, $envelope->signature, $publicKey);
    }
}
