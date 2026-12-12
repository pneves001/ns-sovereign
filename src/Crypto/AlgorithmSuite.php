<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

/**
 * Explicit AlgorithmSuiteId registry matching idl/sovereign.idl for crypto-agility.
 */
enum AlgorithmSuite: string
{
    case HYBRID_STANDARD_V1 = 'SUITE_HYBRID_STANDARD_V1';
    case HYBRID_HIGH_V1 = 'SUITE_HYBRID_HIGH_V1';
    case PQ_ROOT_SLHDSA_128S_V1 = 'SUITE_PQ_ROOT_SLHDSA_128S_V1';
    case PQ_ROOT_SLHDSA_256S_V1 = 'SUITE_PQ_ROOT_SLHDSA_256S_V1';

    public function isRootPreRotationSuite(): bool
    {
        return match ($this) {
            self::PQ_ROOT_SLHDSA_128S_V1, self::PQ_ROOT_SLHDSA_256S_V1 => true,
            default => false,
        };
    }

    public function aeadAlgorithm(): string
    {
        return match ($this) {
            self::HYBRID_HIGH_V1 => 'aes-256-gcm',
            default => 'xchacha20-poly1305',
        };
    }

    public function aeadNonceBytes(): int
    {
        return match ($this) {
            self::HYBRID_HIGH_V1 => 12,
            default => 24,
        };
    }

    public function pqcSigningKeyBytes(): int
    {
        return match ($this) {
            self::HYBRID_STANDARD_V1 => 1952, // ML-DSA-65
            self::HYBRID_HIGH_V1 => 2592,     // ML-DSA-87
            self::PQ_ROOT_SLHDSA_128S_V1 => 32,
            self::PQ_ROOT_SLHDSA_256S_V1 => 64,
        };
    }

    public function pqcSignatureBytes(): int
    {
        return match ($this) {
            self::HYBRID_STANDARD_V1 => 3309, // ML-DSA-65
            self::HYBRID_HIGH_V1 => 4627,     // ML-DSA-87
            self::PQ_ROOT_SLHDSA_128S_V1 => 7856,
            self::PQ_ROOT_SLHDSA_256S_V1 => 29792,
        };
    }

    public function pqcKemPublicKeyBytes(): int
    {
        return match ($this) {
            self::HYBRID_HIGH_V1 => 1568, // ML-KEM-1024
            default => 1184,              // ML-KEM-768
        };
    }

    public function pqcKemCiphertextBytes(): int
    {
        return match ($this) {
            self::HYBRID_HIGH_V1 => 1568, // ML-KEM-1024
            default => 1088,              // ML-KEM-768
        };
    }

    public function securityTier(): int
    {
        return match ($this) {
            self::HYBRID_STANDARD_V1 => 2,
            self::HYBRID_HIGH_V1, self::PQ_ROOT_SLHDSA_128S_V1, self::PQ_ROOT_SLHDSA_256S_V1 => 3,
        };
    }
}
