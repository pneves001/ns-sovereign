<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Auth;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Stateless pairwise did:peer user principal authenticated by SovereignGuard.
 * Holds zero centralized PII.
 */
final class SovereignUser implements Authenticatable
{
    /**
     * @param  array<string, mixed>  $attributes
     */
    public function __construct(
        public readonly string $pairwiseDid,
        public readonly string $keyRefHex,
        public readonly int $assuranceTier = 1,
        public readonly array $attributes = [],
    ) {
    }

    public function getAuthIdentifierName(): string
    {
        return 'pairwise_did';
    }

    public function getAuthIdentifier(): mixed
    {
        return $this->pairwiseDid;
    }

    public function getAuthPasswordName(): string
    {
        return 'password';
    }

    public function getAuthPassword(): string
    {
        return '';
    }

    public function getRememberToken(): ?string
    {
        return null;
    }

    public function setRememberToken($value): void
    {
    }

    public function getRememberTokenName(): string
    {
        return '';
    }
}
