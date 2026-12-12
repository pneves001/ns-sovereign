<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Auth;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\KeyRef;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Verifies ephemeral UCAN CapabilityToken SignedEnvelopes (`sovereign.v1.ucan`),
 * enforcing issuer signature, time window, audience binding, resource/action scope,
 * and atomic max_uses enforcement (default max_uses = 1).
 */
final class UcanVerifier
{
    public const DOMAIN_UCAN = 'sovereign.v1.ucan';

    /** @var array<string, int> */
    private array $memoryUses = [];

    public function __construct(
        private readonly CryptoManager $cryptoManager,
        private readonly bool $useDatabase = true,
    ) {
    }

    /**
     * Verify UCAN envelope, check scope, and consume 1 use if $consumeUse is true.
     *
     * @return array<string, mixed> Decoded CapabilityToken payload
     */
    public function verify(
        SignedEnvelope $ucanEnvelope,
        HybridPublicKey $issuerPublicKey,
        string $requiredSubVaultId,
        string $requiredResource,
        string $requiredAction,
        ?KeyRef $expectedAudience = null,
        bool $consumeUse = true,
        ?int $nowUnix = null,
    ): array {
        if (! $this->cryptoManager->verifyEnvelope($ucanEnvelope, $issuerPublicKey, self::DOMAIN_UCAN)) {
            throw new SovereignException('Invalid UCAN signature or domain separator.');
        }

        $payload = $ucanEnvelope->decodePayload();
        $issuerRef = KeyRef::fromWireArray((array) ($payload['issuer_key_ref'] ?? []));
        if (! $issuerRef->equals($issuerPublicKey->keyRef())) {
            throw new SovereignException('UCAN issuer_key_ref does not match issuer public key.');
        }

        if ($expectedAudience !== null) {
            $audRef = KeyRef::fromWireArray((array) ($payload['audience_key_ref'] ?? []));
            if (! $audRef->equals($expectedAudience)) {
                throw new SovereignException('UCAN audience_key_ref mismatch.');
            }
        }

        $now = $nowUnix ?? time();
        $notBefore = (int) ($payload['not_before_unix'] ?? 0);
        $expiresAt = (int) ($payload['expires_at_unix'] ?? 0);
        if ($now < $notBefore || $now > $expiresAt) {
            throw new SovereignException('UCAN token is not active or has expired.');
        }

        $matchedScope = $this->matchScope(
            (array) ($payload['scopes'] ?? []),
            $requiredSubVaultId,
            $requiredResource,
            $requiredAction
        );
        if ($matchedScope === null) {
            throw new SovereignException("UCAN does not authorize [{$requiredAction}] on [{$requiredSubVaultId}:{$requiredResource}].");
        }

        $tokenIdRaw = $payload['token_id'] ?? '';
        $tokenBytes = $tokenIdRaw instanceof CborBytes ? $tokenIdRaw->raw : (string) $tokenIdRaw;
        if (strlen($tokenBytes) !== 16) {
            throw new SovereignException('UCAN token_id must be exactly 16 bytes.');
        }

        // Scope replay counter by (issuer_key_ref || token_id) so distinct issuers cannot collide
        $scopedTokenKeyHex = bin2hex(
            $this->cryptoManager->driver()->blake3($issuerRef->blake3Hash . $tokenBytes)
        );
        $maxUses = max(1, (int) ($matchedScope['max_uses'] ?? 1));

        if ($consumeUse) {
            $this->consumeUse($scopedTokenKeyHex, $maxUses, $expiresAt);
        }

        return $payload;
    }

    /**
     * @param  list<array<string, mixed>>  $scopes
     * @return array<string, mixed>|null
     */
    private function matchScope(array $scopes, string $subVaultId, string $resource, string $action): ?array
    {
        $actionUpper = strtoupper($action);

        foreach ($scopes as $scope) {
            if ((string) ($scope['sub_vault_id'] ?? '') !== $subVaultId) {
                continue;
            }

            $actions = array_map('strtoupper', array_map('strval', (array) ($scope['actions'] ?? [])));
            if (! in_array($actionUpper, $actions, true)) {
                continue;
            }

            $pattern = (string) ($scope['resource_pattern'] ?? '*');
            if ($this->matchesPattern($pattern, $resource)) {
                return $scope;
            }
        }

        return null;
    }

    private function matchesPattern(string $pattern, string $resource): bool
    {
        if ($pattern === '*' || $pattern === $resource) {
            return true;
        }

        $regex = '#^' . str_replace(['\*', '\?'], ['.*', '.'], preg_quote($pattern, '#')) . '$#';

        return preg_match($regex, $resource) === 1;
    }

    private function consumeUse(string $tokenIdHex, int $maxUses, int $expiresAtUnix): void
    {
        if (! $this->useDatabase || ! $this->hasDbTable()) {
            $current = $this->memoryUses[$tokenIdHex] ?? 0;
            if ($current >= $maxUses) {
                throw new SovereignException('UCAN max_uses exceeded.');
            }
            $this->memoryUses[$tokenIdHex] = $current + 1;

            return;
        }

        DB::transaction(function () use ($tokenIdHex, $maxUses, $expiresAtUnix): void {
            $row = DB::table('sovereign_ucan_uses')->where('token_id_hex', $tokenIdHex)->lockForUpdate()->first();
            if ($row === null) {
                DB::table('sovereign_ucan_uses')->insert([
                    'token_id_hex' => $tokenIdHex,
                    'uses_count' => 1,
                    'max_uses' => $maxUses,
                    'expires_at_unix' => $expiresAtUnix,
                    'created_at' => date('Y-m-d H:i:s'),
                    'updated_at' => date('Y-m-d H:i:s'),
                ]);

                return;
            }

            if ((int) $row->uses_count >= $maxUses) {
                throw new SovereignException('UCAN max_uses exceeded.');
            }

            DB::table('sovereign_ucan_uses')
                ->where('token_id_hex', $tokenIdHex)
                ->update([
                    'uses_count' => (int) $row->uses_count + 1,
                    'updated_at' => date('Y-m-d H:i:s'),
                ]);
        });
    }

    private function hasDbTable(): bool
    {
        try {
            return Schema::hasTable('sovereign_ucan_uses');
        } catch (\Throwable) {
            return false;
        }
    }
}
