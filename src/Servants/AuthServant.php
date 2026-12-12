<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Servants;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use NevesSoftware\Orb\Contracts\ServantInterface;
use NevesSoftware\Orb\Exceptions\SystemException;
use NevesSoftware\Orb\Exceptions\UserException;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\DeterministicCbor;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\HybridSecretKey;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Crypto\WireCodec;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Keri\KeyEventLog;

/**
 * ns-orb Servant implementing IDL:Sovereign/AuthService:1.0.
 * Enforces origin-bound phishing-resistant auth, persistent anti-replay nonces,
 * cryptographic witness receipt verification, distributed epoch rate-limiting,
 * and replay-protected PSS share refreshes.
 */
final class AuthServant implements ServantInterface
{
    public const IDL_ID = 'IDL:Sovereign/AuthService:1.0';
    public const DOMAIN_CHALLENGE = 'sovereign.v1.auth_challenge';
    public const DOMAIN_RESPONSE = 'sovereign.v1.auth_response';
    public const DOMAIN_PSS_REFRESH = 'sovereign.v1.pss_refresh';

    /** @var array<string, array{tls_origin: string, min_assurance_tier: int, expires_at: int, used: bool}> */
    private array $issuedChallenges = [];

    /** @var array<string, bool> Replay cache for PSS refresh nonces */
    private array $usedPssNonces = [];

    /** @var array<string, HybridPublicKey> Registered pairwise or device public keys by KeyRef hex */
    private array $knownPublicKeys = [];

    /** @var array<string, array{attempts: int, locked_until: int, pss_blob: ?array<string, mixed>}> */
    private array $memoryRateLimits = [];

    public function __construct(
        private readonly CryptoManager $cryptoManager,
        private readonly HybridSecretKey $serviceSecretKey,
        private readonly int $challengeTtlSeconds = 120,
        private readonly int $maxRateAttempts = 5,
        private readonly int $lockoutSeconds = 900,
        private readonly bool $useDatabase = true,
        private readonly ?KeyEventLog $keyEventLog = null,
    ) {
    }

    public function servicePublicKey(): HybridPublicKey
    {
        return $this->serviceSecretKey->publicKey;
    }

    public function registerClientPublicKey(HybridPublicKey $publicKey): void
    {
        $this->knownPublicKeys[$publicKey->keyRef()->toHex()] = $publicKey;
    }

    public function getKnownPublicKey(string $keyRefHex): ?HybridPublicKey
    {
        return $this->knownPublicKeys[$keyRefHex] ?? null;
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
                'request_challenge' => $this->requestChallenge((string) ($args[0] ?? ''), (int) ($args[1] ?? 1)),
                'verify_auth' => $this->verifyAuth(
                    (array) ($args[0] ?? []),
                    isset($args[1]) && is_array($args[1]) ? $args[1] : null,
                ),
                'evaluate_rate_limit' => $this->evaluateRateLimit($args[0] ?? '', $args[1] ?? '', (int) ($args[2] ?? 0)),
                'refresh_pss_share' => $this->refreshPssShare(
                    $args[0] ?? '',
                    (int) ($args[1] ?? 0),
                    (array) ($args[2] ?? []),
                    (array) ($args[3] ?? [])
                ),
                default => throw new SystemException(SystemException::BAD_OPERATION, "Unknown operation [{$operation}] on AuthService."),
            };
        } catch (SovereignException $e) {
            throw new UserException('IDL:Sovereign/AuthError:1.0', $e->getMessage(), ['reason' => $e->getMessage()]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function requestChallenge(string $tlsOrigin, int $minAssuranceTier = 1): array
    {
        if ($tlsOrigin === '') {
            throw new SovereignException('tls_origin is required for origin-bound authentication.');
        }

        $nonce = random_bytes(32);
        $now = time();
        $expires = $now + $this->challengeTtlSeconds;

        $envelope = $this->cryptoManager->sealEnvelope(
            self::DOMAIN_CHALLENGE,
            [
                'nonce' => new CborBytes($nonce),
                'tls_origin' => $tlsOrigin,
                'service_key_ref' => $this->serviceSecretKey->keyRef()->toCborArray(),
                'issued_at_unix' => $now,
                'expires_at_unix' => $expires,
                'min_assurance_tier' => max(1, $minAssuranceTier),
            ],
            $this->serviceSecretKey
        );

        $challengeHashHex = bin2hex($envelope->contentHash());
        $tier = max(1, $minAssuranceTier);
        $this->storeChallenge($challengeHashHex, $tlsOrigin, $tier, $expires);

        return $envelope->toWireArray();
    }

    /**
     * Verify a signed AuthResponse SignedEnvelope.
     *
     * @param  array<string, mixed>  $signedAuthResponseWire
     * @param  array<string, mixed>|null  $clientPublicKeyWire
     */
    public function verifyAuth(array $signedAuthResponseWire, ?array $clientPublicKeyWire = null): bool
    {
        $responseEnv = SignedEnvelope::fromWireArray($signedAuthResponseWire);
        $signerHex = $responseEnv->signature->signerKeyRef->toHex();

        $clientPub = $clientPublicKeyWire !== null
            ? HybridPublicKey::fromWireArray($clientPublicKeyWire)
            : ($this->knownPublicKeys[$signerHex] ?? null);

        if ($clientPub === null) {
            return false;
        }

        if (! $this->cryptoManager->verifyEnvelope($responseEnv, $clientPub, self::DOMAIN_RESPONSE)) {
            return false;
        }

        $payload = $responseEnv->decodePayload();
        $challengeHashRaw = $payload['challenge_hash'] ?? '';
        $challengeHashHex = $challengeHashRaw instanceof CborBytes
            ? $challengeHashRaw->toHex()
            : bin2hex((string) $challengeHashRaw);

        // Strict anti-phishing origin binding
        $responseOrigin = (string) ($payload['tls_origin'] ?? '');
        if ($responseOrigin === '' || (string) ($payload['pairwise_did'] ?? '') === '') {
            return false;
        }

        $challenge = $this->consumeChallenge($challengeHashHex, $responseOrigin);
        if ($challenge === null) {
            return false;
        }

        // If min_assurance_tier > 1, cryptographically verify witness_receipts against QuorumPolicy
        if ($challenge['min_assurance_tier'] > 1) {
            $receipts = (array) ($payload['witness_receipts'] ?? []);
            $quorumPolicy = (array) ($payload['quorum_policy'] ?? []);
            $eventHashRaw = $payload['key_event_hash'] ?? '';
            $eventHash = $eventHashRaw instanceof CborBytes ? $eventHashRaw->raw : (string) $eventHashRaw;

            if ($this->keyEventLog === null || $eventHash === '' || $quorumPolicy === []) {
                return false;
            }
            if ((int) ($quorumPolicy['t'] ?? 0) < $challenge['min_assurance_tier']) {
                return false;
            }
            if (! $this->keyEventLog->verifyQuorumReceipts($eventHash, $receipts, $quorumPolicy)) {
                return false;
            }
        }

        $this->knownPublicKeys[$signerHex] = $clientPub;

        return true;
    }

    /**
     * Evaluate distributed per-epoch rate-limit token.
     *
     * @return list<int>
     */
    public function evaluateRateLimit(mixed $blindedAccountId, mixed $blindedToken, int $epoch): array
    {
        $acctHex = bin2hex(WireCodec::decodeBytes($blindedAccountId));
        $tokenRaw = WireCodec::decodeBytes($blindedToken);
        $now = time();

        if (! $this->useDatabase || ! $this->hasRateLimitTable()) {
            $key = "{$acctHex}:{$epoch}";
            $rec = $this->memoryRateLimits[$key] ?? ['attempts' => 0, 'locked_until' => 0, 'pss_blob' => null];
            if ($rec['locked_until'] > $now) {
                throw new SovereignException('Distributed rate-limit epoch locked.');
            }
            $rec['attempts']++;
            if ($rec['attempts'] > $this->maxRateAttempts) {
                $rec['locked_until'] = $now + $this->lockoutSeconds;
                $this->memoryRateLimits[$key] = $rec;
                throw new SovereignException('Rate-limit threshold exceeded for current epoch.');
            }
            $this->memoryRateLimits[$key] = $rec;
        } else {
            DB::transaction(function () use ($acctHex, $epoch, $now): void {
                $row = DB::table('sovereign_rate_limits')
                    ->where('blinded_account_id', $acctHex)
                    ->where('epoch', $epoch)
                    ->lockForUpdate()
                    ->first();

                if ($row === null) {
                    DB::table('sovereign_rate_limits')->insert([
                        'blinded_account_id' => $acctHex,
                        'epoch' => $epoch,
                        'attempt_count' => 1,
                        'locked_until_unix' => 0,
                        'created_at' => date('Y-m-d H:i:s'),
                        'updated_at' => date('Y-m-d H:i:s'),
                    ]);

                    return;
                }

                if ((int) $row->locked_until_unix > $now) {
                    throw new SovereignException('Distributed rate-limit epoch locked.');
                }

                $attempts = (int) $row->attempt_count + 1;
                $lockedUntil = $attempts > $this->maxRateAttempts ? ($now + $this->lockoutSeconds) : 0;

                DB::table('sovereign_rate_limits')
                    ->where('id', $row->id)
                    ->update([
                        'attempt_count' => $attempts,
                        'locked_until_unix' => $lockedUntil,
                        'updated_at' => date('Y-m-d H:i:s'),
                    ]);

                if ($lockedUntil > 0) {
                    throw new SovereignException('Rate-limit threshold exceeded for current epoch.');
                }
            });
        }

        // Dedicated HKDF-derived rate-limit MAC key (never reuse Ed25519 signing secret directly)
        $macKey = $this->cryptoManager->driver()->hkdfSha3(
            $this->serviceSecretKey->pqcSecret . $this->serviceSecretKey->classicalSecret,
            $this->serviceSecretKey->keyRef()->blake3Hash,
            'sovereign.v1.rate_limit_mac',
            32
        );
        $eval = hash_hmac(
            'sha3-256',
            "{$acctHex}\x00{$epoch}\x00{$tokenRaw}",
            $macKey,
            true
        );

        return WireCodec::encodeBytes($eval);
    }

    /**
     * @param  array<string, mixed>  $shareDeltaBlob
     * @param  array<string, mixed>  $userAuthWire
     */
    public function refreshPssShare(
        mixed $blindedAccountId,
        int $newEpoch,
        array $shareDeltaBlob,
        array $userAuthWire,
    ): bool {
        $authEnv = SignedEnvelope::fromWireArray($userAuthWire);
        $signerHex = $authEnv->signature->signerKeyRef->toHex();
        $clientPub = $this->knownPublicKeys[$signerHex] ?? null;

        if ($clientPub === null || ! $this->cryptoManager->verifyEnvelope($authEnv, $clientPub, self::DOMAIN_PSS_REFRESH)) {
            return false;
        }

        $payload = $authEnv->decodePayload();
        $acctRaw = WireCodec::decodeBytes($blindedAccountId);
        $acctHex = bin2hex($acctRaw);

        $boundAcctRaw = $payload['blinded_account_id'] ?? '';
        $boundAcct = $boundAcctRaw instanceof CborBytes ? $boundAcctRaw->raw : (string) $boundAcctRaw;
        if (! hash_equals($acctRaw, $boundAcct) || (int) ($payload['new_epoch'] ?? -1) !== $newEpoch) {
            return false;
        }

        $deltaHash = $this->cryptoManager->driver()->blake3(DeterministicCbor::encode($shareDeltaBlob));
        $boundDeltaRaw = $payload['share_delta_hash'] ?? '';
        $boundDelta = $boundDeltaRaw instanceof CborBytes ? $boundDeltaRaw->raw : (string) $boundDeltaRaw;
        if (! hash_equals($deltaHash, $boundDelta)) {
            return false;
        }

        $now = time();
        $issuedAt = (int) ($payload['issued_at_unix'] ?? 0);
        if (abs($now - $issuedAt) > $this->challengeTtlSeconds) {
            return false;
        }

        $nonceRaw = $payload['nonce'] ?? '';
        $nonce = $nonceRaw instanceof CborBytes ? $nonceRaw->raw : (string) $nonceRaw;
        if (strlen($nonce) < 16) {
            return false;
        }
        $nonceHex = bin2hex($nonce);
        if (isset($this->usedPssNonces[$nonceHex])) {
            return false;
        }
        $this->usedPssNonces[$nonceHex] = true;

        if (! $this->useDatabase || ! $this->hasRateLimitTable()) {
            $key = "{$acctHex}:{$newEpoch}";
            $existing = $this->memoryRateLimits[$key] ?? ['attempts' => 0, 'locked_until' => 0, 'pss_blob' => null];
            if ($existing['locked_until'] > $now) {
                return false;
            }
            $this->memoryRateLimits[$key] = [
                'attempts' => $existing['attempts'],
                'locked_until' => $existing['locked_until'],
                'pss_blob' => $shareDeltaBlob,
            ];

            return true;
        }

        return DB::transaction(function () use ($acctHex, $newEpoch, $shareDeltaBlob, $now): bool {
            $row = DB::table('sovereign_rate_limits')
                ->where('blinded_account_id', $acctHex)
                ->where('epoch', $newEpoch)
                ->lockForUpdate()
                ->first();

            if ($row !== null && (int) $row->locked_until_unix > $now) {
                return false;
            }

            if ($row === null) {
                DB::table('sovereign_rate_limits')->insert([
                    'blinded_account_id' => $acctHex,
                    'epoch' => $newEpoch,
                    'attempt_count' => 0,
                    'pss_share_blob_json' => json_encode($shareDeltaBlob, JSON_THROW_ON_ERROR),
                    'locked_until_unix' => 0,
                    'created_at' => date('Y-m-d H:i:s'),
                    'updated_at' => date('Y-m-d H:i:s'),
                ]);
            } else {
                DB::table('sovereign_rate_limits')
                    ->where('id', $row->id)
                    ->update([
                        'pss_share_blob_json' => json_encode($shareDeltaBlob, JSON_THROW_ON_ERROR),
                        'updated_at' => date('Y-m-d H:i:s'),
                    ]);
            }

            return true;
        });
    }

    private function storeChallenge(string $challengeHashHex, string $tlsOrigin, int $minTier, int $expiresAt): void
    {
        $this->issuedChallenges[$challengeHashHex] = [
            'tls_origin' => $tlsOrigin,
            'min_assurance_tier' => $minTier,
            'expires_at' => $expiresAt,
            'used' => false,
        ];

        if ($this->useDatabase && $this->hasTable('sovereign_auth_challenges')) {
            DB::table('sovereign_auth_challenges')->insert([
                'challenge_hash_hex' => $challengeHashHex,
                'tls_origin' => $tlsOrigin,
                'min_assurance_tier' => $minTier,
                'expires_at_unix' => $expiresAt,
                'used' => false,
                'created_at' => date('Y-m-d H:i:s'),
                'updated_at' => date('Y-m-d H:i:s'),
            ]);
        }
    }

    /**
     * @return array{tls_origin: string, min_assurance_tier: int, expires_at: int}|null
     */
    private function consumeChallenge(string $challengeHashHex, string $expectedOrigin): ?array
    {
        $now = time();

        if (! $this->useDatabase || ! $this->hasTable('sovereign_auth_challenges')) {
            $challenge = $this->issuedChallenges[$challengeHashHex] ?? null;
            if ($challenge === null || $challenge['used'] || $now > $challenge['expires_at'] || $challenge['tls_origin'] !== $expectedOrigin) {
                return null;
            }
            $this->issuedChallenges[$challengeHashHex]['used'] = true;

            return $challenge;
        }

        return DB::transaction(function () use ($challengeHashHex, $expectedOrigin, $now): ?array {
            $row = DB::table('sovereign_auth_challenges')
                ->where('challenge_hash_hex', $challengeHashHex)
                ->lockForUpdate()
                ->first();

            if ($row === null || (bool) $row->used || $now > (int) $row->expires_at_unix || (string) $row->tls_origin !== $expectedOrigin) {
                return null;
            }

            DB::table('sovereign_auth_challenges')
                ->where('challenge_hash_hex', $challengeHashHex)
                ->update(['used' => true, 'updated_at' => date('Y-m-d H:i:s')]);

            return [
                'tls_origin' => (string) $row->tls_origin,
                'min_assurance_tier' => (int) $row->min_assurance_tier,
                'expires_at' => (int) $row->expires_at_unix,
            ];
        });
    }

    private function hasRateLimitTable(): bool
    {
        return $this->hasTable('sovereign_rate_limits');
    }

    private function hasTable(string $table): bool
    {
        try {
            return Schema::hasTable($table);
        } catch (\Throwable) {
            return false;
        }
    }
}
