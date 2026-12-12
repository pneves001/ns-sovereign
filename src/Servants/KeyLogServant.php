<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Servants;

use NevesSoftware\Orb\Contracts\ServantInterface;
use NevesSoftware\Orb\Exceptions\SystemException;
use NevesSoftware\Orb\Exceptions\UserException;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\HybridSecretKey;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Crypto\WireCodec;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Keri\KeyEventLog;

/**
 * ns-orb Servant implementing IDL:Sovereign/KeyLogService:1.0.
 */
final class KeyLogServant implements ServantInterface
{
    public const IDL_ID = 'IDL:Sovereign/KeyLogService:1.0';
    public const DOMAIN_HEARTBEAT = 'sovereign.v1.witness_heartbeat';

    /** @var array<string, HybridPublicKey> Optional key registry by KeyRef hex for root rotation checks */
    private array $trustedRootKeys = [];

    public function __construct(
        private readonly KeyEventLog $keyEventLog,
        private readonly CryptoManager $cryptoManager,
        private readonly HybridSecretKey $witnessSecretKey,
    ) {
    }

    public function registerRootKey(HybridPublicKey $rootPublicKey): void
    {
        $this->trustedRootKeys[$rootPublicKey->keyRef()->toHex()] = $rootPublicKey;
    }

    public function witnessPublicKey(): HybridPublicKey
    {
        return $this->witnessSecretKey->publicKey;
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
                'append_event' => $this->appendEvent((array) ($args[0] ?? [])),
                'get_key_state' => $this->getKeyState($args[0] ?? '', (int) ($args[1] ?? 0)),
                'submit_duplicity_proof' => $this->submitDuplicityProof((array) ($args[0] ?? []), (array) ($args[1] ?? [])),
                'heartbeat' => $this->heartbeat($args[0] ?? ''),
                default => throw new SystemException(SystemException::BAD_OPERATION, "Unknown operation [{$operation}] on KeyLogService."),
            };
        } catch (SovereignException $e) {
            throw new UserException('IDL:Sovereign/KeyLogError:1.0', $e->getMessage(), ['reason' => $e->getMessage()]);
        }
    }

    /**
     * @param  array<string, mixed>  $signedEventWire
     * @return array<string, mixed>
     */
    public function appendEvent(array $signedEventWire): array
    {
        $envelope = SignedEnvelope::fromWireArray($signedEventWire);
        $signerRefHex = $envelope->signature->signerKeyRef->toHex();
        $knownRoot = $this->trustedRootKeys[$signerRefHex] ?? null;

        return $this->keyEventLog->appendEvent($envelope, $this->witnessSecretKey, $knownRoot);
    }

    /**
     * @return array<string, mixed>
     */
    public function getKeyState(mixed $identityRootHash, int $minSeq = 0): array
    {
        $raw = WireCodec::decodeBytes($identityRootHash);
        $hex = ctype_xdigit($raw) && strlen($raw) === 64 ? $raw : bin2hex($raw);

        return $this->keyEventLog->getKeyState($hex, $minSeq);
    }

    /**
     * @param  array<string, mixed>  $eventAWire
     * @param  array<string, mixed>  $eventBWire
     * @return array<string, mixed>
     */
    public function submitDuplicityProof(array $eventAWire, array $eventBWire): array
    {
        $envA = SignedEnvelope::fromWireArray($eventAWire);
        $envB = SignedEnvelope::fromWireArray($eventBWire);

        $pubA = $this->trustedRootKeys[$envA->signature->signerKeyRef->toHex()] ?? null;
        $pubB = $this->trustedRootKeys[$envB->signature->signerKeyRef->toHex()] ?? null;

        return $this->keyEventLog
            ->submitDuplicityProof($envA, $envB, $this->witnessSecretKey, $pubA, $pubB)
            ->toWireArray();
    }

    /**
     * @return array<string, mixed>
     */
    public function heartbeat(mixed $nonce): array
    {
        $rawNonce = WireCodec::decodeBytes($nonce);
        $digest = $this->cryptoManager->driver()->blake3(self::DOMAIN_HEARTBEAT . "\x00" . $rawNonce);

        return $this->cryptoManager->driver()->signDigest($digest, $this->witnessSecretKey)->toWireArray();
    }
}
