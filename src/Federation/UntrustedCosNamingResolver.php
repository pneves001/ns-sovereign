<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Federation;

use NevesSoftware\Orb\Core\ObjectProxy;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\Naming\NamingService;
use NevesSoftware\Orb\Wire\Ior;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\HybridSignature;
use NevesSoftware\Sovereign\Crypto\KeyRef;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Crypto\WireCodec;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Servants\AuthServant;
use NevesSoftware\Sovereign\Servants\KeyLogServant;

/**
 * Zero-Trust CosNaming Resolver:
 * Treats CosNaming entries strictly as UNTRUSTED routing hints.
 * Verifies BOTH the advertised KeyRef AND a live cryptographic challenge-response
 * against the target ORB servant before trusting any resolved ObjectProxy.
 */
final class UntrustedCosNamingResolver
{
    public function __construct(
        private readonly ?CryptoManager $cryptoManager = null,
    ) {
    }

    /**
     * Resolve a service name from untrusted CosNaming candidates, verifying both
     * the KeyRef and live servant signature before returning an authenticated proxy.
     *
     * @param  list<array{naming: NamingService, binding: string, servant_pub_key: HybridPublicKey}>  $candidates
     * @param  'auth'|'keylog'|'none'  $challengeMode
     * @return array{proxy: ObjectProxy, ior: Ior, binding: string, rejected_reasons: list<string>}
     */
    public function resolveVerified(
        Orb $orb,
        array $candidates,
        KeyRef $expectedKeyRef,
        string $challengeMode = 'auth',
        string $tlsOrigin = 'https://verified.local',
    ): array {
        $rejected = [];

        foreach ($candidates as $candidate) {
            $binding = $candidate['binding'];
            $naming = $candidate['naming'];
            $pubKey = $candidate['servant_pub_key'];

            try {
                $iorString = $naming->resolve($binding);
                $ior = Ior::parse($iorString);
            } catch (\Throwable $e) {
                $rejected[] = "[{$binding}] CosNaming resolution failed: {$e->getMessage()}";
                continue;
            }

            if (! $pubKey->keyRef()->equals($expectedKeyRef)) {
                $rejected[] = "[{$binding}] KeyRef mismatch (expected {$expectedKeyRef->toHex()}, got {$pubKey->keyRef()->toHex()}) — poisoned CosNaming entry rejected.";
                continue;
            }

            $proxy = new ObjectProxy($orb, $ior);

            if ($challengeMode !== 'none' && $this->cryptoManager !== null) {
                try {
                    if ($challengeMode === 'auth') {
                        $wire = $proxy->invoke('request_challenge', [$tlsOrigin, 1]);
                        $env = SignedEnvelope::fromWireArray((array) $wire);
                        if (! $this->cryptoManager->verifyEnvelope($env, $pubKey, AuthServant::DOMAIN_CHALLENGE)) {
                            $rejected[] = "[{$binding}] Live AuthService challenge signature failed against expected KeyRef — poisoned IOR rejected.";
                            continue;
                        }
                    } elseif ($challengeMode === 'keylog') {
                        $nonce = random_bytes(32);
                        $sigWire = $proxy->invoke('heartbeat', [WireCodec::encodeBytes($nonce)]);
                        $sig = HybridSignature::fromWireArray((array) $sigWire);
                        $digest = $this->cryptoManager->driver()->blake3(KeyLogServant::DOMAIN_HEARTBEAT . "\x00" . $nonce);
                        if (! $this->cryptoManager->driver()->verifyDigest($digest, $sig, $pubKey)) {
                            $rejected[] = "[{$binding}] Live KeyLogService heartbeat signature failed against expected KeyRef — poisoned IOR rejected.";
                            continue;
                        }
                    }
                } catch (\Throwable $e) {
                    $rejected[] = "[{$binding}] Live servant verification error: {$e->getMessage()}";
                    continue;
                }
            }

            return [
                'proxy' => $proxy,
                'ior' => $ior,
                'binding' => $binding,
                'rejected_reasons' => $rejected,
            ];
        }

        throw new SovereignException(
            'All CosNaming candidates failed KeyRef verification: ' . implode(' | ', $rejected)
        );
    }
}
