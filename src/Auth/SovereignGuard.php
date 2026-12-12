<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Auth;

use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Http\Request;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Servants\AuthServant;

/**
 * Native Laravel Auth Guard (`sovereign`) authenticating pairwise did:peer
 * users via SignedEnvelope AuthResponse headers with strict origin binding.
 */
final class SovereignGuard implements Guard
{
    use GuardHelpers;

    public function __construct(
        private readonly Request $request,
        private readonly AuthServant $authServant,
    ) {
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null) {
            return $this->user;
        }

        $credentials = $this->extractCredentials($this->request);
        if ($credentials === null) {
            return null;
        }

        if (! $this->validate($credentials)) {
            return null;
        }

        $env = SignedEnvelope::fromWireArray((array) $credentials['envelope']);
        $payload = $env->decodePayload();
        $quorumT = (int) (($payload['quorum_policy']['t'] ?? 1));
        $tier = max(1, min(3, $quorumT));

        $this->user = new SovereignUser(
            pairwiseDid: (string) ($payload['pairwise_did'] ?? ''),
            keyRefHex: $env->signature->signerKeyRef->toHex(),
            assuranceTier: $tier,
            attributes: ['tls_origin' => (string) ($payload['tls_origin'] ?? '')],
        );

        return $this->user;
    }

    /**
     * @param  array<string, mixed>  $credentials
     */
    public function validate(array $credentials = []): bool
    {
        if (! isset($credentials['envelope']) || ! is_array($credentials['envelope'])) {
            return false;
        }

        $env = SignedEnvelope::fromWireArray($credentials['envelope']);
        $payload = $env->decodePayload();
        $expectedOrigin = (string) ($credentials['expected_origin'] ?? $this->request->getSchemeAndHttpHost());

        if ($expectedOrigin !== '' && (string) ($payload['tls_origin'] ?? '') !== $expectedOrigin) {
            return false;
        }

        $pubWire = isset($credentials['public_key']) && is_array($credentials['public_key'])
            ? $credentials['public_key']
            : null;

        if ($pubWire !== null) {
            // Ensure KeyRef matches supplied public key
            $pub = HybridPublicKey::fromWireArray($pubWire);
            if (! $pub->keyRef()->equals($env->signature->signerKeyRef)) {
                return false;
            }
        }

        return $this->authServant->verifyAuth($credentials['envelope'], $pubWire);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function extractCredentials(Request $request): ?array
    {
        $header = $request->header('Authorization', '');
        $encoded = '';

        if (str_starts_with($header, 'Sovereign ')) {
            $encoded = trim(substr($header, 10));
        } elseif ($request->hasHeader('X-Sovereign-Auth')) {
            $encoded = trim((string) $request->header('X-Sovereign-Auth'));
        }

        if ($encoded === '') {
            return null;
        }

        $json = base64_decode($encoded, true);
        if ($json === false) {
            return null;
        }

        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : null;
    }
}
