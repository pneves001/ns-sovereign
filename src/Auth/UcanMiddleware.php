<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Auth;

use Closure;
use Illuminate\Http\Request;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\KeyRef;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Servants\AuthServant;
use Symfony\Component\HttpFoundation\Response;

/**
 * Route middleware (`sovereign.ucan`) verifying ephemeral UCAN SignedEnvelopes
 * carried in `X-Sovereign-Ucan` (base64 JSON: `{envelope, public_key?}`).
 *
 * Requires the UCAN issuer to be explicitly registered/authenticated (either via
 * registerTrustedIssuer() or AuthServant::getKnownPublicKey()) and optionally
 * enforces audience binding to this service's KeyRef.
 */
final class UcanMiddleware
{
    /** @var array<string, HybridPublicKey> */
    private array $trustedIssuers = [];

    public function __construct(
        private readonly UcanVerifier $verifier,
        private readonly ?AuthServant $authServant = null,
        private readonly ?KeyRef $audienceKeyRef = null,
    ) {
    }

    public function registerTrustedIssuer(HybridPublicKey $publicKey): void
    {
        $this->trustedIssuers[$publicKey->keyRef()->toHex()] = $publicKey;
    }

    public function handle(
        Request $request,
        Closure $next,
        string $subVaultId = 'daily',
        string $action = 'READ',
        string $resource = '*',
    ): Response {
        $header = trim((string) $request->header('X-Sovereign-Ucan', ''));
        if ($header === '') {
            return response()->json(['error' => 'Missing X-Sovereign-Ucan header.'], 401);
        }

        $json = base64_decode($header, true);
        $data = $json !== false ? json_decode($json, true) : null;
        if (! is_array($data) || ! is_array($data['envelope'] ?? null)) {
            return response()->json(['error' => 'Malformed X-Sovereign-Ucan payload.'], 401);
        }

        try {
            $envelope = SignedEnvelope::fromWireArray($data['envelope']);
            $signerHex = $envelope->signature->signerKeyRef->toHex();

            $issuerPub = $this->trustedIssuers[$signerHex]
                ?? $this->authServant?->getKnownPublicKey($signerHex);

            if ($issuerPub === null) {
                return response()->json(['error' => "Untrusted UCAN issuer [{$signerHex}]."], 403);
            }

            $targetResource = $resource === '*' ? $request->path() : $resource;

            $claims = $this->verifier->verify(
                ucanEnvelope: $envelope,
                issuerPublicKey: $issuerPub,
                requiredSubVaultId: $subVaultId,
                requiredResource: $targetResource,
                requiredAction: $action,
                expectedAudience: $this->audienceKeyRef,
            );

            $request->attributes->set('sovereign.ucan', $claims);
        } catch (SovereignException $e) {
            return response()->json(['error' => $e->getMessage()], 403);
        }

        return $next($request);
    }
}
