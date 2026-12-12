<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Post-Quantum Selective-Disclosure Credentials (SD-CWT style):
 * Merkle-Tree Salted Claims + Hybrid Ed25519/ML-DSA-65 SignedEnvelope.
 * Replaces quantum-vulnerable pairing-based BBS+ signatures.
 */
final class SelectiveDisclosure
{
    public const DOMAIN_CREDENTIAL = 'sovereign.v1.sd_credential';

    public function __construct(
        private readonly CryptoManager $cryptoManager,
    ) {
    }

    /**
     * Issue a credential whose claims are salted Merkle leaves committed inside a SignedEnvelope.
     *
     * @param  array<string, mixed>  $claims
     * @return array{
     *   envelope: SignedEnvelope,
     *   disclosures: array<string, array{salt_hex: string, value: mixed, proof: list<array{pos: string, hash_hex: string}>}>
     * }
     */
    public function issueCredential(
        array $claims,
        KeyRef $subjectKeyRef,
        HybridSecretKey $issuerSecretKey,
        int $expiresAtUnix,
    ): array {
        if ($claims === []) {
            throw new SovereignException('Credential must contain at least one claim.');
        }

        ksort($claims);
        $leaves = [];
        $salts = [];

        foreach ($claims as $name => $value) {
            $salt = random_bytes(16);
            $salts[$name] = $salt;
            $leafCbor = DeterministicCbor::encode([
                'name' => (string) $name,
                'salt' => new CborBytes($salt),
                'value' => $value,
            ]);
            $leaves[$name] = $this->cryptoManager->driver()->blake3("sd_leaf\x00" . $leafCbor);
        }

        $orderedNames = array_keys($leaves);
        $orderedHashes = array_values($leaves);
        $tree = $this->buildMerkleTree($orderedHashes);
        $merkleRoot = $tree[count($tree) - 1][0];

        $envelope = $this->cryptoManager->sealEnvelope(
            self::DOMAIN_CREDENTIAL,
            [
                'subject_key_ref' => $subjectKeyRef->toCborArray(),
                'merkle_root' => new CborBytes($merkleRoot),
                'claim_count' => count($claims),
                'issued_at_unix' => time(),
                'expires_at_unix' => $expiresAtUnix,
            ],
            $issuerSecretKey
        );

        $disclosures = [];
        foreach ($orderedNames as $idx => $name) {
            $disclosures[$name] = [
                'salt_hex' => bin2hex($salts[$name]),
                'value' => $claims[$name],
                'proof' => $this->buildProof($tree, $idx),
            ];
        }

        return [
            'envelope' => $envelope,
            'disclosures' => $disclosures,
        ];
    }

    /**
     * Create a selective presentation disclosing only $selectedClaimNames.
     *
     * @param  array{envelope: SignedEnvelope, disclosures: array<string, array<string, mixed>>}  $issued
     * @param  list<string>  $selectedClaimNames
     * @return array{envelope: SignedEnvelope, disclosed_claims: array<string, array<string, mixed>>}
     */
    public function present(array $issued, array $selectedClaimNames): array
    {
        $disclosed = [];
        foreach ($selectedClaimNames as $name) {
            if (! isset($issued['disclosures'][$name])) {
                throw new SovereignException("Claim [{$name}] does not exist in credential.");
            }
            $disclosed[$name] = $issued['disclosures'][$name];
        }

        return [
            'envelope' => $issued['envelope'],
            'disclosed_claims' => $disclosed,
        ];
    }

    /**
     * Verify a selective presentation against the issuer's HybridPublicKey.
     *
     * @param  array{envelope: SignedEnvelope, disclosed_claims: array<string, array<string, mixed>>}  $presentation
     * @return array<string, mixed> Verified disclosed claim key => value map
     */
    public function verifyPresentation(
        array $presentation,
        HybridPublicKey $issuerPublicKey,
        ?int $nowUnix = null,
    ): array {
        $envelope = $presentation['envelope'];
        if (! $this->cryptoManager->verifyEnvelope($envelope, $issuerPublicKey, self::DOMAIN_CREDENTIAL)) {
            throw new SovereignException('Invalid credential issuer signature.');
        }

        $payload = $envelope->decodePayload();
        $now = $nowUnix ?? time();
        if ((int) ($payload['expires_at_unix'] ?? 0) < $now) {
            throw new SovereignException('Credential has expired.');
        }

        $rootObj = $payload['merkle_root'] ?? null;
        $expectedRoot = $rootObj instanceof CborBytes ? $rootObj->raw : (string) $rootObj;

        $verifiedClaims = [];
        foreach ($presentation['disclosed_claims'] as $name => $item) {
            $salt = hex2bin((string) ($item['salt_hex'] ?? ''));
            if ($salt === false) {
                throw new SovereignException("Invalid disclosure salt for claim [{$name}].");
            }

            $leafCbor = DeterministicCbor::encode([
                'name' => (string) $name,
                'salt' => new CborBytes($salt),
                'value' => $item['value'] ?? null,
            ]);
            $current = $this->cryptoManager->driver()->blake3("sd_leaf\x00" . $leafCbor);

            foreach ((array) ($item['proof'] ?? []) as $step) {
                $sibling = hex2bin((string) ($step['hash_hex'] ?? ''));
                if ($sibling === false) {
                    throw new SovereignException('Corrupted Merkle proof hash.');
                }
                $combined = ($step['pos'] ?? '') === 'left'
                    ? ($sibling . $current)
                    : ($current . $sibling);
                $current = $this->cryptoManager->driver()->blake3("sd_node\x00" . $combined);
            }

            if (! hash_equals($expectedRoot, $current)) {
                throw new SovereignException("Merkle inclusion proof failed for claim [{$name}].");
            }

            $verifiedClaims[$name] = $item['value'];
        }

        return $verifiedClaims;
    }

    /**
     * @param  list<string>  $leafHashes
     * @return list<list<string>>
     */
    private function buildMerkleTree(array $leafHashes): array
    {
        $levels = [$leafHashes];
        $current = $leafHashes;

        while (count($current) > 1) {
            $next = [];
            $count = count($current);
            for ($i = 0; $i < $count; $i += 2) {
                $left = $current[$i];
                $right = $current[$i + 1] ?? $left;
                $next[] = $this->cryptoManager->driver()->blake3("sd_node\x00" . $left . $right);
            }
            $levels[] = $next;
            $current = $next;
        }

        return $levels;
    }

    /**
     * @param  list<list<string>>  $tree
     * @return list<array{pos: string, hash_hex: string}>
     */
    private function buildProof(array $tree, int $leafIndex): array
    {
        $proof = [];
        $idx = $leafIndex;

        for ($level = 0; $level < count($tree) - 1; $level++) {
            $nodes = $tree[$level];
            $isRight = ($idx % 2) === 1;
            $siblingIdx = $isRight ? $idx - 1 : $idx + 1;
            $sibling = $nodes[$siblingIdx] ?? $nodes[$idx];

            $proof[] = [
                'pos' => $isRight ? 'left' : 'right',
                'hash_hex' => bin2hex($sibling),
            ];
            $idx = intdiv($idx, 2);
        }

        return $proof;
    }
}
