<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Keri;

use Illuminate\Support\Facades\DB;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\HybridSecretKey;
use NevesSoftware\Sovereign\Crypto\HybridSignature;
use NevesSoftware\Sovereign\Crypto\KeyRef;
use NevesSoftware\Sovereign\Crypto\SignedEnvelope;
use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * KERI-inspired verifiable Key Event Log (KEL) with pre-rotation commitments,
 * dynamic N-scaling witness receipts, and cryptographic DuplicityProof detection.
 */
final class KeyEventLog
{
    public const DOMAIN_KEY_EVENT = 'sovereign.v1.key_event';
    public const DOMAIN_WITNESS_RECEIPT = 'sovereign.v1.witness_receipt';
    public const DOMAIN_DUPLICITY_PROOF = 'sovereign.v1.duplicity_proof';

    /** @var array<string, list<array{envelope: SignedEnvelope, receipts: list<array<string, mixed>>}>> */
    private array $memoryLog = [];

    /** @var list<array<string, mixed>> */
    private array $memoryDuplicityProofs = [];

    public function __construct(
        private readonly CryptoManager $cryptoManager,
        private readonly DiversityScorer $diversityScorer = new DiversityScorer(),
        private readonly bool $useDatabase = true,
    ) {
    }

    /**
     * Append a validated KeyEvent SignedEnvelope and issue a WitnessReceipt signed
     * by this witness node's HybridSecretKey.
     *
     * @return array{event_hash: string, witness_key_ref: array<string, mixed>, witnessed_at_unix: int, signature: array<string, mixed>}
     */
    public function appendEvent(
        SignedEnvelope $signedEvent,
        HybridSecretKey $witnessSecretKey,
        ?HybridPublicKey $signerPublicKey = null,
    ): array {
        if ($signedEvent->domainSeparator !== self::DOMAIN_KEY_EVENT) {
            throw new SovereignException('Invalid domain separator for KeyEvent.');
        }

        $payload = $signedEvent->decodePayload();
        $seq = (int) ($payload['seq'] ?? -1);
        $eventType = (string) ($payload['event_type'] ?? '');
        $activePub = HybridPublicKey::fromWireArray((array) ($payload['active_signing_key'] ?? []));

        $eventHash = $signedEvent->contentHash();
        $eventHashHex = bin2hex($eventHash);

        if ($seq === 0) {
            if ($eventType !== 'INCEPTION') {
                throw new SovereignException('Sequence 0 KeyEvent must be INCEPTION.');
            }
            $verifyPub = $signerPublicKey ?? $activePub;
            if (! $this->cryptoManager->verifyEnvelope($signedEvent, $verifyPub, self::DOMAIN_KEY_EVENT)) {
                throw new SovereignException('KeyEvent SignedEnvelope signature verification failed.');
            }
            $commitmentRaw = $payload['next_root_key_commitment'] ?? '';
            $commitment = $commitmentRaw instanceof CborBytes ? $commitmentRaw->raw : (string) $commitmentRaw;
            if (strlen($commitment) !== 32) {
                throw new SovereignException('INCEPTION event must commit to a 32-byte next_root_key_commitment.');
            }
            $identityRootHex = $eventHashHex;
            $existing = $this->loadEvents($identityRootHex);
        } else {
            $identityRootHex = $this->resolveIdentityRootHex($payload);
            $existing = $this->loadEvents($identityRootHex);
            if ($existing === []) {
                throw new SovereignException("Missing prior INCEPTION event for seq {$seq}.");
            }

            // Locate prior committed state (seq - 1, or same seq if checking equivocation)
            $anchorEntry = null;
            foreach ($existing as $entry) {
                $ep = $entry['envelope']->decodePayload();
                if ((int) ($ep['seq'] ?? -1) === $seq - 1) {
                    $anchorEntry = $entry['envelope'];
                    break;
                }
            }
            $anchorEntry ??= $existing[count($existing) - 1]['envelope'];
            $anchorPayload = $anchorEntry->decodePayload();

            $expectedCommitmentRaw = $anchorPayload['next_root_key_commitment'] ?? '';
            $expectedCommitment = $expectedCommitmentRaw instanceof CborBytes ? $expectedCommitmentRaw->raw : (string) $expectedCommitmentRaw;
            $prevActivePub = HybridPublicKey::fromWireArray((array) ($anchorPayload['active_signing_key'] ?? []));

            $requiresRootKey = in_array($eventType, ['ROTATION', 'RECOVERY_INIT', 'RECOVERY_CANCEL', 'REVOCATION'], true);
            if ($requiresRootKey) {
                if ($signerPublicKey === null || strlen($expectedCommitment) !== 32) {
                    throw new SovereignException("{$eventType} event requires pre-rotated root public key matching commitment.");
                }
                if (! hash_equals($expectedCommitment, $signerPublicKey->keyRef()->blake3Hash)) {
                    throw new SovereignException('Pre-rotation root key commitment mismatch.');
                }
                if (! $this->cryptoManager->verifyEnvelope($signedEvent, $signerPublicKey, self::DOMAIN_KEY_EVENT)) {
                    throw new SovereignException('KeyEvent root signature verification failed.');
                }
            } elseif ($eventType === 'WITNESS_UPDATE') {
                $verifiedByRoot = $signerPublicKey !== null
                    && strlen($expectedCommitment) === 32
                    && hash_equals($expectedCommitment, $signerPublicKey->keyRef()->blake3Hash)
                    && $this->cryptoManager->verifyEnvelope($signedEvent, $signerPublicKey, self::DOMAIN_KEY_EVENT);
                $verifiedByActive = $this->cryptoManager->verifyEnvelope($signedEvent, $prevActivePub, self::DOMAIN_KEY_EVENT);

                if (! $verifiedByRoot && ! $verifiedByActive) {
                    throw new SovereignException('WITNESS_UPDATE must be signed by prior active key or committed root key.');
                }
            } else {
                throw new SovereignException("Unsupported KeyEvent type [{$eventType}] at seq {$seq}.");
            }

            if ($eventType === 'RECOVERY_INIT') {
                $ts = (int) ($payload['timestamp_unix'] ?? 0);
                $activates = (int) ($payload['timelock_activates_at_unix'] ?? 0);
                if ($activates <= $ts) {
                    throw new SovereignException('RECOVERY_INIT requires future timelock_activates_at_unix.');
                }
            }
        }

        // Check for equivocation (same seq, different event_hash)
        foreach ($existing as $entry) {
            $existingPayload = $entry['envelope']->decodePayload();
            $existingSeq = (int) ($existingPayload['seq'] ?? -1);
            if ($existingSeq === $seq) {
                $existingHashHex = bin2hex($entry['envelope']->contentHash());
                if ($existingHashHex === $eventHashHex) {
                    // Idempotent re-submission of identical event
                    return $this->signWitnessReceipt($eventHash, $witnessSecretKey);
                }

                // Equivocation detected! Record DuplicityProof and reject conflicting event.
                $this->recordDuplicityProof($identityRootHex, $seq, $entry['envelope'], $signedEvent, $witnessSecretKey);
                throw new SovereignException("Equivocation detected at seq {$seq} for identity [{$identityRootHex}].");
            }
        }

        if ($seq > 0) {
            $latest = $existing[count($existing) - 1]['envelope'];
            $latestPayload = $latest->decodePayload();
            $latestSeq = (int) ($latestPayload['seq'] ?? -1);
            if ($seq !== $latestSeq + 1) {
                throw new SovereignException("Non-monotonic KeyEvent seq {$seq}; expected " . ($latestSeq + 1) . '.');
            }

            $prevHashRaw = $payload['prev_hash'] ?? '';
            $prevHash = $prevHashRaw instanceof CborBytes ? $prevHashRaw->raw : (string) $prevHashRaw;
            if (! hash_equals($latest->contentHash(), $prevHash)) {
                throw new SovereignException('KeyEvent prev_hash mismatch.');
            }
        }

        $receipt = $this->signWitnessReceipt($eventHash, $witnessSecretKey);
        $this->storeEvent($identityRootHex, $seq, $eventHashHex, $eventType, $signedEvent, [$receipt], $payload);

        return $receipt;
    }

    /**
     * Submit two conflicting SignedEnvelopes at the same seq to produce a signed DuplicityProof.
     */
    public function submitDuplicityProof(
        SignedEnvelope $eventA,
        SignedEnvelope $eventB,
        HybridSecretKey $witnessSecretKey,
        ?HybridPublicKey $signerPubA = null,
        ?HybridPublicKey $signerPubB = null,
    ): HybridSignature {
        $payloadA = $eventA->decodePayload();
        $payloadB = $eventB->decodePayload();

        $pubA = $signerPubA ?? HybridPublicKey::fromWireArray((array) ($payloadA['active_signing_key'] ?? []));
        $pubB = $signerPubB ?? HybridPublicKey::fromWireArray((array) ($payloadB['active_signing_key'] ?? []));

        if (! $this->cryptoManager->verifyEnvelope($eventA, $pubA, self::DOMAIN_KEY_EVENT)
            || ! $this->cryptoManager->verifyEnvelope($eventB, $pubB, self::DOMAIN_KEY_EVENT)) {
            throw new SovereignException('Both conflicting events must bear valid signatures to prove duplicity.');
        }

        $seqA = (int) ($payloadA['seq'] ?? -1);
        $seqB = (int) ($payloadB['seq'] ?? -2);
        if ($seqA !== $seqB) {
            throw new SovereignException('Duplicity proof requires two events at the exact same sequence number.');
        }

        if (hash_equals($eventA->contentHash(), $eventB->contentHash())) {
            throw new SovereignException('Events are identical; no duplicity.');
        }

        $rootHex = $seqA === 0
            ? bin2hex($eventA->contentHash())
            : $this->resolveIdentityRootHex($payloadA);

        return $this->recordDuplicityProof($rootHex, $seqA, $eventA, $eventB, $witnessSecretKey);
    }

    /**
     * @return array{latest_event: array<string, mixed>, quorum_receipts: list<array<string, mixed>>, computed_assurance_tier: int}
     */
    public function getKeyState(string $identityRootHashHex, int $minSeq = 0): array
    {
        $events = $this->loadEvents($identityRootHashHex);
        if ($events === []) {
            throw new SovereignException("No key state found for identity [{$identityRootHashHex}].");
        }

        $latest = $events[count($events) - 1];
        $payload = $latest['envelope']->decodePayload();
        $seq = (int) ($payload['seq'] ?? 0);
        if ($seq < $minSeq) {
            throw new SovereignException("Key state at seq {$seq} is behind requested min_seq {$minSeq}.");
        }

        $quorum = (array) ($payload['quorum_policy'] ?? []);
        $eval = $this->diversityScorer->evaluate(
            (array) ($quorum['witnesses'] ?? []),
            isset($quorum['t']) ? (int) $quorum['t'] : null
        );

        return [
            'latest_event' => $latest['envelope']->toWireArray(),
            'quorum_receipts' => $latest['receipts'],
            'computed_assurance_tier' => $eval['assurance_tier'],
        ];
    }

    /**
     * Verify a list of WitnessReceipts meets a QuorumPolicy threshold t-of-N.
     *
     * @param  list<array<string, mixed>>  $receipts
     * @param  array<string, mixed>  $quorumPolicy
     */
    public function verifyQuorumReceipts(string $eventHash, array $receipts, array $quorumPolicy): bool
    {
        $threshold = max(1, (int) ($quorumPolicy['t'] ?? 1));
        $witnessMap = [];
        foreach ((array) ($quorumPolicy['witnesses'] ?? []) as $w) {
            $pub = HybridPublicKey::fromWireArray((array) ($w['pub_key'] ?? []));
            $witnessMap[$pub->keyRef()->toHex()] = $pub;
        }

        $verifiedWitnesses = [];
        foreach ($receipts as $receipt) {
            $sig = HybridSignature::fromWireArray((array) ($receipt['signature'] ?? []));
            $witnessRef = KeyRef::fromWireArray((array) ($receipt['witness_key_ref'] ?? []));
            $refHex = $witnessRef->toHex();

            if (! isset($witnessMap[$refHex])) {
                continue;
            }

            $receiptHashRaw = $receipt['event_hash'] ?? '';
            if (is_array($receiptHashRaw)) {
                $receiptHashRaw = pack('C*', ...$receiptHashRaw);
            }
            if (! hash_equals($eventHash, (string) $receiptHashRaw)) {
                continue;
            }

            $witnessedAt = (int) ($receipt['witnessed_at_unix'] ?? 0);
            $receiptCbor = \NevesSoftware\Sovereign\Crypto\DeterministicCbor::encode([
                'event_hash' => new CborBytes($eventHash),
                'witness_key_ref' => $witnessRef->toCborArray(),
                'witnessed_at_unix' => $witnessedAt,
            ]);
            $digest = $this->cryptoManager->driver()->blake3(self::DOMAIN_WITNESS_RECEIPT . "\x00" . $receiptCbor);

            if ($this->cryptoManager->driver()->verifyDigest($digest, $sig, $witnessMap[$refHex])) {
                $verifiedWitnesses[$refHex] = true;
            }
        }

        return count($verifiedWitnesses) >= $threshold;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function duplicityProofs(?string $identityRootHashHex = null): array
    {
        if (! $this->useDatabase || ! $this->hasDbTable('sovereign_duplicity_proofs')) {
            if ($identityRootHashHex === null) {
                return $this->memoryDuplicityProofs;
            }

            return array_values(array_filter(
                $this->memoryDuplicityProofs,
                static fn (array $p): bool => $p['identity_root_hash'] === $identityRootHashHex
            ));
        }

        $q = DB::table('sovereign_duplicity_proofs');
        if ($identityRootHashHex !== null) {
            $q->where('identity_root_hash', $identityRootHashHex);
        }

        return $q->get()->map(static fn (object $row): array => [
            'identity_root_hash' => $row->identity_root_hash,
            'seq' => (int) $row->seq,
            'event_a_hash' => $row->event_a_hash,
            'event_b_hash' => $row->event_b_hash,
            'witness_key_ref' => $row->witness_key_ref,
            'proof' => json_decode((string) $row->proof_json, true),
            'detected_at_unix' => (int) $row->detected_at_unix,
        ])->all();
    }

    /**
     * @return array{event_hash: list<int>, witness_key_ref: array<string, mixed>, witnessed_at_unix: int, signature: array<string, mixed>}
     */
    private function signWitnessReceipt(string $eventHash, HybridSecretKey $witnessSecretKey): array
    {
        $now = time();
        $witnessRef = $witnessSecretKey->keyRef();
        $cbor = \NevesSoftware\Sovereign\Crypto\DeterministicCbor::encode([
            'event_hash' => new CborBytes($eventHash),
            'witness_key_ref' => $witnessRef->toCborArray(),
            'witnessed_at_unix' => $now,
        ]);
        $digest = $this->cryptoManager->driver()->blake3(self::DOMAIN_WITNESS_RECEIPT . "\x00" . $cbor);
        $sig = $this->cryptoManager->driver()->signDigest($digest, $witnessSecretKey);

        return [
            'event_hash' => array_values(unpack('C*', $eventHash) ?: []),
            'witness_key_ref' => $witnessRef->toWireArray(),
            'witnessed_at_unix' => $now,
            'signature' => $sig->toWireArray(),
        ];
    }

    private function recordDuplicityProof(
        string $identityRootHex,
        int $seq,
        SignedEnvelope $eventA,
        SignedEnvelope $eventB,
        HybridSecretKey $witnessSecretKey,
    ): HybridSignature {
        $hashA = $eventA->contentHash();
        $hashB = $eventB->contentHash();
        $now = time();

        $proofCbor = \NevesSoftware\Sovereign\Crypto\DeterministicCbor::encode([
            'identity_root_hash' => $identityRootHex,
            'seq' => $seq,
            'event_a_hash' => new CborBytes($hashA),
            'event_b_hash' => new CborBytes($hashB),
            'detected_at_unix' => $now,
        ]);
        $digest = $this->cryptoManager->driver()->blake3(self::DOMAIN_DUPLICITY_PROOF . "\x00" . $proofCbor);
        $sig = $this->cryptoManager->driver()->signDigest($digest, $witnessSecretKey);

        $record = [
            'identity_root_hash' => $identityRootHex,
            'seq' => $seq,
            'event_a_hash' => bin2hex($hashA),
            'event_b_hash' => bin2hex($hashB),
            'witness_key_ref' => $witnessSecretKey->keyRef()->toHex(),
            'proof' => [
                'event_a' => $eventA->toWireArray(),
                'event_b' => $eventB->toWireArray(),
                'signature' => $sig->toWireArray(),
            ],
            'detected_at_unix' => $now,
        ];

        $this->memoryDuplicityProofs[] = $record;

        if ($this->useDatabase && $this->hasDbTable('sovereign_duplicity_proofs')) {
            DB::table('sovereign_duplicity_proofs')->insert([
                'identity_root_hash' => $identityRootHex,
                'seq' => $seq,
                'event_a_hash' => bin2hex($hashA),
                'event_b_hash' => bin2hex($hashB),
                'witness_key_ref' => $witnessSecretKey->keyRef()->toHex(),
                'proof_json' => json_encode($record['proof'], JSON_THROW_ON_ERROR),
                'detected_at_unix' => $now,
                'created_at' => date('Y-m-d H:i:s'),
                'updated_at' => date('Y-m-d H:i:s'),
            ]);
        }

        return $sig;
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function resolveIdentityRootHex(array $payload): string
    {
        if (! empty($payload['identity_root_hash'])) {
            $raw = $payload['identity_root_hash'];

            return $raw instanceof CborBytes ? $raw->toHex() : (string) $raw;
        }

        $prevRaw = $payload['prev_hash'] ?? '';
        $prevHex = $prevRaw instanceof CborBytes ? $prevRaw->toHex() : bin2hex((string) $prevRaw);

        // Walk back in DB/memory to find root hash for prev_hash
        foreach ($this->memoryLog as $rootHex => $entries) {
            foreach ($entries as $entry) {
                if (bin2hex($entry['envelope']->contentHash()) === $prevHex) {
                    return $rootHex;
                }
            }
        }

        if ($this->useDatabase && $this->hasDbTable('sovereign_key_events')) {
            $row = DB::table('sovereign_key_events')->where('event_hash', $prevHex)->first();
            if ($row !== null) {
                return (string) $row->identity_root_hash;
            }
        }

        throw new SovereignException('Cannot resolve identity root hash from KeyEvent payload.');
    }

    /**
     * @return list<array{envelope: SignedEnvelope, receipts: list<array<string, mixed>>}>
     */
    private function loadEvents(string $identityRootHex): array
    {
        if (! $this->useDatabase || ! $this->hasDbTable('sovereign_key_events')) {
            return $this->memoryLog[$identityRootHex] ?? [];
        }

        $rows = DB::table('sovereign_key_events')
            ->where('identity_root_hash', $identityRootHex)
            ->orderBy('seq')
            ->get();

        $out = [];
        foreach ($rows as $row) {
            $out[] = [
                'envelope' => SignedEnvelope::fromWireArray(json_decode((string) $row->envelope_json, true, 512, JSON_THROW_ON_ERROR)),
                'receipts' => json_decode((string) $row->quorum_receipts_json, true, 512, JSON_THROW_ON_ERROR),
            ];
        }

        return $out;
    }

    /**
     * @param  list<array<string, mixed>>  $receipts
     * @param  array<string, mixed>  $payload
     */
    private function storeEvent(
        string $identityRootHex,
        int $seq,
        string $eventHashHex,
        string $eventType,
        SignedEnvelope $envelope,
        array $receipts,
        array $payload,
    ): void {
        $this->memoryLog[$identityRootHex][] = [
            'envelope' => $envelope,
            'receipts' => $receipts,
        ];

        if ($this->useDatabase && $this->hasDbTable('sovereign_key_events')) {
            $quorum = (array) ($payload['quorum_policy'] ?? []);
            $eval = $this->diversityScorer->evaluate(
                (array) ($quorum['witnesses'] ?? []),
                isset($quorum['t']) ? (int) $quorum['t'] : null
            );

            DB::table('sovereign_key_events')->insert([
                'identity_root_hash' => $identityRootHex,
                'seq' => $seq,
                'event_hash' => $eventHashHex,
                'event_type' => $eventType,
                'envelope_json' => json_encode($envelope->toWireArray(), JSON_THROW_ON_ERROR),
                'quorum_receipts_json' => json_encode($receipts, JSON_THROW_ON_ERROR),
                'computed_assurance_tier' => $eval['assurance_tier'],
                'created_at' => date('Y-m-d H:i:s'),
                'updated_at' => date('Y-m-d H:i:s'),
            ]);
        }
    }

    private function hasDbTable(string $table): bool
    {
        try {
            return \Illuminate\Support\Facades\Schema::hasTable($table);
        } catch (\Throwable) {
            return false;
        }
    }
}
