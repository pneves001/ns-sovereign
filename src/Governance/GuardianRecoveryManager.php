<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Governance;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use NevesSoftware\Sovereign\Crypto\CryptoDriverInterface;
use NevesSoftware\Sovereign\Crypto\ShamirSecretSharing;
use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Human-Factor Hardened Guardian Recovery, 4-Word Ritual Verification (with retry lockout),
 * Liveness Heartbeats, Time-Locked Recovery Windows (48-72h), and
 * Dead-Man's Switch Inheritance (30-90d).
 */
final class GuardianRecoveryManager
{
    public const MAX_WORD_ATTEMPTS = 3;

    private const WORDLIST = [
        'amber', 'anchor', 'atlas', 'aurora', 'beacon', 'birch', 'breeze', 'canyon',
        'cedar', 'cipher', 'cobalt', 'comet', 'coral', 'crest', 'dawn', 'delta',
        'echo', 'ember', 'falcon', 'fjord', 'flint', 'forest', 'frost', 'glacier',
        'harbor', 'haven', 'horizon', 'ivory', 'jasper', 'juniper', 'kestrel', 'lantern',
        'lumen', 'maple', 'meadow', 'meridian', 'mist', 'nebula', 'north', 'oak',
        'obsidian', 'onyx', 'orbit', 'osprey', 'pebble', 'phoenix', 'pine', 'prism',
        'quartz', 'raven', 'ridge', 'river', 'saffron', 'sequoia', 'shadow', 'sierra',
        'solstice', 'spruce', 'summit', 'timber', 'topaz', 'valley', 'vertex', 'zephyr',
    ];

    /** @var array<string, array<string, mixed>> */
    private array $pendingRecoveries = [];

    /** @var array<string, array{guardian_id: string, trust_domain: string, last_seen_unix: int}> */
    private array $guardianHeartbeats = [];

    /** @var array<string, int> Failed 4-word ritual attempts per recoveryId */
    private array $failedWordAttempts = [];

    /** @var array<string, bool> Locked recoveryIds */
    private array $lockedRecoveryIds = [];

    public function __construct(
        private readonly CryptoDriverInterface $crypto,
        private readonly int $timelockHours = 48,
        private readonly int $deadMansDays = 45,
        private readonly bool $useDatabase = true,
    ) {
    }

    /**
     * Generate a 4-word out-of-band verification phrase for guardian recovery rituals
     * (blocks one-tap social engineering).
     *
     * @return list<string>
     */
    public function generateFourWordPhrase(): array
    {
        $words = [];
        $count = count(self::WORDLIST);
        for ($i = 0; $i < 4; $i++) {
            $words[] = self::WORDLIST[random_int(0, $count - 1)];
        }

        return $words;
    }

    /**
     * Initiate a time-locked recovery request requiring 4-word out-of-band confirmation
     * and waiting 48-72 hours while active devices receive Reverb push alerts.
     *
     * @param  list<string>  $expectedWords
     * @param  list<string>  $guardianEnteredWords
     * @return array<string, mixed>
     */
    public function initiateRecovery(
        string $recoveryId,
        string $identityRootHex,
        array $expectedWords,
        array $guardianEnteredWords,
        int $nowUnix = 0,
        bool $isDeadMansSwitch = false,
        ?string $scopedSubVault = null,
    ): array {
        $now = $nowUnix > 0 ? $nowUnix : time();
        if ($this->isRecoveryLocked($recoveryId)) {
            throw new SovereignException("Recovery [{$recoveryId}] is locked after repeated failed 4-word ritual attempts.");
        }

        $normalizedExpected = array_map(static fn (string $w): string => strtolower(trim($w)), $expectedWords);
        $normalizedEntered = array_map(static fn (string $w): string => strtolower(trim($w)), $guardianEnteredWords);

        if (count($normalizedExpected) !== 4 || $normalizedExpected !== $normalizedEntered) {
            $this->recordFailedWordAttempt($recoveryId, $identityRootHex);
            throw new SovereignException('Guardian 4-word out-of-band verification ritual failed.');
        }

        $delaySeconds = $isDeadMansSwitch
            ? max(30, min(90, $this->deadMansDays)) * 86400
            : max(48, min(72, $this->timelockHours)) * 3600;

        $record = [
            'recovery_id' => $recoveryId,
            'identity_root_hash' => $identityRootHex,
            'initiated_at_unix' => $now,
            'activates_at_unix' => $now + $delaySeconds,
            'status' => 'PENDING_TIMELOCK',
            'is_dead_mans_switch' => $isDeadMansSwitch,
            'scoped_sub_vault' => $scopedSubVault,
        ];

        $this->pendingRecoveries[$recoveryId] = $record;
        $this->persistRecovery($record);

        return $record;
    }

    public function cancelRecovery(string $recoveryId, string $cancelledByDeviceRef): array
    {
        $rec = $this->loadRecovery($recoveryId);
        if ($rec === null) {
            throw new SovereignException("Unknown recovery [{$recoveryId}].");
        }

        $rec['status'] = 'CANCELLED';
        $rec['cancelled_by'] = $cancelledByDeviceRef;
        $rec['cancelled_at_unix'] = time();
        $this->pendingRecoveries[$recoveryId] = $rec;
        $this->persistRecovery($rec);

        return $rec;
    }

    public function canFinalizeRecovery(string $recoveryId, ?int $nowUnix = null): bool
    {
        $rec = $this->loadRecovery($recoveryId);
        if ($rec === null || $rec['status'] !== 'PENDING_TIMELOCK' || $this->isRecoveryLocked($recoveryId)) {
            return false;
        }

        return ($nowUnix ?? time()) >= $rec['activates_at_unix'];
    }

    /**
     * Complete passphrase-protected Shamir guardian recovery only after timelock expires.
     *
     * @param  list<array{x: int, y: string}>  $shares
     */
    public function finalizeRecovery(
        string $recoveryId,
        array $shares,
        string $passphrase,
        ?int $nowUnix = null,
    ): string {
        if (! $this->canFinalizeRecovery($recoveryId, $nowUnix)) {
            throw new SovereignException('Recovery cannot be finalized: timelock active or recovery cancelled.');
        }

        $shamir = new ShamirSecretSharing($this->crypto);

        return $shamir->combineWithPassphrase($shares, $passphrase);
    }

    public function recordGuardianHeartbeat(string $guardianId, string $trustDomain, ?int $timestampUnix = null): void
    {
        $this->guardianHeartbeats[$guardianId] = [
            'guardian_id' => $guardianId,
            'trust_domain' => $trustDomain,
            'last_seen_unix' => $timestampUnix ?? time(),
        ];
    }

    /**
     * Return guardian IDs that missed liveness heartbeat window.
     *
     * @return list<string>
     */
    public function staleGuardians(int $maxAgeSeconds = 604800, ?int $nowUnix = null): array
    {
        $now = $nowUnix ?? time();
        $stale = [];
        foreach ($this->guardianHeartbeats as $id => $info) {
            if (($now - $info['last_seen_unix']) > $maxAgeSeconds) {
                $stale[] = $id;
            }
        }

        return $stale;
    }

    private function isRecoveryLocked(string $recoveryId): bool
    {
        if (! empty($this->lockedRecoveryIds[$recoveryId])) {
            return true;
        }
        if ($this->useDatabase && $this->hasRecoveriesTable()) {
            return (bool) DB::table('sovereign_recoveries')->where('recovery_id', $recoveryId)->value('locked');
        }

        return false;
    }

    private function recordFailedWordAttempt(string $recoveryId, string $identityRootHex): void
    {
        $attempts = ($this->failedWordAttempts[$recoveryId] ?? 0) + 1;
        $this->failedWordAttempts[$recoveryId] = $attempts;
        $locked = $attempts >= self::MAX_WORD_ATTEMPTS;
        if ($locked) {
            $this->lockedRecoveryIds[$recoveryId] = true;
        }

        if ($this->useDatabase && $this->hasRecoveriesTable()) {
            $row = DB::table('sovereign_recoveries')->where('recovery_id', $recoveryId)->first();
            $dbAttempts = $row !== null ? ((int) $row->failed_attempts + 1) : $attempts;
            $dbLocked = $dbAttempts >= self::MAX_WORD_ATTEMPTS;
            DB::table('sovereign_recoveries')->updateOrInsert(
                ['recovery_id' => $recoveryId],
                [
                    'identity_root_hash' => $identityRootHex,
                    'failed_attempts' => $dbAttempts,
                    'locked' => $dbLocked,
                    'status' => $dbLocked ? 'LOCKED' : ($row->status ?? 'FAILED_ATTEMPT'),
                    'updated_at' => date('Y-m-d H:i:s'),
                    'created_at' => date('Y-m-d H:i:s'),
                ]
            );
        }
    }

    /**
     * @param  array<string, mixed>  $record
     */
    private function persistRecovery(array $record): void
    {
        if (! $this->useDatabase || ! $this->hasRecoveriesTable()) {
            return;
        }

        DB::table('sovereign_recoveries')->updateOrInsert(
            ['recovery_id' => $record['recovery_id']],
            [
                'identity_root_hash' => $record['identity_root_hash'],
                'initiated_at_unix' => $record['initiated_at_unix'],
                'activates_at_unix' => $record['activates_at_unix'],
                'status' => $record['status'],
                'is_dead_mans_switch' => (bool) $record['is_dead_mans_switch'],
                'scoped_sub_vault' => $record['scoped_sub_vault'] ?? null,
                'cancelled_by' => $record['cancelled_by'] ?? null,
                'updated_at' => date('Y-m-d H:i:s'),
                'created_at' => date('Y-m-d H:i:s'),
            ]
        );
    }

    /**
     * @return array<string, mixed>|null
     */
    private function loadRecovery(string $recoveryId): ?array
    {
        if (isset($this->pendingRecoveries[$recoveryId])) {
            return $this->pendingRecoveries[$recoveryId];
        }

        if (! $this->useDatabase || ! $this->hasRecoveriesTable()) {
            return null;
        }

        $row = DB::table('sovereign_recoveries')->where('recovery_id', $recoveryId)->first();
        if ($row === null) {
            return null;
        }

        return [
            'recovery_id' => (string) $row->recovery_id,
            'identity_root_hash' => (string) $row->identity_root_hash,
            'initiated_at_unix' => (int) $row->initiated_at_unix,
            'activates_at_unix' => (int) $row->activates_at_unix,
            'status' => (string) $row->status,
            'is_dead_mans_switch' => (bool) $row->is_dead_mans_switch,
            'scoped_sub_vault' => $row->scoped_sub_vault,
            'cancelled_by' => $row->cancelled_by,
        ];
    }

    private function hasRecoveriesTable(): bool
    {
        try {
            return Schema::hasTable('sovereign_recoveries');
        } catch (\Throwable) {
            return false;
        }
    }
}
