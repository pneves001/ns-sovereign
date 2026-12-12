<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Console;

use Illuminate\Console\Command;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\InterOrb\PeerRegistry;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Keri\DiversityScorer;
use NevesSoftware\Sovereign\Keri\KeyEventLog;

final class SovereignWitnessStatusCommand extends Command
{
    protected $signature = 'sovereign:witness:status';

    protected $description = 'Display Sovereign node roles, PQC driver, diversity metadata, ORB servants, and duplicity status';

    public function handle(
        Orb $orb,
        PeerRegistry $peers,
        CryptoManager $cryptoManager,
        KeyEventLog $keyEventLog,
        DiversityScorer $diversityScorer,
    ): int {
        $roles = (array) config('sovereign.roles', []);
        $enabledRoles = array_keys(array_filter($roles));
        $op = (array) config('sovereign.operator', []);

        $this->table(
            ['Property', 'Value'],
            [
                ['ORB ID', $orb->orbId()],
                ['Enabled Roles', implode(', ', $enabledRoles) ?: 'none'],
                ['Crypto Driver', $cryptoManager->driver()->driverName()],
                ['Default Suite', $cryptoManager->defaultSuite()->value],
                ['Operator ID', (string) ($op['operator_id'] ?? 'unknown')],
                ['ASN / Jurisdiction', (string) ($op['asn'] ?? '') . ' / ' . (string) ($op['jurisdiction_iso'] ?? '')],
                ['Activated Servants', implode(', ', array_keys($orb->poa()->activatedObjects())) ?: 'none'],
                ['Bridged Peers', (string) count($peers->all())],
                ['Duplicity Proofs Logged', (string) count($keyEventLog->duplicityProofs())],
                ['Recommended Quorum (N=1)', (string) $diversityScorer::requiredBftQuorum(1)],
            ]
        );

        return self::SUCCESS;
    }
}
