<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Crypto\ShamirSecretSharing;
use NevesSoftware\Sovereign\Crypto\SodiumHybridCryptoDriver;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use PHPUnit\Framework\TestCase;

final class ShamirAndPssTest extends TestCase
{
    public function test_shamir_threshold_and_pss_rebalancing_preserve_secret(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $shamir = new ShamirSecretSharing($driver);

        $secret = random_bytes(32);
        $shares = $shamir->split($secret, 2, 3);

        // Any 2-of-3 recovers secret
        $this->assertSame($secret, $shamir->combine([$shares[0], $shares[2]]));

        // Proactive refresh rotates shares while preserving secret
        $refreshed = $shamir->refreshShares($shares, 2);
        $this->assertNotSame($shares[0]['y'], $refreshed[0]['y']);
        $this->assertSame($secret, $shamir->combine([$refreshed[1], $refreshed[2]]));

        // Rebalance from (2, 3) -> (4, 6) -> (2, 4)
        $rebalanced = $shamir->rebalanceShares($refreshed, 2, 4, 6);
        $this->assertCount(6, $rebalanced);
        $this->assertSame($secret, $shamir->combine(array_slice($rebalanced, 1, 4)));
    }

    public function test_passphrase_wrapped_guardian_shares_block_colluding_guardians_without_passphrase(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $shamir = new ShamirSecretSharing($driver);

        $masterKey = random_bytes(32);
        $shares = $shamir->splitWithPassphrase($masterKey, 'correct-horse-battery-staple', 3, 5);

        $this->assertSame($masterKey, $shamir->combineWithPassphrase(array_slice($shares, 0, 3), 'correct-horse-battery-staple'));

        // Even if all 5 guardians collude without the user passphrase, decryption fails
        $this->expectException(SovereignException::class);
        $shamir->combineWithPassphrase($shares, 'wrong-passphrase');
    }
}
