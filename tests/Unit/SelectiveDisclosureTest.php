<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\SelectiveDisclosure;
use NevesSoftware\Sovereign\Crypto\SodiumHybridCryptoDriver;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use PHPUnit\Framework\TestCase;

final class SelectiveDisclosureTest extends TestCase
{
    public function test_pq_safe_merkle_salted_claims_disclose_subset_and_reject_tampering(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $cm = new CryptoManager($driver);
        $sd = new SelectiveDisclosure($cm);

        $issuer = $driver->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1);
        $subject = $driver->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1);

        $issued = $sd->issueCredential(
            claims: [
                'over_21' => true,
                'country' => 'US',
                'ssn_last4' => '9999',
            ],
            subjectKeyRef: $subject->keyRef(),
            issuerSecretKey: $issuer,
            expiresAtUnix: time() + 3600,
        );

        $presentation = $sd->present($issued, ['over_21']);
        $verified = $sd->verifyPresentation($presentation, $issuer->publicKey);
        $this->assertSame(['over_21' => true], $verified);
        $this->assertArrayNotHasKey('ssn_last4', $verified);

        // Tamper disclosed claim value -> must fail Merkle proof
        $presentation['disclosed_claims']['over_21']['value'] = false;
        $this->expectException(SovereignException::class);
        $sd->verifyPresentation($presentation, $issuer->publicKey);
    }
}
