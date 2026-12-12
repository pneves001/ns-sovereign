<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Keri\DiversityScorer;
use PHPUnit\Framework\TestCase;

final class DiversityScorerTest extends TestCase
{
    public function test_scaling_quorum_thresholds_and_sybil_diversity_scoring(): void
    {
        $scorer = new DiversityScorer(minAsns: 2, minJurisdictions: 2);

        $this->assertSame(1, DiversityScorer::requiredBftQuorum(1));
        $this->assertSame(2, DiversityScorer::requiredBftQuorum(2));
        $this->assertSame(2, DiversityScorer::requiredBftQuorum(3));
        $this->assertSame(3, DiversityScorer::requiredBftQuorum(4));
        $this->assertSame(5, DiversityScorer::requiredBftQuorum(7));
        $this->assertSame(7, DiversityScorer::requiredBftQuorum(10));

        // Concentrated Sybil set (same operator, same ASN, same jurisdiction)
        $sybil = $scorer->evaluate([
            ['operator_id' => 'acme', 'asn' => 64512, 'jurisdiction_iso' => 'US'],
            ['operator_id' => 'acme', 'asn' => 64512, 'jurisdiction_iso' => 'US'],
            ['operator_id' => 'acme', 'asn' => 64512, 'jurisdiction_iso' => 'US'],
            ['operator_id' => 'acme', 'asn' => 64512, 'jurisdiction_iso' => 'US'],
        ]);
        $this->assertSame(2, $sybil['assurance_tier']);
        $this->assertNotEmpty($sybil['warnings']);

        // Diverse BFT set (4 operators, 4 ASNs, 3 jurisdictions)
        $diverse = $scorer->evaluate([
            ['operator_id' => 'op-1', 'asn' => 1001, 'jurisdiction_iso' => 'US'],
            ['operator_id' => 'op-2', 'asn' => 1002, 'jurisdiction_iso' => 'CH'],
            ['operator_id' => 'op-3', 'asn' => 1003, 'jurisdiction_iso' => 'DE'],
            ['operator_id' => 'op-4', 'asn' => 1004, 'jurisdiction_iso' => 'JP'],
        ]);
        $this->assertSame(3, $diverse['assurance_tier']);
        $this->assertSame([], $diverse['warnings']);
    }
}
