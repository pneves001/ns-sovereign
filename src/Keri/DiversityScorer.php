<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Keri;

/**
 * Anti-Sybil Witness Diversity Scorer & Assurance Tier calculator.
 * Enforces N = 1 -> N >> 1 monotonic security scaling:
 * - N = 1: Tier 1 (bootstrap)
 * - N = 2..3 (or insufficient diversity): Tier 2
 * - N >= 4 with t >= floor(2N/3)+1 and multi-ASN/jurisdiction/operator diversity: Tier 3
 */
final class DiversityScorer
{
    public function __construct(
        private readonly int $minAsns = 2,
        private readonly int $minJurisdictions = 2,
    ) {
    }

    public static function requiredBftQuorum(int $n): int
    {
        if ($n <= 1) {
            return 1;
        }
        if ($n <= 3) {
            return $n === 2 ? 2 : 2;
        }

        return (int) floor((2 * $n) / 3) + 1;
    }

    /**
     * Evaluate a list of witness descriptors from QuorumPolicy.witnesses.
     *
     * @param  list<array<string, mixed>>  $witnesses
     * @return array{
     *   n: int,
     *   recommended_t: int,
     *   distinct_operators: int,
     *   distinct_asns: int,
     *   distinct_jurisdictions: int,
     *   assurance_tier: int,
     *   warnings: list<string>
     * }
     */
    public function evaluate(array $witnesses, ?int $configuredThreshold = null): array
    {
        $n = count($witnesses);
        $recommendedT = self::requiredBftQuorum($n);
        $t = $configuredThreshold ?? $recommendedT;

        $operators = [];
        $asns = [];
        $jurisdictions = [];

        foreach ($witnesses as $w) {
            if (! empty($w['operator_id'])) {
                $operators[(string) $w['operator_id']] = true;
            }
            if (! empty($w['asn'])) {
                $asns[(string) $w['asn']] = true;
            }
            if (! empty($w['jurisdiction_iso'])) {
                $jurisdictions[strtoupper((string) $w['jurisdiction_iso'])] = true;
            }
        }

        $distinctOps = count($operators);
        $distinctAsns = count($asns);
        $distinctJuris = count($jurisdictions);
        $warnings = [];

        if ($n > 1 && $distinctOps < $n) {
            $warnings[] = "Witness concentration risk: only {$distinctOps} distinct operator(s) across {$n} witnesses.";
        }
        if ($n >= 3 && $distinctAsns < $this->minAsns) {
            $warnings[] = "Network concentration risk: only {$distinctAsns} distinct ASN(s) (recommended >= {$this->minAsns}).";
        }
        if ($n >= 3 && $distinctJuris < $this->minJurisdictions) {
            $warnings[] = "Jurisdiction concentration risk: only {$distinctJuris} distinct jurisdiction(s) (recommended >= {$this->minJurisdictions}).";
        }
        if ($n >= 4 && $t < $recommendedT) {
            $warnings[] = "Configured quorum threshold t={$t} is below BFT threshold {$recommendedT} for N={$n}.";
        }

        $tier = 1;
        if ($n >= 2 && $t >= 2) {
            $tier = 2;
        }
        if (
            $n >= 4
            && $t >= $recommendedT
            && $distinctOps >= 3
            && $distinctAsns >= $this->minAsns
            && $distinctJuris >= $this->minJurisdictions
        ) {
            $tier = 3;
        }

        return [
            'n' => $n,
            'recommended_t' => $recommendedT,
            'distinct_operators' => $distinctOps,
            'distinct_asns' => $distinctAsns,
            'distinct_jurisdictions' => $distinctJuris,
            'assurance_tier' => $tier,
            'warnings' => $warnings,
        ];
    }
}
