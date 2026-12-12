<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class HybridPublicKey
{
    public function __construct(
        public AlgorithmSuite $suite,
        public string $classicalKey,
        public string $pqcKey,
    ) {
    }

    public function keyRef(): KeyRef
    {
        $canonical = DeterministicCbor::encode([
            'suite' => $this->suite->value,
            'classical_key' => new CborBytes($this->classicalKey),
            'pqc_key' => new CborBytes($this->pqcKey),
        ]);

        return new KeyRef(Blake3::hash($canonical));
    }

    /**
     * @return array{suite: string, classical_key: list<int>, pqc_key: list<int>}
     */
    public function toWireArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'classical_key' => array_values(unpack('C*', $this->classicalKey) ?: []),
            'pqc_key' => array_values(unpack('C*', $this->pqcKey) ?: []),
        ];
    }

    /**
     * @return array{suite: string, classical_key: CborBytes, pqc_key: CborBytes}
     */
    public function toCborArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'classical_key' => new CborBytes($this->classicalKey),
            'pqc_key' => new CborBytes($this->pqcKey),
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromWireArray(array $data): self
    {
        return new self(
            suite: AlgorithmSuite::from((string) ($data['suite'] ?? AlgorithmSuite::HYBRID_STANDARD_V1->value)),
            classicalKey: self::decodeBytes($data['classical_key'] ?? ''),
            pqcKey: self::decodeBytes($data['pqc_key'] ?? ''),
        );
    }

    private static function decodeBytes(mixed $val): string
    {
        if ($val instanceof CborBytes) {
            return $val->raw;
        }
        if (is_array($val)) {
            return $val === [] ? '' : pack('C*', ...$val);
        }

        return (string) $val;
    }
}
