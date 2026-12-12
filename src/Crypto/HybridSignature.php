<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class HybridSignature
{
    public function __construct(
        public AlgorithmSuite $suite,
        public KeyRef $signerKeyRef,
        public string $classicalSig,
        public string $pqcSig,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toWireArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'signer_key_ref' => $this->signerKeyRef->toWireArray(),
            'classical_sig' => array_values(unpack('C*', $this->classicalSig) ?: []),
            'pqc_sig' => array_values(unpack('C*', $this->pqcSig) ?: []),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function toCborArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'signer_key_ref' => $this->signerKeyRef->toCborArray(),
            'classical_sig' => new CborBytes($this->classicalSig),
            'pqc_sig' => new CborBytes($this->pqcSig),
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromWireArray(array $data): self
    {
        return new self(
            suite: AlgorithmSuite::from((string) ($data['suite'] ?? AlgorithmSuite::HYBRID_STANDARD_V1->value)),
            signerKeyRef: KeyRef::fromWireArray((array) ($data['signer_key_ref'] ?? [])),
            classicalSig: self::decodeBytes($data['classical_sig'] ?? ''),
            pqcSig: self::decodeBytes($data['pqc_sig'] ?? ''),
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
