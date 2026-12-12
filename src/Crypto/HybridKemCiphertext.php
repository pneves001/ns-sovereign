<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class HybridKemCiphertext
{
    public function __construct(
        public AlgorithmSuite $suite,
        public KeyRef $recipientKeyRef,
        public string $classicalEphemeralPub,
        public string $pqcCiphertext,
        public string $wrappedDekNonce,
        public string $wrappedDekCiphertext,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toWireArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'recipient_key_ref' => $this->recipientKeyRef->toWireArray(),
            'classical_ephemeral_pub' => array_values(unpack('C*', $this->classicalEphemeralPub) ?: []),
            'pqc_ciphertext' => array_values(unpack('C*', $this->pqcCiphertext) ?: []),
            'wrapped_dek_nonce' => array_values(unpack('C*', $this->wrappedDekNonce) ?: []),
            'wrapped_dek_ciphertext' => array_values(unpack('C*', $this->wrappedDekCiphertext) ?: []),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function toCborArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'recipient_key_ref' => $this->recipientKeyRef->toCborArray(),
            'classical_ephemeral_pub' => new CborBytes($this->classicalEphemeralPub),
            'pqc_ciphertext' => new CborBytes($this->pqcCiphertext),
            'wrapped_dek_nonce' => new CborBytes($this->wrappedDekNonce),
            'wrapped_dek_ciphertext' => new CborBytes($this->wrappedDekCiphertext),
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromWireArray(array $data): self
    {
        return new self(
            suite: AlgorithmSuite::from((string) ($data['suite'] ?? AlgorithmSuite::HYBRID_STANDARD_V1->value)),
            recipientKeyRef: KeyRef::fromWireArray((array) ($data['recipient_key_ref'] ?? [])),
            classicalEphemeralPub: self::decodeBytes($data['classical_ephemeral_pub'] ?? ''),
            pqcCiphertext: self::decodeBytes($data['pqc_ciphertext'] ?? ''),
            wrappedDekNonce: self::decodeBytes($data['wrapped_dek_nonce'] ?? ''),
            wrappedDekCiphertext: self::decodeBytes($data['wrapped_dek_ciphertext'] ?? ''),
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
