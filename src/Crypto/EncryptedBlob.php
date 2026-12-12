<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class EncryptedBlob
{
    public function __construct(
        public AlgorithmSuite $suite,
        public string $nonce,
        public string $ciphertext,
        public string $associatedDataHash,
        public int $paddedBucketBytes,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toWireArray(): array
    {
        return [
            'suite' => $this->suite->value,
            'nonce' => array_values(unpack('C*', $this->nonce) ?: []),
            'ciphertext' => array_values(unpack('C*', $this->ciphertext) ?: []),
            'associated_data_hash' => array_values(unpack('C*', $this->associatedDataHash) ?: []),
            'padded_bucket_bytes' => $this->paddedBucketBytes,
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromWireArray(array $data): self
    {
        return new self(
            suite: AlgorithmSuite::from((string) ($data['suite'] ?? AlgorithmSuite::HYBRID_STANDARD_V1->value)),
            nonce: self::decodeBytes($data['nonce'] ?? ''),
            ciphertext: self::decodeBytes($data['ciphertext'] ?? ''),
            associatedDataHash: self::decodeBytes($data['associated_data_hash'] ?? ''),
            paddedBucketBytes: (int) ($data['padded_bucket_bytes'] ?? 0),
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
