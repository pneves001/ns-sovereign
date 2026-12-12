<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class KeyRef
{
    public function __construct(
        public string $blake3Hash,
    ) {
        if (strlen($this->blake3Hash) !== 32) {
            throw new \InvalidArgumentException('KeyRef must be exactly 32 bytes (BLAKE3-256).');
        }
    }

    public static function fromHex(string $hex): self
    {
        $bin = hex2bin($hex);
        if ($bin === false) {
            throw new \InvalidArgumentException('Invalid hex KeyRef.');
        }

        return new self($bin);
    }

    public function toHex(): string
    {
        return bin2hex($this->blake3Hash);
    }

    public function equals(self $other): bool
    {
        return hash_equals($this->blake3Hash, $other->blake3Hash);
    }

    /**
     * @return array{blake3_hash: list<int>}
     */
    public function toWireArray(): array
    {
        return [
            'blake3_hash' => array_values(unpack('C*', $this->blake3Hash) ?: []),
        ];
    }

    /**
     * @return array{blake3_hash: CborBytes}
     */
    public function toCborArray(): array
    {
        return [
            'blake3_hash' => new CborBytes($this->blake3Hash),
        ];
    }

    /**
     * @param  array<string, mixed>  $data
     */
    public static function fromWireArray(array $data): self
    {
        $raw = $data['blake3_hash'] ?? '';
        if (is_array($raw)) {
            $raw = pack('C*', ...$raw);
        } elseif ($raw instanceof CborBytes) {
            $raw = $raw->raw;
        }

        return new self((string) $raw);
    }
}
