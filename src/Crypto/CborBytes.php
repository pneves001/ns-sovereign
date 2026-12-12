<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

/**
 * Explicit byte-string wrapper for Deterministic CBOR (RFC 8949 major type 2),
 * distinguishing binary buffers from UTF-8 text strings (major type 3).
 */
final readonly class CborBytes
{
    public function __construct(
        public string $raw,
    ) {
    }

    public static function fromHex(string $hex): self
    {
        $bin = hex2bin($hex);
        if ($bin === false) {
            throw new \InvalidArgumentException('Invalid hexadecimal string for CborBytes.');
        }

        return new self($bin);
    }

    public function toHex(): string
    {
        return bin2hex($this->raw);
    }

    public function toBase64(): string
    {
        return base64_encode($this->raw);
    }
}
