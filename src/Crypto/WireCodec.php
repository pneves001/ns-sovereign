<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final class WireCodec
{
    public static function decodeBytes(mixed $value): string
    {
        if ($value instanceof CborBytes) {
            return $value->raw;
        }
        if (is_array($value)) {
            return $value === [] ? '' : pack('C*', ...$value);
        }

        return (string) $value;
    }

    /**
     * @return list<int>
     */
    public static function encodeBytes(string $raw): array
    {
        return array_values(unpack('C*', $raw) ?: []);
    }
}
