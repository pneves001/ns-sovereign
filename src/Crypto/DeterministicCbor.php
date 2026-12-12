<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Pure-PHP RFC 8949 Section 4.2 Deterministic CBOR encoder and decoder.
 *
 * Enforces:
 * - Shortest possible integer/length encodings
 * - Map keys sorted by raw encoded CBOR key bytes (length-first lexicographical)
 * - Definite-length arrays, maps, byte strings, and UTF-8 text strings only
 */
final class DeterministicCbor
{
    public const MAX_DEPTH = 32;

    public static function encode(mixed $value, int $depth = 0): string
    {
        if ($depth > self::MAX_DEPTH) {
            throw new SovereignException('CBOR maximum nesting depth exceeded.');
        }

        if ($value === null) {
            return "\xF6";
        }

        if (is_bool($value)) {
            return $value ? "\xF5" : "\xF4";
        }

        if (is_int($value)) {
            return $value >= 0
                ? self::encodeHead(0, $value)
                : self::encodeHead(1, -1 - $value);
        }

        if (is_float($value)) {
            if (! is_finite($value)) {
                throw new SovereignException('Non-finite floats are disallowed in canonical CBOR payloads.');
            }
            $normalized = $value === 0.0 ? 0.0 : $value;
            $f32 = pack('G', $normalized);
            $unpacked32 = unpack('G', $f32);
            if ($unpacked32 !== false && (float) $unpacked32[1] === $normalized) {
                return "\xFA" . $f32;
            }

            return "\xFB" . pack('E', $normalized);
        }

        if ($value instanceof CborBytes) {
            return self::encodeHead(2, strlen($value->raw)) . $value->raw;
        }

        if (is_string($value)) {
            if (! mb_check_encoding($value, 'UTF-8')) {
                throw new SovereignException('CBOR text string must be valid UTF-8.');
            }

            return self::encodeHead(3, strlen($value)) . $value;
        }

        if ($value instanceof \BackedEnum) {
            return self::encode($value->value, $depth);
        }

        if (is_object($value) && method_exists($value, 'toCborArray')) {
            return self::encode($value->toCborArray(), $depth);
        }

        if (is_object($value) && method_exists($value, 'toArray')) {
            return self::encode($value->toArray(), $depth);
        }

        if (is_array($value)) {
            if ($value === [] || array_is_list($value)) {
                $out = self::encodeHead(4, count($value));
                foreach ($value as $item) {
                    $out .= self::encode($item, $depth + 1);
                }

                return $out;
            }

            // Associative array => CBOR map sorted by encoded key bytes (RFC 8949 Sec 4.2.1)
            $entries = [];
            foreach ($value as $k => $v) {
                $encodedKey = self::encode(is_int($k) ? $k : (string) $k, $depth + 1);
                $entries[] = [$encodedKey, self::encode($v, $depth + 1)];
            }

            usort($entries, static function (array $a, array $b): int {
                $lenCmp = strlen($a[0]) <=> strlen($b[0]);

                return $lenCmp !== 0 ? $lenCmp : strcmp($a[0], $b[0]);
            });

            $out = self::encodeHead(5, count($entries));
            foreach ($entries as [$kBytes, $vBytes]) {
                $out .= $kBytes . $vBytes;
            }

            return $out;
        }

        throw new SovereignException('Unsupported type for Deterministic CBOR encoding: ' . get_debug_type($value));
    }

    public static function decode(string $cbor): mixed
    {
        $offset = 0;
        $result = self::decodeItem($cbor, $offset, 0);
        if ($offset !== strlen($cbor)) {
            throw new SovereignException('Trailing bytes after CBOR payload.');
        }

        return $result;
    }

    private static function encodeHead(int $majorType, int $arg): string
    {
        $mt = $majorType << 5;

        if ($arg < 0) {
            throw new SovereignException('CBOR unsigned argument cannot be negative.');
        }

        if ($arg <= 23) {
            return chr($mt | $arg);
        }

        if ($arg <= 0xFF) {
            return chr($mt | 24) . chr($arg);
        }

        if ($arg <= 0xFFFF) {
            return chr($mt | 25) . pack('n', $arg);
        }

        if ($arg <= 0xFFFFFFFF) {
            return chr($mt | 26) . pack('N', $arg);
        }

        return chr($mt | 27) . pack('J', $arg);
    }

    private static function decodeItem(string $buf, int &$offset, int $depth = 0): mixed
    {
        if ($depth > self::MAX_DEPTH) {
            throw new SovereignException('CBOR maximum nesting depth exceeded.');
        }

        if ($offset >= strlen($buf)) {
            throw new SovereignException('Unexpected end of CBOR input.');
        }

        $initial = ord($buf[$offset++]);
        $majorType = $initial >> 5;
        $ai = $initial & 0x1F;

        if ($majorType === 7) {
            return match ($ai) {
                20 => false,
                21 => true,
                22 => null,
                26 => self::readFloat32($buf, $offset),
                27 => self::readFloat64($buf, $offset),
                default => throw new SovereignException("Unsupported CBOR simple/float value: {$ai}"),
            };
        }

        $arg = self::decodeArg($buf, $offset, $ai);

        return match ($majorType) {
            0 => $arg,
            1 => -1 - $arg,
            2 => new CborBytes(self::readSlice($buf, $offset, $arg)),
            3 => self::readUtf8($buf, $offset, $arg),
            4 => self::decodeArray($buf, $offset, $arg, $depth + 1),
            5 => self::decodeMap($buf, $offset, $arg, $depth + 1),
            default => throw new SovereignException("Unsupported CBOR major type: {$majorType}"),
        };
    }

    private static function decodeArg(string $buf, int &$offset, int $ai): int
    {
        if ($ai <= 23) {
            return $ai;
        }

        if ($ai === 24) {
            $val = ord(self::readSlice($buf, $offset, 1));
            if ($val < 24) {
                throw new SovereignException('Non-canonical CBOR 1-byte integer encoding.');
            }

            return $val;
        }

        if ($ai === 25) {
            $unpacked = unpack('n', self::readSlice($buf, $offset, 2));
            $val = (int) $unpacked[1];
            if ($val <= 0xFF) {
                throw new SovereignException('Non-canonical CBOR 2-byte integer encoding.');
            }

            return $val;
        }

        if ($ai === 26) {
            $unpacked = unpack('N', self::readSlice($buf, $offset, 4));
            $val = (int) $unpacked[1];
            if ($val <= 0xFFFF) {
                throw new SovereignException('Non-canonical CBOR 4-byte integer encoding.');
            }

            return $val;
        }

        if ($ai === 27) {
            $unpacked = unpack('J', self::readSlice($buf, $offset, 8));
            $val = (int) $unpacked[1];
            if ($val >= 0 && $val <= 0xFFFFFFFF) {
                throw new SovereignException('Non-canonical CBOR 8-byte integer encoding.');
            }

            return $val;
        }

        throw new SovereignException("Indefinite-length or invalid CBOR additional info: {$ai}");
    }

    private static function readFloat32(string $buf, int &$offset): float
    {
        $unpacked = unpack('G', self::readSlice($buf, $offset, 4));
        $val = (float) $unpacked[1];
        if (! is_finite($val)) {
            throw new SovereignException('Non-finite float32 disallowed in canonical CBOR.');
        }

        return $val;
    }

    private static function readFloat64(string $buf, int &$offset): float
    {
        $unpacked = unpack('E', self::readSlice($buf, $offset, 8));
        $val = (float) $unpacked[1];
        if (! is_finite($val)) {
            throw new SovereignException('Non-finite float64 disallowed in canonical CBOR.');
        }

        return $val;
    }

    private static function readUtf8(string $buf, int &$offset, int $length): string
    {
        $str = self::readSlice($buf, $offset, $length);
        if (! mb_check_encoding($str, 'UTF-8')) {
            throw new SovereignException('Invalid UTF-8 in CBOR text string.');
        }

        return $str;
    }

    private static function readSlice(string $buf, int &$offset, int $length): string
    {
        if ($offset + $length > strlen($buf)) {
            throw new SovereignException('Truncated CBOR payload.');
        }

        $slice = substr($buf, $offset, $length);
        $offset += $length;

        return $slice;
    }

    /**
     * @return list<mixed>
     */
    private static function decodeArray(string $buf, int &$offset, int $count, int $depth): array
    {
        $items = [];
        for ($i = 0; $i < $count; $i++) {
            $items[] = self::decodeItem($buf, $offset, $depth);
        }

        return $items;
    }

    /**
     * @return array<int|string, mixed>
     */
    private static function decodeMap(string $buf, int &$offset, int $count, int $depth): array
    {
        $map = [];
        $prevKeyBytes = null;

        for ($i = 0; $i < $count; $i++) {
            $keyStart = $offset;
            $key = self::decodeItem($buf, $offset, $depth);
            $keyBytes = substr($buf, $keyStart, $offset - $keyStart);

            if ($prevKeyBytes !== null) {
                $lenCmp = strlen($prevKeyBytes) <=> strlen($keyBytes);
                $cmp = $lenCmp !== 0 ? $lenCmp : strcmp($prevKeyBytes, $keyBytes);
                if ($cmp >= 0) {
                    throw new SovereignException('Non-canonical CBOR map key ordering.');
                }
            }
            $prevKeyBytes = $keyBytes;

            if (! is_int($key) && ! is_string($key)) {
                throw new SovereignException('CBOR map keys must be integers or text strings.');
            }

            $map[$key] = self::decodeItem($buf, $offset, $depth);
        }

        return $map;
    }
}
