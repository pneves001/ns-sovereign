<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\DeterministicCbor;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use PHPUnit\Framework\TestCase;

final class DeterministicCborTest extends TestCase
{
    public function test_map_keys_are_sorted_deterministically_by_encoded_byte_length_then_lexicographically(): void
    {
        $cborA = DeterministicCbor::encode(['bb' => 1, 'z' => 2, 'a' => 3]);
        $cborB = DeterministicCbor::encode(['a' => 3, 'bb' => 1, 'z' => 2]);

        $this->assertSame($cborA, $cborB);

        // Expected key order: 'a' (len 2: 0x6161), 'z' (len 2: 0x617a), 'bb' (len 3: 0x626262)
        $expected = "\xA3" . "\x61a\x03" . "\x61z\x02" . "\x62bb\x01";
        $this->assertSame($expected, $cborA);
    }

    public function test_roundtrips_integers_byte_strings_text_arrays_and_nested_maps(): void
    {
        $payload = [
            'seq' => 42,
            'neg' => -100,
            'flag' => true,
            'empty' => null,
            'bytes' => new CborBytes("\x00\xFF\x10\x20"),
            'items' => ['alpha', 'beta'],
        ];

        $encoded = DeterministicCbor::encode($payload);
        $decoded = DeterministicCbor::decode($encoded);

        $this->assertSame(42, $decoded['seq']);
        $this->assertSame(-100, $decoded['neg']);
        $this->assertTrue($decoded['flag']);
        $this->assertNull($decoded['empty']);
        $this->assertInstanceOf(CborBytes::class, $decoded['bytes']);
        $this->assertSame("\x00\xFF\x10\x20", $decoded['bytes']->raw);
        $this->assertSame(['alpha', 'beta'], $decoded['items']);
    }

    public function test_rejects_non_canonical_integer_encoding(): void
    {
        $this->expectException(SovereignException::class);
        // 1-byte integer encoding for value 5 (0x18 0x05 instead of 0x05)
        DeterministicCbor::decode("\x18\x05");
    }
}
