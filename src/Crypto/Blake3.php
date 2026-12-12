<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

/**
 * Pure-PHP BLAKE3-256 cryptographic hash implementation (supports arbitrary input lengths).
 */
final class Blake3
{
    private const BLOCK_LEN = 64;
    private const CHUNK_LEN = 1024;
    private const CHUNK_START = 1;
    private const CHUNK_END = 2;
    private const PARENT = 4;
    private const ROOT = 8;

    private const IV = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];

    private const MSG_PERMUTATION = [
        2, 6, 3, 10, 7, 0, 4, 13,
        1, 11, 12, 5, 9, 14, 15, 8,
    ];

    public static function hash(string $input, int $outLen = 32): string
    {
        $len = strlen($input);
        $cvStack = [];
        $chunkCounter = 0;

        if ($len === 0) {
            return self::outputRootBytes(self::IV, str_repeat("\x00", 64), 0, 0, self::CHUNK_START | self::CHUNK_END, $outLen);
        }

        $offset = 0;
        while ($offset < $len) {
            $chunkBytes = substr($input, $offset, self::CHUNK_LEN);
            $isLast = ($offset + strlen($chunkBytes)) >= $len;
            $chunkLen = strlen($chunkBytes);

            if ($chunkCounter === 0 && $isLast) {
                $output = self::compressChunkForRoot($chunkBytes, $chunkCounter);

                return self::outputRootBytes(
                    $output['cv'],
                    $output['block'],
                    $output['blockLen'],
                    $output['counter'],
                    $output['flags'],
                    $outLen
                );
            }

            $chunkCv = self::hashChunkCv($chunkBytes, $chunkCounter);
            $chunkCounter++;
            $offset += $chunkLen;

            if (! $isLast) {
                $totalChunks = $chunkCounter;
                while (($totalChunks & 1) === 0) {
                    $left = array_pop($cvStack);
                    $chunkCv = self::parentCv($left, $chunkCv, self::IV, 0);
                    $totalChunks >>= 1;
                }
                $cvStack[] = $chunkCv;
            } else {
                $cvStack[] = $chunkCv;
            }
        }

        // Merge remaining stack into root
        $output = null;
        while (count($cvStack) > 1) {
            $right = array_pop($cvStack);
            $left = array_pop($cvStack);
            if (count($cvStack) === 0) {
                $block = self::wordsToBytes(array_merge($left, $right));

                return self::outputRootBytes(self::IV, $block, self::BLOCK_LEN, 0, self::PARENT, $outLen);
            }
            $cvStack[] = self::parentCv($left, $right, self::IV, 0);
        }

        // Single element fallback (already handled above for 1 chunk, kept for completeness)
        $only = $cvStack[0];

        return substr(self::wordsToBytes($only), 0, $outLen);
    }

    /**
     * @param  list<int>  $leftCv
     * @param  list<int>  $rightCv
     * @param  list<int>  $keyWords
     * @return list<int>
     */
    private static function parentCv(array $leftCv, array $rightCv, array $keyWords, int $flags): array
    {
        $block = self::wordsToBytes(array_merge($leftCv, $rightCv));
        $state = self::compress($keyWords, $block, self::BLOCK_LEN, 0, $flags | self::PARENT);

        return array_slice($state, 0, 8);
    }

    /**
     * @return list<int>
     */
    private static function hashChunkCv(string $chunkBytes, int $chunkCounter): array
    {
        $out = self::compressChunkForRoot($chunkBytes, $chunkCounter);
        $state = self::compress($out['cv'], $out['block'], $out['blockLen'], $out['counter'], $out['flags']);

        return array_slice($state, 0, 8);
    }

    /**
     * @return array{cv: list<int>, block: string, blockLen: int, counter: int, flags: int}
     */
    private static function compressChunkForRoot(string $chunkBytes, int $chunkCounter): array
    {
        $cv = self::IV;
        $len = strlen($chunkBytes);
        $blocks = max(1, (int) ceil($len / self::BLOCK_LEN));

        for ($i = 0; $i < $blocks; $i++) {
            $rawBlock = substr($chunkBytes, $i * self::BLOCK_LEN, self::BLOCK_LEN);
            $blockLen = strlen($rawBlock);
            $padded = str_pad($rawBlock, self::BLOCK_LEN, "\x00");

            $flags = 0;
            if ($i === 0) {
                $flags |= self::CHUNK_START;
            }
            if ($i === $blocks - 1) {
                $flags |= self::CHUNK_END;

                return [
                    'cv' => $cv,
                    'block' => $padded,
                    'blockLen' => $blockLen,
                    'counter' => $chunkCounter,
                    'flags' => $flags,
                ];
            }

            $state = self::compress($cv, $padded, $blockLen, $chunkCounter, $flags);
            $cv = array_slice($state, 0, 8);
        }

        throw new \LogicException('Unreachable BLAKE3 chunk compression state.');
    }

    /**
     * @param  list<int>  $cv
     */
    private static function outputRootBytes(
        array $cv,
        string $block,
        int $blockLen,
        int $counter,
        int $flags,
        int $outLen
    ): string {
        $result = '';
        $outCounter = 0;

        while (strlen($result) < $outLen) {
            $words = self::compress($cv, $block, $blockLen, $outCounter, $flags | self::ROOT);
            $result .= self::wordsToBytes($words);
            $outCounter++;
        }

        return substr($result, 0, $outLen);
    }

    /**
     * @param  list<int>  $cv
     * @return list<int>
     */
    private static function compress(
        array $cv,
        string $block,
        int $blockLen,
        int $counter,
        int $flags
    ): array {
        $m = self::bytesToWords(str_pad($block, self::BLOCK_LEN, "\x00"));
        $counterLow = $counter & 0xFFFFFFFF;
        $counterHigh = ($counter >> 32) & 0xFFFFFFFF;

        $state = [
            $cv[0], $cv[1], $cv[2], $cv[3],
            $cv[4], $cv[5], $cv[6], $cv[7],
            self::IV[0], self::IV[1], self::IV[2], self::IV[3],
            $counterLow, $counterHigh, $blockLen & 0xFFFFFFFF, $flags & 0xFFFFFFFF,
        ];

        for ($round = 0; $round < 7; $round++) {
            self::g($state, 0, 4, 8, 12, $m[0], $m[1]);
            self::g($state, 1, 5, 9, 13, $m[2], $m[3]);
            self::g($state, 2, 6, 10, 14, $m[4], $m[5]);
            self::g($state, 3, 7, 11, 15, $m[6], $m[7]);

            self::g($state, 0, 5, 10, 15, $m[8], $m[9]);
            self::g($state, 1, 6, 11, 12, $m[10], $m[11]);
            self::g($state, 2, 7, 8, 13, $m[12], $m[13]);
            self::g($state, 3, 4, 9, 14, $m[14], $m[15]);

            if ($round < 6) {
                $permuted = [];
                for ($i = 0; $i < 16; $i++) {
                    $permuted[$i] = $m[self::MSG_PERMUTATION[$i]];
                }
                $m = $permuted;
            }
        }

        for ($i = 0; $i < 8; $i++) {
            $state[$i] = ($state[$i] ^ $state[$i + 8]) & 0xFFFFFFFF;
            $state[$i + 8] = ($state[$i + 8] ^ $cv[$i]) & 0xFFFFFFFF;
        }

        return $state;
    }

    /**
     * @param  list<int>  $s
     */
    private static function g(array &$s, int $a, int $b, int $c, int $d, int $mx, int $my): void
    {
        $s[$a] = ($s[$a] + $s[$b] + $mx) & 0xFFFFFFFF;
        $s[$d] = self::rotr32($s[$d] ^ $s[$a], 16);
        $s[$c] = ($s[$c] + $s[$d]) & 0xFFFFFFFF;
        $s[$b] = self::rotr32($s[$b] ^ $s[$c], 12);
        $s[$a] = ($s[$a] + $s[$b] + $my) & 0xFFFFFFFF;
        $s[$d] = self::rotr32($s[$d] ^ $s[$a], 8);
        $s[$c] = ($s[$c] + $s[$d]) & 0xFFFFFFFF;
        $s[$b] = self::rotr32($s[$b] ^ $s[$c], 7);
    }

    private static function rotr32(int $val, int $bits): int
    {
        $val &= 0xFFFFFFFF;

        return (($val >> $bits) | ($val << (32 - $bits))) & 0xFFFFFFFF;
    }

    /**
     * @return list<int>
     */
    private static function bytesToWords(string $bytes): array
    {
        $words = unpack('V*', $bytes);

        return array_values(array_map(static fn (int $w): int => $w & 0xFFFFFFFF, $words ?: []));
    }

    /**
     * @param  list<int>  $words
     */
    private static function wordsToBytes(array $words): string
    {
        return pack('V*', ...$words);
    }
}
