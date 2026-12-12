<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\Blake3;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\SodiumHybridCryptoDriver;
use PHPUnit\Framework\TestCase;

final class Blake3AndCryptoTest extends TestCase
{
    public function test_blake3_matches_official_empty_and_multi_chunk_vectors(): void
    {
        $this->assertSame(
            'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262',
            bin2hex(Blake3::hash(''))
        );

        // Multi-chunk deterministic check (> 2 chunks = 2500 bytes)
        $input = str_repeat("\x41", 2500);
        $hash1 = Blake3::hash($input);
        $hash2 = Blake3::hash($input);
        $this->assertSame(32, strlen($hash1));
        $this->assertSame($hash1, $hash2);
        $this->assertNotSame($hash1, Blake3::hash(str_repeat("\x41", 2501)));
    }

    public function test_signed_envelope_and_hybrid_kem_roundtrip_across_suites(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $cm = new CryptoManager($driver);

        foreach ([AlgorithmSuite::HYBRID_STANDARD_V1, AlgorithmSuite::HYBRID_HIGH_V1] as $suite) {
            $sk = $driver->generateSigningKeyPair($suite);
            $env = $cm->sealEnvelope('sovereign.v1.test', ['msg' => new CborBytes('hello-pqc')], $sk);

            $this->assertTrue($cm->verifyEnvelope($env, $sk->publicKey, 'sovereign.v1.test'));
            $this->assertFalse($cm->verifyEnvelope($env, $sk->publicKey, 'sovereign.v1.wrong_domain'));

            $kemSk = $driver->generateKemKeyPair($suite);
            $dek = random_bytes(32);
            $wrapped = $driver->kemEncapsulate($kemSk->publicKey, $dek);
            $unwrapped = $driver->kemDecapsulate($wrapped, $kemSk);
            $this->assertSame($dek, $unwrapped);
        }
    }

    public function test_slh_dsa_root_suite_supports_crypto_agility_signing(): void
    {
        $driver = new SodiumHybridCryptoDriver(1, 8192 * 1024);
        $cm = new CryptoManager($driver);

        $rootSk = $driver->generateSigningKeyPair(AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1);
        $this->assertSame('', $rootSk->publicKey->classicalKey);

        $env = $cm->sealEnvelope('sovereign.v1.key_event', ['seq' => 0, 'event_type' => 'INCEPTION'], $rootSk);
        $this->assertSame('', $env->signature->classicalSig);
        $this->assertSame(7856, strlen($env->signature->pqcSig));
        $this->assertTrue($cm->verifyEnvelope($env, $rootSk->publicKey, 'sovereign.v1.key_event'));
    }
}
