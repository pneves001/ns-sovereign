<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use FFI;
use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * PHP FFI bridge to the native Rust PQC core (native/rust-crypto -> libns_sovereign_crypto).
 * Exposes NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA),
 * BLAKE3, Argon2id, and AEAD primitives over C ABI.
 */
final class FfiCryptoDriver implements CryptoDriverInterface
{
    private ?FFI $ffi = null;

    public function __construct(
        private readonly string $libraryPath,
        private readonly SodiumHybridCryptoDriver $fallbackHelpers = new SodiumHybridCryptoDriver(),
    ) {
    }

    public static function isAvailable(string $libraryPath): bool
    {
        return extension_loaded('ffi') && $libraryPath !== '' && is_file($libraryPath);
    }

    public function driverName(): string
    {
        return 'rust-ffi';
    }

    public function isPostQuantumSecure(): bool
    {
        return true;
    }

    private function ffi(): FFI
    {
        if ($this->ffi !== null) {
            return $this->ffi;
        }

        if (! self::isAvailable($this->libraryPath)) {
            throw new SovereignException("Rust PQC FFI library not found at [{$this->libraryPath}]. Build native/rust-crypto first.");
        }

        $header = <<<'C'
int32_t sovereign_blake3(const uint8_t* input, size_t input_len, uint8_t* out32);
int32_t sovereign_sign_keygen(uint8_t suite_id, const uint8_t* seed, size_t seed_len, uint8_t* pub_out, size_t* pub_len, uint8_t* sec_out, size_t* sec_len);
int32_t sovereign_sign_digest(uint8_t suite_id, const uint8_t* digest32, const uint8_t* sec, size_t sec_len, uint8_t* sig_out, size_t* sig_len);
int32_t sovereign_verify_digest(uint8_t suite_id, const uint8_t* digest32, const uint8_t* sig, size_t sig_len, const uint8_t* pub, size_t pub_len);
int32_t sovereign_kem_keygen(uint8_t suite_id, const uint8_t* seed, size_t seed_len, uint8_t* pub_out, size_t* pub_len, uint8_t* sec_out, size_t* sec_len);
int32_t sovereign_kem_encapsulate(uint8_t suite_id, const uint8_t* pub, size_t pub_len, const uint8_t* dek32, uint8_t* ct_out, size_t* ct_len);
int32_t sovereign_kem_decapsulate(uint8_t suite_id, const uint8_t* ct, size_t ct_len, const uint8_t* sec, size_t sec_len, uint8_t* dek32_out);
C;

        $this->ffi = FFI::cdef($header, $this->libraryPath);

        return $this->ffi;
    }

    public function blake3(string $data, int $length = 32): string
    {
        if ($length !== 32) {
            return $this->fallbackHelpers->blake3($data, $length);
        }

        $ffi = $this->ffi();
        $in = $this->toCBytes($data);
        $out = FFI::new('uint8_t[32]');
        $rc = $ffi->sovereign_blake3($in, strlen($data), $out);
        if ($rc !== 0) {
            throw new SovereignException("Rust FFI blake3 failed with code {$rc}.");
        }

        return FFI::string($out, 32);
    }

    public function hkdfSha3(string $ikm, string $salt, string $info, int $length = 32): string
    {
        return $this->fallbackHelpers->hkdfSha3($ikm, $salt, $info, $length);
    }

    public function argon2id(string $passphrase, string $salt, int $length = 32): string
    {
        return $this->fallbackHelpers->argon2id($passphrase, $salt, $length);
    }

    public function aeadEncrypt(
        AlgorithmSuite $suite,
        string $key,
        string $nonce,
        string $plaintext,
        string $associatedData = '',
    ): string {
        return $this->fallbackHelpers->aeadEncrypt($suite, $key, $nonce, $plaintext, $associatedData);
    }

    public function aeadDecrypt(
        AlgorithmSuite $suite,
        string $key,
        string $nonce,
        string $ciphertext,
        string $associatedData = '',
    ): string {
        return $this->fallbackHelpers->aeadDecrypt($suite, $key, $nonce, $ciphertext, $associatedData);
    }

    public function generateSigningKeyPair(AlgorithmSuite $suite, ?string $seed = null): HybridSecretKey
    {
        $ffi = $this->ffi();
        $pubBuf = FFI::new('uint8_t[4096]');
        $secBuf = FFI::new('uint8_t[8192]');
        $pubLen = FFI::new('size_t');
        $secLen = FFI::new('size_t');
        $pubLen->cdata = 4096;
        $secLen->cdata = 8192;

        $seedBytes = $seed ?? random_bytes(64);
        $rc = $ffi->sovereign_sign_keygen(
            $this->suiteCode($suite),
            $this->toCBytes($seedBytes),
            strlen($seedBytes),
            $pubBuf,
            FFI::addr($pubLen),
            $secBuf,
            FFI::addr($secLen),
        );

        if ($rc !== 0) {
            throw new SovereignException("Rust FFI sovereign_sign_keygen failed ({$rc}).");
        }

        $rawPub = FFI::string($pubBuf, $pubLen->cdata);
        $rawSec = FFI::string($secBuf, $secLen->cdata);

        $classicalPubLen = $suite->isRootPreRotationSuite() ? 0 : 32;
        $classicalSecLen = $suite->isRootPreRotationSuite() ? 0 : 64;

        $pub = new HybridPublicKey(
            suite: $suite,
            classicalKey: substr($rawPub, 0, $classicalPubLen),
            pqcKey: substr($rawPub, $classicalPubLen),
        );

        return new HybridSecretKey(
            suite: $suite,
            classicalSecret: substr($rawSec, 0, $classicalSecLen),
            pqcSecret: substr($rawSec, $classicalSecLen),
            publicKey: $pub,
        );
    }

    public function signDigest(string $digest, HybridSecretKey $secretKey): HybridSignature
    {
        $ffi = $this->ffi();
        $combinedSec = $secretKey->classicalSecret . $secretKey->pqcSecret;
        $sigBuf = FFI::new('uint8_t[32768]');
        $sigLen = FFI::new('size_t');
        $sigLen->cdata = 32768;

        $rc = $ffi->sovereign_sign_digest(
            $this->suiteCode($secretKey->suite),
            $this->toCBytes($digest),
            $this->toCBytes($combinedSec),
            strlen($combinedSec),
            $sigBuf,
            FFI::addr($sigLen),
        );

        if ($rc !== 0) {
            throw new SovereignException("Rust FFI sovereign_sign_digest failed ({$rc}).");
        }

        $rawSig = FFI::string($sigBuf, $sigLen->cdata);
        $classicalLen = $secretKey->suite->isRootPreRotationSuite() ? 0 : 64;

        return new HybridSignature(
            suite: $secretKey->suite,
            signerKeyRef: $secretKey->keyRef(),
            classicalSig: substr($rawSig, 0, $classicalLen),
            pqcSig: substr($rawSig, $classicalLen),
        );
    }

    public function verifyDigest(string $digest, HybridSignature $signature, HybridPublicKey $publicKey): bool
    {
        if ($signature->suite !== $publicKey->suite || ! $signature->signerKeyRef->equals($publicKey->keyRef())) {
            return false;
        }

        $ffi = $this->ffi();
        $combinedSig = $signature->classicalSig . $signature->pqcSig;
        $combinedPub = $publicKey->classicalKey . $publicKey->pqcKey;

        $rc = $ffi->sovereign_verify_digest(
            $this->suiteCode($publicKey->suite),
            $this->toCBytes($digest),
            $this->toCBytes($combinedSig),
            strlen($combinedSig),
            $this->toCBytes($combinedPub),
            strlen($combinedPub),
        );

        return $rc === 0;
    }

    public function generateKemKeyPair(AlgorithmSuite $suite, ?string $seed = null): HybridSecretKey
    {
        $ffi = $this->ffi();
        $pubBuf = FFI::new('uint8_t[4096]');
        $secBuf = FFI::new('uint8_t[8192]');
        $pubLen = FFI::new('size_t');
        $secLen = FFI::new('size_t');
        $pubLen->cdata = 4096;
        $secLen->cdata = 8192;

        $seedBytes = $seed ?? random_bytes(64);
        $rc = $ffi->sovereign_kem_keygen(
            $this->suiteCode($suite),
            $this->toCBytes($seedBytes),
            strlen($seedBytes),
            $pubBuf,
            FFI::addr($pubLen),
            $secBuf,
            FFI::addr($secLen),
        );

        if ($rc !== 0) {
            throw new SovereignException("Rust FFI sovereign_kem_keygen failed ({$rc}).");
        }

        $rawPub = FFI::string($pubBuf, $pubLen->cdata);
        $rawSec = FFI::string($secBuf, $secLen->cdata);

        $pub = new HybridPublicKey(
            suite: $suite,
            classicalKey: substr($rawPub, 0, 32),
            pqcKey: substr($rawPub, 32),
        );

        return new HybridSecretKey(
            suite: $suite,
            classicalSecret: substr($rawSec, 0, 32),
            pqcSecret: substr($rawSec, 32),
            publicKey: $pub,
        );
    }

    public function kemEncapsulate(HybridPublicKey $recipientPublicKey, string $dek): HybridKemCiphertext
    {
        $ffi = $this->ffi();
        $combinedPub = $recipientPublicKey->classicalKey . $recipientPublicKey->pqcKey;
        $ctBuf = FFI::new('uint8_t[4096]');
        $ctLen = FFI::new('size_t');
        $ctLen->cdata = 4096;

        $rc = $ffi->sovereign_kem_encapsulate(
            $this->suiteCode($recipientPublicKey->suite),
            $this->toCBytes($combinedPub),
            strlen($combinedPub),
            $this->toCBytes($dek),
            $ctBuf,
            FFI::addr($ctLen),
        );

        if ($rc !== 0) {
            throw new SovereignException("Rust FFI sovereign_kem_encapsulate failed ({$rc}).");
        }

        $wire = FFI::string($ctBuf, $ctLen->cdata);
        $pqcLen = $recipientPublicKey->suite->pqcKemCiphertextBytes();
        $nonceLen = $recipientPublicKey->suite->aeadNonceBytes();

        return new HybridKemCiphertext(
            suite: $recipientPublicKey->suite,
            recipientKeyRef: $recipientPublicKey->keyRef(),
            classicalEphemeralPub: substr($wire, 0, 32),
            pqcCiphertext: substr($wire, 32, $pqcLen),
            wrappedDekNonce: substr($wire, 32 + $pqcLen, $nonceLen),
            wrappedDekCiphertext: substr($wire, 32 + $pqcLen + $nonceLen),
        );
    }

    public function kemDecapsulate(HybridKemCiphertext $ciphertext, HybridSecretKey $recipientSecretKey): string
    {
        $ffi = $this->ffi();
        $wire = $ciphertext->classicalEphemeralPub
            . $ciphertext->pqcCiphertext
            . $ciphertext->wrappedDekNonce
            . $ciphertext->wrappedDekCiphertext;
        $combinedSec = $recipientSecretKey->classicalSecret . $recipientSecretKey->pqcSecret;
        $dekOut = FFI::new('uint8_t[32]');

        $rc = $ffi->sovereign_kem_decapsulate(
            $this->suiteCode($ciphertext->suite),
            $this->toCBytes($wire),
            strlen($wire),
            $this->toCBytes($combinedSec),
            strlen($combinedSec),
            $dekOut,
        );

        if ($rc !== 0) {
            throw new SovereignException("Rust FFI sovereign_kem_decapsulate failed ({$rc}).");
        }

        return FFI::string($dekOut, 32);
    }

    private function suiteCode(AlgorithmSuite $suite): int
    {
        return match ($suite) {
            AlgorithmSuite::HYBRID_STANDARD_V1 => 1,
            AlgorithmSuite::HYBRID_HIGH_V1 => 2,
            AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1 => 3,
            AlgorithmSuite::PQ_ROOT_SLHDSA_256S_V1 => 4,
        };
    }

    private function toCBytes(string $data): FFI\CData
    {
        $len = max(1, strlen($data));
        $buf = FFI::new("uint8_t[{$len}]");
        if ($data !== '') {
            FFI::memcpy($buf, $data, strlen($data));
        }

        return $buf;
    }
}
