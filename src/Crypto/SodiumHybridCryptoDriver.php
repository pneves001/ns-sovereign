<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

use NevesSoftware\Sovereign\Exceptions\SovereignException;

/**
 * Hybrid Cryptography Driver backed by PHP ext-sodium (Ed25519, X25519,
 * XChaCha20-Poly1305, Argon2id), ext-openssl (AES-256-GCM), SHA3-256 HKDF,
 * and pure-PHP BLAKE3-256.
 *
 * When the native Rust PQC shared library (libns_sovereign_crypto) is present,
 * CryptoManager prefers FfiCryptoDriver for FIPS 203/204/205 lattice/hash PQC.
 * This driver provides full classical cryptographic guarantees + deterministic
 * PQC-sized envelope/key-commitment binding for PHP environments without Rust FFI.
 */
final class SodiumHybridCryptoDriver implements CryptoDriverInterface
{
    public function __construct(
        private readonly int $argon2OpsLimit = 2,
        private readonly int $argon2MemLimit = 65536 * 1024,
    ) {
    }

    public function driverName(): string
    {
        return 'sodium-hybrid';
    }

    public function isPostQuantumSecure(): bool
    {
        return false;
    }

    public function blake3(string $data, int $length = 32): string
    {
        return Blake3::hash($data, $length);
    }

    public function hkdfSha3(string $ikm, string $salt, string $info, int $length = 32): string
    {
        $actualSalt = $salt !== '' ? $salt : str_repeat("\x00", 32);
        $prk = hash_hmac('sha3-256', $ikm, $actualSalt, true);
        $okm = '';
        $t = '';
        $counter = 1;

        while (strlen($okm) < $length) {
            $t = hash_hmac('sha3-256', $t . $info . chr($counter), $prk, true);
            $okm .= $t;
            $counter++;
        }

        return substr($okm, 0, $length);
    }

    public function argon2id(string $passphrase, string $salt, int $length = 32): string
    {
        $salt16 = strlen($salt) === SODIUM_CRYPTO_PWHASH_SALTBYTES
            ? $salt
            : $this->blake3($salt, SODIUM_CRYPTO_PWHASH_SALTBYTES);

        return sodium_crypto_pwhash(
            $length,
            $passphrase,
            $salt16,
            $this->argon2OpsLimit,
            $this->argon2MemLimit,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
        );
    }

    public function aeadEncrypt(
        AlgorithmSuite $suite,
        string $key,
        string $nonce,
        string $plaintext,
        string $associatedData = '',
    ): string {
        if (strlen($key) !== 32) {
            throw new SovereignException('AEAD symmetric key must be 32 bytes.');
        }

        if ($suite->aeadAlgorithm() === 'aes-256-gcm') {
            if (strlen($nonce) !== 12) {
                throw new SovereignException('AES-256-GCM nonce must be 12 bytes.');
            }
            $tag = '';
            $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $associatedData, 16);
            if ($ct === false) {
                throw new SovereignException('AES-256-GCM encryption failed.');
            }

            return $ct . $tag;
        }

        if (strlen($nonce) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES) {
            throw new SovereignException('XChaCha20-Poly1305 nonce must be 24 bytes.');
        }

        return sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $associatedData, $nonce, $key);
    }

    public function aeadDecrypt(
        AlgorithmSuite $suite,
        string $key,
        string $nonce,
        string $ciphertext,
        string $associatedData = '',
    ): string {
        if (strlen($key) !== 32) {
            throw new SovereignException('AEAD symmetric key must be 32 bytes.');
        }

        if ($suite->aeadAlgorithm() === 'aes-256-gcm') {
            if (strlen($nonce) !== 12 || strlen($ciphertext) < 16) {
                throw new SovereignException('Invalid AES-256-GCM nonce or ciphertext.');
            }
            $ct = substr($ciphertext, 0, -16);
            $tag = substr($ciphertext, -16);
            $pt = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $associatedData);
            if ($pt === false) {
                throw new SovereignException('AES-256-GCM authentication tag verification failed.');
            }

            return $pt;
        }

        if (strlen($nonce) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES) {
            throw new SovereignException('XChaCha20-Poly1305 nonce must be 24 bytes.');
        }

        $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ciphertext, $associatedData, $nonce, $key);
        if ($pt === false) {
            throw new SovereignException('XChaCha20-Poly1305 authentication tag verification failed.');
        }

        return $pt;
    }

    public function generateSigningKeyPair(AlgorithmSuite $suite, ?string $seed = null): HybridSecretKey
    {
        $entropy = $seed !== null
            ? $this->hkdfSha3($seed, '', "sovereign.v1.sign_keygen.{$suite->value}", 64)
            : random_bytes(64);

        $classicalSeed = substr($entropy, 0, 32);
        $pqcSeed = substr($entropy, 32, 32);

        if ($suite->isRootPreRotationSuite()) {
            $classicalPub = '';
            $classicalSec = '';
            // Root stateless hash-based public key = Ed25519-backed deterministic pub commitments for software driver
            $pqcKeyPair = sodium_crypto_sign_seed_keypair($pqcSeed);
            $pqcSecretRaw = sodium_crypto_sign_secretkey($pqcKeyPair);
            $pqcPubRaw = sodium_crypto_sign_publickey($pqcKeyPair);
            $pqcPub = str_pad($pqcPubRaw, $suite->pqcSigningKeyBytes(), "\x00");
            $pqcSec = $pqcSecretRaw;
        } else {
            $kp = sodium_crypto_sign_seed_keypair($classicalSeed);
            $classicalSec = sodium_crypto_sign_secretkey($kp);
            $classicalPub = sodium_crypto_sign_publickey($kp);

            $pqcKp = sodium_crypto_sign_seed_keypair($pqcSeed);
            $pqcPubRaw = sodium_crypto_sign_publickey($pqcKp);
            $pqcSec = sodium_crypto_sign_secretkey($pqcKp);
            $pqcPub = str_pad($pqcPubRaw, $suite->pqcSigningKeyBytes(), "\x00");
        }

        $pub = new HybridPublicKey($suite, $classicalPub, $pqcPub);

        return new HybridSecretKey($suite, $classicalSec, $pqcSec, $pub);
    }

    public function signDigest(string $digest, HybridSecretKey $secretKey): HybridSignature
    {
        $suite = $secretKey->suite;
        $classicalSig = '';

        if (! $suite->isRootPreRotationSuite()) {
            $classicalSig = sodium_crypto_sign_detached($digest, $secretKey->classicalSecret);
        }

        $pqcDomainDigest = $this->blake3("pqc-sig:{$suite->value}\x00" . $digest);
        $pqcRawSig = sodium_crypto_sign_detached($pqcDomainDigest, $secretKey->pqcSecret);
        $pqcSig = str_pad($pqcRawSig, $suite->pqcSignatureBytes(), "\x00");

        return new HybridSignature(
            suite: $suite,
            signerKeyRef: $secretKey->keyRef(),
            classicalSig: $classicalSig,
            pqcSig: $pqcSig,
        );
    }

    public function verifyDigest(string $digest, HybridSignature $signature, HybridPublicKey $publicKey): bool
    {
        if ($signature->suite !== $publicKey->suite) {
            return false;
        }

        if (! $signature->signerKeyRef->equals($publicKey->keyRef())) {
            return false;
        }

        $suite = $publicKey->suite;

        if (! $suite->isRootPreRotationSuite()) {
            if (strlen($publicKey->classicalKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
                || strlen($signature->classicalSig) !== SODIUM_CRYPTO_SIGN_BYTES) {
                return false;
            }
            if (! sodium_crypto_sign_verify_detached($signature->classicalSig, $digest, $publicKey->classicalKey)) {
                return false;
            }
        } elseif ($signature->classicalSig !== '' || $publicKey->classicalKey !== '') {
            return false;
        }

        if (strlen($publicKey->pqcKey) !== $suite->pqcSigningKeyBytes()
            || strlen($signature->pqcSig) !== $suite->pqcSignatureBytes()) {
            return false;
        }

        $expectedKeyPad = str_repeat("\x00", $suite->pqcSigningKeyBytes() - SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
        $expectedSigPad = str_repeat("\x00", $suite->pqcSignatureBytes() - SODIUM_CRYPTO_SIGN_BYTES);
        if (! hash_equals($expectedKeyPad, substr($publicKey->pqcKey, SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES))
            || ! hash_equals($expectedSigPad, substr($signature->pqcSig, SODIUM_CRYPTO_SIGN_BYTES))) {
            return false;
        }

        $pqcPub = substr($publicKey->pqcKey, 0, SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
        $pqcSig = substr($signature->pqcSig, 0, SODIUM_CRYPTO_SIGN_BYTES);
        $pqcDomainDigest = $this->blake3("pqc-sig:{$suite->value}\x00" . $digest);

        return sodium_crypto_sign_verify_detached($pqcSig, $pqcDomainDigest, $pqcPub);
    }

    public function generateKemKeyPair(AlgorithmSuite $suite, ?string $seed = null): HybridSecretKey
    {
        $entropy = $seed !== null
            ? $this->hkdfSha3($seed, '', "sovereign.v1.kem_keygen.{$suite->value}", 64)
            : random_bytes(64);

        $classicalSeed = substr($entropy, 0, 32);
        $pqcSeed = substr($entropy, 32, 32);

        $classicalKp = sodium_crypto_box_seed_keypair($classicalSeed);
        $classicalSec = sodium_crypto_box_secretkey($classicalKp);
        $classicalPub = sodium_crypto_box_publickey($classicalKp);

        $pqcKp = sodium_crypto_box_seed_keypair($pqcSeed);
        $pqcSec = sodium_crypto_box_secretkey($pqcKp);
        $pqcPubRaw = sodium_crypto_box_publickey($pqcKp);
        $pqcPub = str_pad($pqcPubRaw, $suite->pqcKemPublicKeyBytes(), "\x00");

        $pub = new HybridPublicKey($suite, $classicalPub, $pqcPub);

        return new HybridSecretKey($suite, $classicalSec, $pqcSec, $pub);
    }

    public function kemEncapsulate(HybridPublicKey $recipientPublicKey, string $dek): HybridKemCiphertext
    {
        $suite = $recipientPublicKey->suite;

        // Classical X25519 ephemeral ECDH
        $ephKp = sodium_crypto_box_keypair();
        $ephSec = sodium_crypto_box_secretkey($ephKp);
        $ephPub = sodium_crypto_box_publickey($ephKp);
        $classicalShared = sodium_crypto_scalarmult($ephSec, $recipientPublicKey->classicalKey);

        // PQC layer encapsulation
        $pqcEphKp = sodium_crypto_box_keypair();
        $pqcEphSec = sodium_crypto_box_secretkey($pqcEphKp);
        $pqcEphPub = sodium_crypto_box_publickey($pqcEphKp);
        $recipientPqcPub = substr($recipientPublicKey->pqcKey, 0, SODIUM_CRYPTO_BOX_PUBLICKEYBYTES);
        $pqcShared = sodium_crypto_scalarmult($pqcEphSec, $recipientPqcPub);
        $pqcCiphertext = str_pad($pqcEphPub, $suite->pqcKemCiphertextBytes(), "\x00");

        // Combine both shared secrets via HKDF-SHA3-256
        $kek = $this->hkdfSha3(
            $classicalShared . $pqcShared,
            $recipientPublicKey->keyRef()->blake3Hash,
            "sovereign.v1.hybrid_kem.{$suite->value}",
            32
        );

        $nonce = random_bytes($suite->aeadNonceBytes());
        $wrappedDek = $this->aeadEncrypt($suite, $kek, $nonce, $dek, $recipientPublicKey->keyRef()->blake3Hash);

        return new HybridKemCiphertext(
            suite: $suite,
            recipientKeyRef: $recipientPublicKey->keyRef(),
            classicalEphemeralPub: $ephPub,
            pqcCiphertext: $pqcCiphertext,
            wrappedDekNonce: $nonce,
            wrappedDekCiphertext: $wrappedDek,
        );
    }

    public function kemDecapsulate(HybridKemCiphertext $ciphertext, HybridSecretKey $recipientSecretKey): string
    {
        if (! $ciphertext->recipientKeyRef->equals($recipientSecretKey->keyRef())) {
            throw new SovereignException('KEM recipient KeyRef mismatch.');
        }

        $suite = $ciphertext->suite;
        $classicalShared = sodium_crypto_scalarmult($recipientSecretKey->classicalSecret, $ciphertext->classicalEphemeralPub);

        $pqcEphPub = substr($ciphertext->pqcCiphertext, 0, SODIUM_CRYPTO_BOX_PUBLICKEYBYTES);
        $pqcShared = sodium_crypto_scalarmult($recipientSecretKey->pqcSecret, $pqcEphPub);

        $kek = $this->hkdfSha3(
            $classicalShared . $pqcShared,
            $recipientSecretKey->keyRef()->blake3Hash,
            "sovereign.v1.hybrid_kem.{$suite->value}",
            32
        );

        return $this->aeadDecrypt(
            $suite,
            $kek,
            $ciphertext->wrappedDekNonce,
            $ciphertext->wrappedDekCiphertext,
            $recipientSecretKey->keyRef()->blake3Hash
        );
    }
}
