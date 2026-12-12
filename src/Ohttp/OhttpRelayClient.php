<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Ohttp;

use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\CryptoDriverInterface;
use NevesSoftware\Sovereign\Crypto\DeterministicCbor;
use NevesSoftware\Sovereign\Crypto\HybridKemCiphertext;
use NevesSoftware\Sovereign\Crypto\HybridPublicKey;
use NevesSoftware\Sovereign\Crypto\HybridSecretKey;

/**
 * Oblivious HTTP (OHTTP) Hybrid-KEM request + response encapsulation helper
 * so storage pods never observe client IP addresses or link requests across pods.
 */
final class OhttpRelayClient
{
    public function __construct(
        private readonly CryptoDriverInterface $crypto,
    ) {
    }

    /**
     * Encapsulate an inner request payload for an OHTTP gateway public KEM key.
     *
     * @param  array<string, mixed>  $innerRequest
     * @return array{packet: array<string, mixed>, session_secret: string, suite: AlgorithmSuite}
     */
    public function encapsulateRequest(array $innerRequest, HybridPublicKey $gatewayKemPub): array
    {
        $ephemeralKey = random_bytes(32);
        $kem = $this->crypto->kemEncapsulate($gatewayKemPub, $ephemeralKey);

        $suite = $gatewayKemPub->suite;
        $nonce = random_bytes($suite->aeadNonceBytes());
        $innerCbor = DeterministicCbor::encode($innerRequest);
        $ct = $this->crypto->aeadEncrypt(
            $suite,
            $ephemeralKey,
            $nonce,
            $innerCbor,
            'sovereign.v1.ohttp_req:' . $gatewayKemPub->keyRef()->blake3Hash
        );

        return [
            'packet' => [
                'kem' => $kem->toWireArray(),
                'nonce' => array_values(unpack('C*', $nonce) ?: []),
                'ciphertext' => array_values(unpack('C*', $ct) ?: []),
            ],
            'session_secret' => $ephemeralKey,
            'suite' => $suite,
        ];
    }

    /**
     * Decapsulate an OHTTP request inside the gateway without knowing client IP.
     *
     * @param  array<string, mixed>  $ohttpPacket
     * @return array{request: array<mixed>, session_secret: string, suite: AlgorithmSuite}
     */
    public function decapsulateRequest(array $ohttpPacket, HybridSecretKey $gatewayKemSec): array
    {
        $kem = HybridKemCiphertext::fromWireArray((array) ($ohttpPacket['kem'] ?? []));
        $ephemeralKey = $this->crypto->kemDecapsulate($kem, $gatewayKemSec);

        $nonce = pack('C*', ...(array) ($ohttpPacket['nonce'] ?? []));
        $ct = pack('C*', ...(array) ($ohttpPacket['ciphertext'] ?? []));

        $cbor = $this->crypto->aeadDecrypt(
            $kem->suite,
            $ephemeralKey,
            $nonce,
            $ct,
            'sovereign.v1.ohttp_req:' . $gatewayKemSec->keyRef()->blake3Hash
        );

        $decoded = DeterministicCbor::decode($cbor);

        return [
            'request' => is_array($decoded) ? $decoded : [],
            'session_secret' => $ephemeralKey,
            'suite' => $kem->suite,
        ];
    }

    /**
     * Encapsulate an OHTTP response encrypted back to the originating client session secret.
     *
     * @param  array<string, mixed>  $innerResponse
     * @return array<string, mixed>
     */
    public function encapsulateResponse(array $innerResponse, string $sessionSecret, AlgorithmSuite $suite): array
    {
        $respNonce = random_bytes($suite->aeadNonceBytes());
        $respKey = $this->crypto->hkdfSha3($sessionSecret, $respNonce, 'sovereign.v1.ohttp_resp', 32);
        $cbor = DeterministicCbor::encode($innerResponse);
        $ct = $this->crypto->aeadEncrypt($suite, $respKey, $respNonce, $cbor, 'sovereign.v1.ohttp_resp');

        return [
            'nonce' => array_values(unpack('C*', $respNonce) ?: []),
            'ciphertext' => array_values(unpack('C*', $ct) ?: []),
        ];
    }

    /**
     * @param  array<string, mixed>  $ohttpResponse
     * @return array<mixed>
     */
    public function decapsulateResponse(array $ohttpResponse, string $sessionSecret, AlgorithmSuite $suite): array
    {
        $respNonce = pack('C*', ...(array) ($ohttpResponse['nonce'] ?? []));
        $ct = pack('C*', ...(array) ($ohttpResponse['ciphertext'] ?? []));
        $respKey = $this->crypto->hkdfSha3($sessionSecret, $respNonce, 'sovereign.v1.ohttp_resp', 32);
        $cbor = $this->crypto->aeadDecrypt($suite, $respKey, $respNonce, $ct, 'sovereign.v1.ohttp_resp');
        $decoded = DeterministicCbor::decode($cbor);

        return is_array($decoded) ? $decoded : [];
    }
}
