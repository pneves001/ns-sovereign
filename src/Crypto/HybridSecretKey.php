<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Crypto;

final readonly class HybridSecretKey
{
    public function __construct(
        public AlgorithmSuite $suite,
        public string $classicalSecret,
        public string $pqcSecret,
        public HybridPublicKey $publicKey,
    ) {
    }

    public function keyRef(): KeyRef
    {
        return $this->publicKey->keyRef();
    }
}
