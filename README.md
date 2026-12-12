# nevessoftware/ns-sovereign

Standalone Laravel package implementing the **Sovereign Distributed Authentication & Zero-Knowledge Data Specification (`ns-orb` Architecture)**.

## Overview

`nevessoftware/ns-sovereign` depends on [`nevessoftware/ns-orb`](../ns-orb/README.md) via Composer and provides:

- **Zero-Knowledge Data Sovereignty:** Compartmentalized sub-vaults (`daily`, `social`, `financial`, `medical`, `identity`), per-record 256-bit DEKs, per-host HMAC-SHA3-256 blinded blob IDs, and fixed-size padding buckets (`4KB`–`1MB`).
- **Hybrid Post-Quantum Cryptography & Crypto-Agility:** Explicit `AlgorithmSuiteId` registry (`SUITE_HYBRID_STANDARD_V1`, `SUITE_HYBRID_HIGH_V1`, `SUITE_PQ_ROOT_SLHDSA_128S_V1`, `SUITE_PQ_ROOT_SLHDSA_256S_V1`), Deterministic CBOR (RFC 8949 Sec 4.2) + BLAKE3 domain-separated `SignedEnvelope`s, Rust FFI driver (`native/rust-crypto`), and pure-PHP/libsodium hybrid driver.
- **Dynamic $N$-Scaling ($N = 1 \to N \gg 1$):** KERI-inspired `KeyLogService` with pre-rotation commitments, $t = \lfloor 2N/3 \rfloor + 1$ witness receipts, anti-Sybil `DiversityScorer`, `DuplicityProof` equivocation detection, and $GF(256)$ Shamir + Proactive Secret Sharing (PSS) rebalancing.
- **Laravel Integration:** Auto-discovered `SovereignServiceProvider`, `sovereign` Laravel Auth Guard, `sovereign.ucan` route middleware, Flysystem-backed `StoragePodService`, `AuthService`, `KeyLogService`, Reverb push alerts, OHTTP relay encapsulation, and Artisan commands (`sovereign:idl:compile`, `sovereign:bridge:connect`, `sovereign:witness:status`).
- **Polyglot Native Components:**
  - `idl/sovereign.idl` — Canonical `ns-orb` IDL
  - `native/rust-crypto/` — Rust PQC core (ML-KEM, ML-DSA, SLH-DSA, X25519, Ed25519, BLAKE3, Shamir/PSS, CBOR, C ABI & WASM)
  - `native/go-watcher/` — Go KERI witness & duplicity-watcher daemon
  - `clients/dart-wallet/` — Dart (Daravel / Flutter) User Wallet & Agent

## Artisan Commands

```bash
php artisan sovereign:idl:compile --lang=all
php artisan sovereign:bridge:connect peer-2 127.0.0.1 --port=8081
php artisan sovereign:witness:status
```

## Running Tests

```bash
# PHP Unit, Feature & 8 Mandatory Chaos/Security Gates
vendor/bin/phpunit

# Dart Wallet Tests
cd clients/dart-wallet && dart test
```
