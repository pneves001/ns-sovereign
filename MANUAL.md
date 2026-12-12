# `ns-sovereign` Complete Developer & Operator Manual

`nevessoftware/ns-sovereign` is a standalone Laravel Composer package built on top of [`nevessoftware/ns-orb`](../ns-orb/MANUAL.md) that implements **Zero-Knowledge Data Sovereignty**, **Hybrid Post-Quantum Cryptography**, **KERI-inspired verifiable Key Event Logs**, **ephemeral UCAN authorization**, and **dynamic $N$-scaling ($N = 1 \to N \gg 1$)** over Laravel Reverb WebSockets (`NS-GIOP/1.0`) and Inter-ORB GIOP bridges.

---

## Table of Contents

1. [Architecture & Package Layout](#1-architecture--package-layout)
2. [Installation, Migrations & Configuration](#2-installation-migrations--configuration)
3. [Artisan CLI Reference](#3-artisan-cli-reference)
4. [Relying-Party Laravel Integration (Auth Guard & UCAN Middleware)](#4-relying-party-laravel-integration-auth-guard--ucan-middleware)
5. [Cryptographic Core & Zero-Knowledge Data API](#5-cryptographic-core--zero-knowledge-data-api)
6. [KERI Key Event Logs, Dynamic $N$-Scaling & Federation](#6-keri-key-event-logs-dynamic-n-scaling--federation)
7. [ORB Servants (`AuthService`, `StoragePodService`, `KeyLogService`)](#7-orb-servants-authservice-storagepodservice-keylogservice)
8. [Human-Factor Hardening, Guardian Recovery, Reverb Push & OHTTP](#8-human-factor-hardening-guardian-recovery-reverb-push--ohttp)
9. [Polyglot Components (Rust PQC Core, Go Watcher, Dart Wallet)](#9-polyglot-components-rust-pqc-core-go-watcher-dart-wallet)
10. [Testing & Production Security Checklist](#10-testing--production-security-checklist)

---

## 1. Architecture & Package Layout

Any Laravel application can install `nevessoftware/ns-sovereign` and enable one or more roles in `config/sovereign.php`:

| Role Key | Purpose | ORB Servant Bound |
| :--- | :--- | :--- |
| `verifier` | Relying-party Laravel app authenticating `did:peer` users & UCANs | *(uses `sovereign` guard & `sovereign.ucan` middleware)* |
| `auth_orb` | Origin-bound authentication challenge/verify & epoch rate-limiting | `AuthService` (`IDL:Sovereign/AuthService:1.0`) |
| `storage_pod` | Zero-knowledge Flysystem ciphertext blob host authorized by UCANs | `StoragePodService` (`IDL:Sovereign/StoragePodService:1.0`) |
| `witness` | Append-only KERI witness log, receipt signer & duplicity detector | `KeyLogService` (`IDL:Sovereign/KeyLogService:1.0`) |

### Package Layout

```text
packages/ns-sovereign/
├── composer.json                     # Declares nevessoftware/ns-orb dependency
├── config/sovereign.php              # Roles, PQC driver, quorum, operator & storage config
├── idl/sovereign.idl                 # Canonical ns-orb IDL contract
├── database/migrations/              # 8 strictly zero-knowledge operational tables
├── src/
│   ├── SovereignServiceProvider.php  # Auto-discovery, Guard, Middleware, Servants, CLI
│   ├── Auth/                         # SovereignGuard, SovereignUser, UcanMiddleware, UcanVerifier
│   ├── Console/                      # sovereign:idl:compile, bridge:connect, witness:status
│   ├── Crypto/                       # CBOR, BLAKE3, Hybrid PQC/Sodium, FFI, Shamir/PSS, SD-CWT
│   ├── Federation/                   # UntrustedCosNamingResolver
│   ├── Governance/                   # GuardianRecoveryManager (4-word ritual, timelocks)
│   ├── Idl/                          # SovereignIdlCompiler (typedef-aware wrapper over ns-orb)
│   ├── Keri/                         # KeyEventLog, DiversityScorer
│   ├── Ohttp/                        # OhttpRelayClient (Hybrid-KEM request/response encapsulation)
│   ├── Reverb/                       # ReverbPushNotifier (OOB approvals, recovery/duress alerts)
│   └── Servants/                     # AuthServant, StoragePodServant, KeyLogServant
├── native/
│   ├── rust-crypto/                  # Rust PQC core + C ABI header (include/sovereign_crypto.h)
│   └── go-watcher/                   # Standalone Go KeyLogService witness & duplicity daemon
├── clients/
│   └── dart-wallet/                  # Dart (Daravel / Flutter) User Wallet & Agent
└── tests/                            # Unit, Feature, 8 Chaos Gates & Security Regression tests
```

---

## 2. Installation, Migrations & Configuration

### 2.1 Install via Composer

Require both `nevessoftware/ns-orb` (if using a local path repo during development) and `nevessoftware/ns-sovereign`:

```bash
composer require nevessoftware/ns-sovereign
```

`SovereignServiceProvider` is auto-discovered by Laravel (`extra.laravel.providers` in `composer.json`).

### 2.2 Publish Config, IDL & Run Migrations

```bash
php artisan vendor:publish --tag=sovereign-config
php artisan vendor:publish --tag=sovereign-idl
php artisan migrate
```

The package ships 8 strictly zero-knowledge migrations (no plaintext user PII or raw DEKs are ever stored):

| Migration Table | Purpose |
| :--- | :--- |
| `sovereign_blobs` | Blinded blob index, `sub_vault_blinded_prefix`, `owner_key_ref`, version, AEAD nonce, padding bucket |
| `sovereign_key_events` | Signed KERI `KeyEvent` envelopes, witness receipts, and `computed_assurance_tier` |
| `sovereign_duplicity_proofs` | Signed equivocation evidence when conflicting events share a sequence number |
| `sovereign_rate_limits` | Per-epoch blinded account attempt counters, lockouts, and encrypted PSS share blobs |
| `sovereign_ucan_uses` | Atomic UCAN `max_uses` counters scoped by `blake3(issuer_key_ref \|\| token_id)` |
| `sovereign_auth_challenges` | Persistent anti-replay challenge state across PHP workers |
| `sovereign_recoveries` | Persistent recovery timelock state and 4-word ritual lockout tracking |

### 2.3 Key Configuration (`config/sovereign.php` & `.env`)

```dotenv
# Node roles
SOVEREIGN_ROLE_VERIFIER=true
SOVEREIGN_ROLE_AUTH_ORB=true
SOVEREIGN_ROLE_STORAGE_POD=true
SOVEREIGN_ROLE_WITNESS=true

# Cryptography ('auto', 'ffi', or 'sodium')
SOVEREIGN_CRYPTO_DRIVER=auto
SOVEREIGN_REQUIRE_PQC=false
SOVEREIGN_FFI_LIBRARY_PATH=/path/to/libns_sovereign_crypto.dylib
SOVEREIGN_DEFAULT_SUITE=SUITE_HYBRID_STANDARD_V1

# Dedicated node key seeds (NEVER derived from APP_KEY)
# If omitted, random 32-byte CSPRNG seeds are generated and stored (0600) in SOVEREIGN_NODE_KEYS_FILE
SOVEREIGN_KEYLOG_SEED=
SOVEREIGN_AUTH_SEED=
SOVEREIGN_STORAGE_AUDIENCE_SEED=

# Diversity metadata advertised in QuorumPolicy
SOVEREIGN_OPERATOR_ID=op-us-east-1
SOVEREIGN_OPERATOR_ASN=64512
SOVEREIGN_JURISDICTION_ISO=US

# Flysystem storage pod disk
SOVEREIGN_STORAGE_DISK=local
SOVEREIGN_STORAGE_PREFIX=sovereign-blobs
```

> **Important Security Note on `SOVEREIGN_CRYPTO_DRIVER`:**
> - `FfiCryptoDriver` (`driver = 'ffi'`, or `'auto'` when `SOVEREIGN_FFI_LIBRARY_PATH` exists) bridges to `native/rust-crypto` over PHP FFI.
> - `SodiumHybridCryptoDriver` (`driver = 'sodium'`) provides real classical cryptography (`Ed25519`, `X25519`, `XChaCha20-Poly1305`, `AES-256-GCM`, `Argon2id`, `HKDF-SHA3-256`, `BLAKE3-256`) with PQC-sized framing, and reports `isPostQuantumSecure() === false`. Set `SOVEREIGN_REQUIRE_PQC=true` in production environments where Rust FFI PQC is mandatory so the node fails closed if the native library is missing.

---

## 3. Artisan CLI Reference

### 3.1 Compile `idl/sovereign.idl` Across Targets

Wraps `ns-orb`'s multi-target IDL compiler via `SovereignIdlCompiler` (which expands IDL `typedef` aliases before invoking `NevesSoftware\Orb\Idl\IdlCompiler`):

```bash
# Compile to all targets (php, rust, go, dart, inertia, typescript, javascript, vue)
php artisan sovereign:idl:compile --lang=all

# Compile PHP stubs/skeletons to a custom directory
php artisan sovereign:idl:compile --lang=php --out=app/Orb/Sovereign
```

### 3.2 Connect to Federated Inter-ORB Peers

Registers a peer `ns-orb` cluster on `PeerRegistry` and `InterOrbBridge`, pings it, and pulls `CosNaming` entries as untrusted routing hints:

```bash
php artisan sovereign:bridge:connect witness-ch 10.0.2.15 --port=8080 --orb-id=orb-ch-1

# Register offline without immediate network ping
php artisan sovereign:bridge:connect witness-de 10.0.3.20 --port=8080 --no-ping
```

### 3.3 Inspect Node & Witness Status

Displays active ORB ID, enabled roles, active crypto driver (`sodium-hybrid` vs `rust-ffi`), operator diversity metadata, activated POA servants, bridged peer count, and logged `DuplicityProof` count:

```bash
php artisan sovereign:witness:status
```

---

## 4. Relying-Party Laravel Integration (Auth Guard & UCAN Middleware)

### 4.1 Using the `sovereign` Auth Guard

Add the `sovereign` guard in your application's `config/auth.php`:

```php
'guards' => [
    'sovereign' => [
        'driver' => 'sovereign',
    ],
],
```

Protect routes with `auth:sovereign`. Authenticated requests resolve to `NevesSoftware\Sovereign\Auth\SovereignUser` (containing `pairwiseDid`, `keyRefHex`, `assuranceTier` capped `1..3`, and `tls_origin`, with zero PII):

```php
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use NevesSoftware\Sovereign\Auth\SovereignUser;

Route::middleware('auth:sovereign')->get('/api/me', function () {
    /** @var SovereignUser $user */
    $user = Auth::guard('sovereign')->user();

    return response()->json([
        'pairwise_did' => $user->pairwiseDid,
        'key_ref' => $user->keyRefHex,
        'assurance_tier' => $user->assuranceTier,
    ]);
});
```

Clients authenticate by sending either `Authorization: Sovereign <base64_json>` or `X-Sovereign-Auth: <base64_json>`, where the decoded JSON contains:

```json
{
  "envelope": { "domain_separator": "sovereign.v1.auth_response", "canonical_payload": [...], "signature": {...} },
  "public_key": { "suite": "SUITE_HYBRID_STANDARD_V1", "classical_key": [...], "pqc_key": [...] }
}
```

`SovereignGuard` verifies that `tls_origin` inside the signed payload matches `$request->getSchemeAndHttpHost()`, validates the `KeyRef` against `public_key`, and delegates challenge/replay/quorum checks to `AuthServant::verifyAuth()`.

### 4.2 Protecting Routes with `sovereign.ucan` Middleware

`UcanMiddleware` (`sovereign.ucan`) verifies an ephemeral `CapabilityToken` `SignedEnvelope` carried in the `X-Sovereign-Ucan` header (`base64(json({ envelope }))`):

```php
Route::middleware('sovereign.ucan:daily,READ')
    ->get('/vault/daily/notes', [NotesController::class, 'index']);

// Optional explicit resource pattern override (defaults to $request->path())
Route::middleware('sovereign.ucan:financial,WRITE,invoices/*')
    ->post('/invoices/submit', [InvoiceController::class, 'store']);
```

**Important:** `UcanMiddleware` rejects self-signed tokens from unknown issuers. Before accepting tokens from a user/issuer, register their public key on `UcanMiddleware` (or authenticate them via `AuthServant` first):

```php
app(\NevesSoftware\Sovereign\Auth\UcanMiddleware::class)
    ->registerTrustedIssuer($userPublicKey);
```

Inside your controller, the verified token payload is available on `$request->attributes->get('sovereign.ucan')`.

---

## 5. Cryptographic Core & Zero-Knowledge Data API

### 5.1 Canonical Serialization & `SignedEnvelope` (`CryptoManager`)

All signed protocol objects use **RFC 8949 Section 4.2 Deterministic CBOR** and domain-separated **BLAKE3-256** digests (`BLAKE3(domain_separator || 0x00 || canonical_cbor_bytes)`).

Use `CborBytes` whenever a field represents raw binary bytes (hashes, keys, nonces, IDs) so CBOR encodes major type 2 (byte string) instead of major type 3 (UTF-8 text string):

```php
use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\CborBytes;
use NevesSoftware\Sovereign\Crypto\CryptoManager;

$cm = app(CryptoManager::class);
$sk = $cm->driver()->generateSigningKeyPair(AlgorithmSuite::HYBRID_STANDARD_V1);

$envelope = $cm->sealEnvelope('sovereign.v1.custom', [
    'nonce' => new CborBytes(random_bytes(32)),
    'action' => 'approve',
], $sk);

$valid = $cm->verifyEnvelope($envelope, $sk->publicKey, 'sovereign.v1.custom');
```

### 5.2 Key Hierarchy, Pairwise `did:peer` & Sub-Vaults (`KeyHierarchy`)

```php
use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\KeyHierarchy;

$hierarchy = new KeyHierarchy($cm->driver());

// 1. Offline/Guardian Root Pre-Rotation Key (SLH-DSA)
$rootKey = $hierarchy->generateRootKey(AlgorithmSuite::PQ_ROOT_SLHDSA_128S_V1);

// 2. Device Signing Key (Ed25519 + ML-DSA-65)
$deviceKey = $hierarchy->generateDeviceKey(AlgorithmSuite::HYBRID_STANDARD_V1);

// 3. Unlinkable Pairwise Identity per relying-party origin
$siteAuth = $hierarchy->derivePairwiseIdentity($masterSeed, 'https://app.example.com');
// $siteAuth['did'] -> "did:peer:0z..."

// 4. Compartmentalized Sub-Vaults ('daily', 'social', 'financial', 'medical', 'identity')
$medicalKey = $hierarchy->deriveSubVaultKey($masterVaultSeed, 'medical');
$dek = $hierarchy->generateRecordDek();
$wrappedDek = $hierarchy->wrapDekWithSubVaultKey($medicalKey, $dek);

// 5. Duress Decoy Vault
$duress = $hierarchy->deriveDuressVault($masterSalt, 'decoy-passphrase');
```

### 5.3 Blinded Storage IDs & Fixed-Size Padding (`BlindedStorageHelper`)

```php
use NevesSoftware\Sovereign\Crypto\BlindedStorageHelper;

$storage = new BlindedStorageHelper($cm->driver());

// Host-specific blinded ID (prevents cross-host correlation)
$blobId = $storage->blindBlobId($hostSecret, 'medical', 'lab-report-2026');

// Encrypts with AEAD + pads frame to 4KB / 16KB / 64KB / 256KB / 1MB bucket
$encryptedBlob = $storage->encryptRecord($dek, $plaintextJson, $blobId);

// Client-side decryption & unpadding
$plaintext = $storage->decryptRecord($dek, $encryptedBlob, $blobId);
```

### 5.4 Shamir's Secret Sharing & Proactive Secret Sharing (`ShamirSecretSharing`)

```php
use NevesSoftware\Sovereign\Crypto\ShamirSecretSharing;

$shamir = new ShamirSecretSharing($cm->driver());

// Wrap master key with Argon2id(passphrase) + AEAD *before* GF(256) Shamir splitting
$shares = $shamir->splitWithPassphrase($masterKey, $userPassphrase, threshold: 3, totalShares: 5);

// Proactive refresh (rotates share bytes at same t, N without changing master secret)
$rawShares = $shamir->split($masterKey, 2, 3);
$refreshed = $shamir->refreshShares($rawShares, 2);

// Rebalance quorum dynamically when N scales (e.g., 2-of-3 -> 4-of-6)
$rebalanced = $shamir->rebalanceShares($refreshed, oldThreshold: 2, newThreshold: 4, newTotal: 6);

// Recover with t shares + user passphrase
$recovered = $shamir->combineWithPassphrase([$shares[0], $shares[2], $shares[4]], $userPassphrase);
```

### 5.5 PQ-Safe Selective-Disclosure Credentials (`SelectiveDisclosure`)

```php
use NevesSoftware\Sovereign\Crypto\SelectiveDisclosure;

$sd = new SelectiveDisclosure($cm);

$issued = $sd->issueCredential(
    claims: ['over_21' => true, 'country' => 'US', 'license_no' => 'DL-9988'],
    subjectKeyRef: $subjectKey->keyRef(),
    issuerSecretKey: $issuerSk,
    expiresAtUnix: time() + 86400,
);

// Disclose only 'over_21'
$presentation = $sd->present($issued, ['over_21']);
$verifiedClaims = $sd->verifyPresentation($presentation, $issuerSk->publicKey);
```

---

## 6. KERI Key Event Logs, Dynamic $N$-Scaling & Federation

### 6.1 Key Event Log & Pre-Rotation (`KeyEventLog`)

`KeyEventLog` validates hash-chained `KeyEvent` `SignedEnvelope`s (`INCEPTION`, `ROTATION`, `WITNESS_UPDATE`, `RECOVERY_INIT`, `RECOVERY_CANCEL`, `REVOCATION`):

- `seq = 0` (`INCEPTION`) must commit to a 32-byte `next_root_key_commitment`.
- `ROTATION`, `RECOVERY_INIT`, `RECOVERY_CANCEL`, and `REVOCATION` must be signed by the pre-rotated root key matching the prior event's `next_root_key_commitment`.
- `WITNESS_UPDATE` must be signed by either the prior `active_signing_key` or the committed root key.
- Conflicting events at the same `seq` automatically trigger equivocation detection and persist a signed `DuplicityProof`.

### 6.2 Dynamic $N$-Scaling & Sybil Diversity (`DiversityScorer`)

```php
use NevesSoftware\Sovereign\Keri\DiversityScorer;

$scorer = new DiversityScorer(minAsns: 2, minJurisdictions: 2);

// BFT threshold: 1 (N=1), 2 (N=2..3), floor(2N/3)+1 (N>=4)
$t = DiversityScorer::requiredBftQuorum(5); // 4

$report = $scorer->evaluate($quorumWitnesses, $t);
// $report['assurance_tier'] => 1, 2, or 3
// $report['warnings']       => Sybil concentration warnings if ASN/operator/country diversity is low
```

### 6.3 Zero-Trust `CosNaming` Resolution (`UntrustedCosNamingResolver`)

Never trust `CosNaming` entries directly. `UntrustedCosNamingResolver` treats naming lookups strictly as routing hints, validates the target `KeyRef`, **and executes a live cryptographic challenge (`request_challenge` or `heartbeat`) against the target ORB servant** before returning an `ObjectProxy`:

```php
use NevesSoftware\Sovereign\Federation\UntrustedCosNamingResolver;

$resolver = app(UntrustedCosNamingResolver::class);

$result = $resolver->resolveVerified(
    orb: $localOrb,
    candidates: [
        ['naming' => $peer1Naming, 'binding' => 'AuthService', 'servant_pub_key' => $expectedAuthPub],
        ['naming' => $peer2Naming, 'binding' => 'AuthService', 'servant_pub_key' => $expectedAuthPub],
    ],
    expectedKeyRef: $expectedAuthPub->keyRef(),
    challengeMode: 'auth', // 'auth' | 'keylog'
    tlsOrigin: 'https://rp.example.com',
);

$proxy = $result['proxy'];
```

---

## 7. ORB Servants (`AuthService`, `StoragePodService`, `KeyLogService`)

When `SovereignServiceProvider` boots and `Orb` is bound, enabled servants are automatically activated on `ns-orb`'s POA:

1. **`AuthService`** (`AuthServant`):
   - `request_challenge(tls_origin, min_assurance_tier)` → returns a signed `AuthChallenge` envelope stored atomically in `sovereign_auth_challenges`.
   - `verify_auth(signed_auth_response, client_public_key?)` → enforces single-use nonces, exact `tls_origin`, and cryptographic `witness_receipts` verification when `min_assurance_tier > 1`.
   - `evaluate_rate_limit(blinded_account_id, blinded_token, epoch)` → enforces per-epoch attempt counters/lockouts and returns an HKDF-keyed rate-limit evaluation proof.
   - `refresh_pss_share(blinded_account_id, new_epoch, share_delta_blob, user_auth)` → verifies a `sovereign.v1.pss_refresh` envelope bound to account, epoch, delta hash, and fresh nonce.
2. **`StoragePodService`** (`StoragePodServant`):
   - `put_blob(blinded_blob_id, expected_version, encrypted_blob, ucan_token)`
   - `get_blob(blinded_blob_id, ucan_token)`
   - `delete_blob(blinded_blob_id, expected_version, ucan_token)`
   - `list_blinded_changes(sub_vault_blinded_prefix, since_unix, ucan_token)`
   - Enforces registered UCAN issuers, audience `KeyRef`, `owner_key_ref` isolation per blob and sub-vault prefix, optimistic concurrency (`expected_version`), and Flysystem ciphertext-only persistence.
3. **`KeyLogService`** (`KeyLogServant`):
   - `append_event(signed_event)`
   - `get_key_state(identity_root_hash, min_seq)`
   - `submit_duplicity_proof(event_a, event_b)`
   - `heartbeat(nonce)`

To run an ORB server node over Laravel Reverb, start Reverb and the `ns-orb` ORB daemon:

```bash
php artisan reverb:start
php artisan orb:server
```

---

## 8. Human-Factor Hardening, Guardian Recovery, Reverb Push & OHTTP

### 8.1 Guardian Recovery Rituals (`GuardianRecoveryManager`)

```php
use NevesSoftware\Sovereign\Governance\GuardianRecoveryManager;

$recovery = app(GuardianRecoveryManager::class);
$phrase = $recovery->generateFourWordPhrase(); // e.g. ['amber', 'cipher', 'fjord', 'prism']

// 4-word ritual (locks recovery_id after 3 failed guesses) + 48-72h timelock
$rec = $recovery->initiateRecovery('rec-2026-1', $rootHex, $phrase, $guardianEnteredWords);

// Active device can cancel unauthorized recovery immediately
$recovery->cancelRecovery('rec-2026-1', $deviceKeyRefHex);

// Or finalize once timelock expires
$masterKey = $recovery->finalizeRecovery('rec-2026-1', $guardianShares, $userPassphrase);
```

### 8.2 Reverb Push Alerts (`ReverbPushNotifier`)

```php
use NevesSoftware\Sovereign\Reverb\ReverbPushNotifier;

$push = app(ReverbPushNotifier::class);
$push->sendApprovalPrompt($deviceKeyRefHex, 'Allow Acme Medical to READ medical:lab-1 once');
$push->sendRecoveryTimelockAlert($rootHex, 'rec-2026-1', $activatesAtUnix);
$push->sendGuardianLivenessPing('guardian-1', $challengeToken);
$push->sendSilentDuressAlert($rootHex, 'https://login.example.com');
```

### 8.3 Oblivious HTTP Relay Encapsulation (`OhttpRelayClient`)

```php
use NevesSoftware\Sovereign\Ohttp\OhttpRelayClient;

$ohttp = app(OhttpRelayClient::class);

// Client encapsulates request to gateway KEM public key
$req = $ohttp->encapsulateRequest(['op' => 'get_blob', 'id' => $blobId], $gatewayKemPub);

// Gateway decapsulates without seeing client's inner intent or correlating IP
$dec = $ohttp->decapsulateRequest($req['packet'], $gatewayKemSec);
$encResp = $ohttp->encapsulateResponse(['ok' => true], $dec['session_secret'], $dec['suite']);

// Client decrypts response
$resp = $ohttp->decapsulateResponse($encResp, $req['session_secret'], $req['suite']);
```

---

## 9. Polyglot Components (Rust PQC Core, Go Watcher, Dart Wallet)

### 9.1 Rust PQC Core (`native/rust-crypto/`)

Provides `ns-sovereign-crypto` (`cdylib` + `rlib`, optional `wasm` feature) and C ABI header [include/sovereign_crypto.h](native/rust-crypto/include/sovereign_crypto.h):

```bash
cd packages/ns-sovereign/native/rust-crypto
cargo test
cargo build --release
# Point SOVEREIGN_FFI_LIBRARY_PATH to target/release/libns_sovereign_crypto.{dylib,so}
```

### 9.2 Go KERI Witness & Duplicity Watcher (`native/go-watcher/`)

High-concurrency standalone `KeyLogService` daemon speaking `NS-GIOP/1.0` via `github.com/nevessoftware/ns-orb-go`:

```bash
cd packages/ns-sovereign/native/go-watcher
go test ./...
SOVEREIGN_ORB_ID=sovereign-watcher-1 go run ./cmd/watcher
```

### 9.3 Dart User Wallet & Agent (`clients/dart-wallet/`)

Cross-platform Daravel / Flutter client library (`sovereign_wallet`) built on `ns_orb_dart`:
- `DeterministicCbor` (RFC 8949 Section 4.2)
- `ShamirPss` ($GF(256)$ split, combine, PSS refresh)
- `PetnameRegistry` (origin-bound challenge check & visual petnames)
- `UcanConsentEvaluator` (`max_uses = 1` default + anomaly nudges for broad/sensitive vaults)
- `GuardianRecoveryFlow` (BFT quorum math, 4-word verification, diversity warnings)
- `SovereignOrbClient` (rejects mismatched `KeyRef`s from poisoned `CosNaming` entries)

```bash
cd packages/ns-sovereign/clients/dart-wallet
dart pub get
dart test
```

---

## 10. Testing & Production Security Checklist

### Running Automated Test Suites

```bash
# PHP Unit, Feature, 8 Mandatory Chaos Gates & Security Regression Suite
packages/ns-sovereign/vendor/bin/phpunit -c packages/ns-sovereign/phpunit.xml

# Dart Wallet Suite
cd packages/ns-sovereign/clients/dart-wallet && dart test
```

### Production Security Checklist

1. **Enable Rust PQC FFI:** Compile `native/rust-crypto` and set `SOVEREIGN_CRYPTO_DRIVER=ffi` and `SOVEREIGN_REQUIRE_PQC=true`.
2. **Use Dedicated Node Key Seeds:** Configure `SOVEREIGN_KEYLOG_SEED`, `SOVEREIGN_AUTH_SEED`, and `SOVEREIGN_STORAGE_AUDIENCE_SEED` (or protect `storage/sovereign/node_keys.json` at mode `0600`)—never tie identity keys to `APP_KEY`.
3. **Require TLS / WSS & Private Channels:** Run Reverb over `wss://` (`reverbs://`) and enable `ns-orb` HMAC message signing / private channels (`orb.security`).
4. **Register Trusted Issuers Explicitly:** Keep `StoragePodServant::$requireRegisteredIssuers = true` and enroll authorized client/delegator `KeyRef`s via `registerIssuerKey()` / `UcanMiddleware::registerTrustedIssuer()` or authenticated `AuthServant` sessions.
5. **Distribute Witness Operators:** Deploy $N \ge 4$ witnesses across distinct `operator_id`s, `asn`s, and `jurisdiction_iso`s so `DiversityScorer` achieves Assurance Tier 3 with no single-provider concentration.
