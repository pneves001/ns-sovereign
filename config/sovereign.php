<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Active Node Roles
    |--------------------------------------------------------------------------
    | Enable one or more roles for this Laravel application on the ns-orb bus.
    */
    'roles' => [
        'verifier' => (bool) env('SOVEREIGN_ROLE_VERIFIER', true),
        'auth_orb' => (bool) env('SOVEREIGN_ROLE_AUTH_ORB', true),
        'storage_pod' => (bool) env('SOVEREIGN_ROLE_STORAGE_POD', true),
        'witness' => (bool) env('SOVEREIGN_ROLE_WITNESS', true),
    ],

    /*
    |--------------------------------------------------------------------------
    | Hybrid Post-Quantum Cryptography & Algorithm Agility
    |--------------------------------------------------------------------------
    | driver: 'auto' (uses Rust FFI if compiled, else PHP/Sodium hybrid driver),
    |         'ffi'  (requires native/rust-crypto shared library),
    |         'sodium' (pure-PHP + ext-sodium + ext-openssl driver)
    */
    'crypto' => [
        'driver' => env('SOVEREIGN_CRYPTO_DRIVER', 'auto'),
        'require_pqc' => (bool) env('SOVEREIGN_REQUIRE_PQC', false),
        'ffi_library_path' => env('SOVEREIGN_FFI_LIBRARY_PATH', null),
        'default_suite' => env('SOVEREIGN_DEFAULT_SUITE', 'SUITE_HYBRID_STANDARD_V1'),
        'allowed_suites' => [
            'SUITE_HYBRID_STANDARD_V1',
            'SUITE_HYBRID_HIGH_V1',
            'SUITE_PQ_ROOT_SLHDSA_128S_V1',
            'SUITE_PQ_ROOT_SLHDSA_256S_V1',
        ],
        'argon2id' => [
            'ops_limit' => (int) env('SOVEREIGN_ARGON2_OPS', 2),
            'mem_limit' => (int) env('SOVEREIGN_ARGON2_MEM', 65536 * 1024),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Dedicated Persistent Node Key Seeds (Independent of APP_KEY)
    |--------------------------------------------------------------------------
    */
    'node' => [
        'keylog_seed' => env('SOVEREIGN_KEYLOG_SEED', null),
        'auth_seed' => env('SOVEREIGN_AUTH_SEED', null),
        'storage_audience_seed' => env('SOVEREIGN_STORAGE_AUDIENCE_SEED', null),
        'keys_file' => env('SOVEREIGN_NODE_KEYS_FILE', storage_path('sovereign/node_keys.json')),
    ],

    /*
    |--------------------------------------------------------------------------
    | Dynamic N-Scaling, Quorum & Human-Factor Timelocks
    |--------------------------------------------------------------------------
    */
    'quorum' => [
        'min_assurance_tier' => (int) env('SOVEREIGN_MIN_ASSURANCE_TIER', 1),
        'min_asns' => (int) env('SOVEREIGN_MIN_ASNS', 2),
        'min_jurisdictions' => (int) env('SOVEREIGN_MIN_JURISDICTIONS', 2),
        'timelock_hours' => (int) env('SOVEREIGN_RECOVERY_TIMELOCK_HOURS', 48),
        'dead_mans_switch_days' => (int) env('SOVEREIGN_DEAD_MANS_DAYS', 45),
        'max_rate_limit_attempts' => (int) env('SOVEREIGN_MAX_RATE_ATTEMPTS', 5),
        'rate_limit_lockout_seconds' => (int) env('SOVEREIGN_RATE_LOCKOUT_SECONDS', 900),
    ],

    /*
    |--------------------------------------------------------------------------
    | Operator Diversity & Federation Metadata
    |--------------------------------------------------------------------------
    */
    'operator' => [
        'operator_id' => env('SOVEREIGN_OPERATOR_ID', 'op-local-1'),
        'asn' => (int) env('SOVEREIGN_OPERATOR_ASN', 64512),
        'jurisdiction_iso' => env('SOVEREIGN_JURISDICTION_ISO', 'US'),
        'endpoint_url' => env('SOVEREIGN_ENDPOINT_URL', 'corbaloc:reverb://127.0.0.1:8080/laravel-orb/KeyLogService'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Zero-Knowledge Storage Pod (Flysystem)
    |--------------------------------------------------------------------------
    */
    'storage' => [
        'disk' => env('SOVEREIGN_STORAGE_DISK', 'local'),
        'prefix' => env('SOVEREIGN_STORAGE_PREFIX', 'sovereign-blobs'),
        'padding_buckets' => [4096, 16384, 65536, 262144, 1048576],
    ],

    /*
    |--------------------------------------------------------------------------
    | Reverb Push Channels & OHTTP Privacy Relay
    |--------------------------------------------------------------------------
    */
    'reverb' => [
        'push_channel_prefix' => env('SOVEREIGN_PUSH_CHANNEL_PREFIX', 'sovereign.push'),
        'approval_timeout_seconds' => (int) env('SOVEREIGN_APPROVAL_TIMEOUT', 120),
        'challenge_ttl_seconds' => (int) env('SOVEREIGN_CHALLENGE_TTL', 120),
    ],

    'ohttp' => [
        'enabled' => (bool) env('SOVEREIGN_OHTTP_ENABLED', false),
        'relay_url' => env('SOVEREIGN_OHTTP_RELAY_URL', null),
    ],

    /*
    |--------------------------------------------------------------------------
    | IDL Compilation Paths
    |--------------------------------------------------------------------------
    */
    'idl' => [
        'source_path' => __DIR__ . '/../idl/sovereign.idl',
        'php_namespace' => 'NevesSoftware\\Sovereign\\Generated',
        'go_package' => 'sovereigngen',
        'output' => [
            'php' => base_path('orb-generated/sovereign/php'),
            'rust' => base_path('orb-generated/sovereign/rust'),
            'go' => base_path('orb-generated/sovereign/go'),
            'dart' => base_path('orb-generated/sovereign/dart'),
        ],
    ],
];
