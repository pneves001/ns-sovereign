<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign;

use Illuminate\Contracts\Filesystem\Factory as FilesystemFactory;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\ServiceProvider;
use NevesSoftware\Orb\Core\Orb;
use NevesSoftware\Orb\Events\EventChannel;
use NevesSoftware\Orb\Idl\IdlCompiler;
use NevesSoftware\Sovereign\Auth\SovereignGuard;
use NevesSoftware\Sovereign\Auth\UcanMiddleware;
use NevesSoftware\Sovereign\Auth\UcanVerifier;
use NevesSoftware\Sovereign\Console\SovereignBridgeConnectCommand;
use NevesSoftware\Sovereign\Console\SovereignIdlCompileCommand;
use NevesSoftware\Sovereign\Console\SovereignWitnessStatusCommand;
use NevesSoftware\Sovereign\Crypto\AlgorithmSuite;
use NevesSoftware\Sovereign\Crypto\CryptoDriverInterface;
use NevesSoftware\Sovereign\Crypto\CryptoManager;
use NevesSoftware\Sovereign\Crypto\FfiCryptoDriver;
use NevesSoftware\Sovereign\Crypto\SodiumHybridCryptoDriver;
use NevesSoftware\Sovereign\Exceptions\SovereignException;
use NevesSoftware\Sovereign\Federation\UntrustedCosNamingResolver;
use NevesSoftware\Sovereign\Governance\GuardianRecoveryManager;
use NevesSoftware\Sovereign\Idl\SovereignIdlCompiler;
use NevesSoftware\Sovereign\Keri\DiversityScorer;
use NevesSoftware\Sovereign\Keri\KeyEventLog;
use NevesSoftware\Sovereign\Ohttp\OhttpRelayClient;
use NevesSoftware\Sovereign\Reverb\ReverbPushNotifier;
use NevesSoftware\Sovereign\Servants\AuthServant;
use NevesSoftware\Sovereign\Servants\KeyLogServant;
use NevesSoftware\Sovereign\Servants\StoragePodServant;

final class SovereignServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/sovereign.php', 'sovereign');

        $this->app->singleton(CryptoDriverInterface::class, static function (): CryptoDriverInterface {
            $driver = (string) config('sovereign.crypto.driver', 'auto');
            $libPath = (string) (config('sovereign.crypto.ffi_library_path') ?? '');
            $argonOps = (int) config('sovereign.crypto.argon2id.ops_limit', 2);
            $argonMem = (int) config('sovereign.crypto.argon2id.mem_limit', 65536 * 1024);

            $sodium = new SodiumHybridCryptoDriver($argonOps, $argonMem);

            if ($driver === 'ffi' || ($driver === 'auto' && FfiCryptoDriver::isAvailable($libPath))) {
                return new FfiCryptoDriver($libPath, $sodium);
            }

            if ((bool) config('sovereign.crypto.require_pqc', false)) {
                throw new SovereignException('SOVEREIGN_REQUIRE_PQC is enabled, but Rust PQC FFI library is unavailable.');
            }

            return $sodium;
        });

        $this->app->singleton(CryptoManager::class, static function (Application $app): CryptoManager {
            $suite = AlgorithmSuite::from((string) config('sovereign.crypto.default_suite', AlgorithmSuite::HYBRID_STANDARD_V1->value));

            return new CryptoManager($app->make(CryptoDriverInterface::class), $suite);
        });

        $this->app->singleton(DiversityScorer::class, static function (): DiversityScorer {
            return new DiversityScorer(
                minAsns: (int) config('sovereign.quorum.min_asns', 2),
                minJurisdictions: (int) config('sovereign.quorum.min_jurisdictions', 2),
            );
        });

        $this->app->singleton(KeyEventLog::class, static function (Application $app): KeyEventLog {
            return new KeyEventLog(
                $app->make(CryptoManager::class),
                $app->make(DiversityScorer::class),
            );
        });

        $this->app->singleton(UcanVerifier::class, static function (Application $app): UcanVerifier {
            return new UcanVerifier($app->make(CryptoManager::class));
        });

        $this->app->singleton(GuardianRecoveryManager::class, static function (Application $app): GuardianRecoveryManager {
            return new GuardianRecoveryManager(
                $app->make(CryptoDriverInterface::class),
                timelockHours: (int) config('sovereign.quorum.timelock_hours', 48),
                deadMansDays: (int) config('sovereign.quorum.dead_mans_switch_days', 45),
            );
        });

        $this->app->singleton(SovereignIdlCompiler::class, static function (Application $app): SovereignIdlCompiler {
            $orbCompiler = $app->bound(IdlCompiler::class) ? $app->make(IdlCompiler::class) : new IdlCompiler();

            return new SovereignIdlCompiler($orbCompiler);
        });

        $this->app->singleton(KeyLogServant::class, function (Application $app): KeyLogServant {
            $cm = $app->make(CryptoManager::class);
            $nodeSeed = $this->resolveNodeSeed('keylog_seed');

            return new KeyLogServant(
                $app->make(KeyEventLog::class),
                $cm,
                $cm->driver()->generateSigningKeyPair($cm->defaultSuite(), $nodeSeed),
            );
        });

        $this->app->singleton(AuthServant::class, function (Application $app): AuthServant {
            $cm = $app->make(CryptoManager::class);
            $nodeSeed = $this->resolveNodeSeed('auth_seed');

            return new AuthServant(
                cryptoManager: $cm,
                serviceSecretKey: $cm->driver()->generateSigningKeyPair($cm->defaultSuite(), $nodeSeed),
                challengeTtlSeconds: (int) config('sovereign.reverb.challenge_ttl_seconds', 120),
                maxRateAttempts: (int) config('sovereign.quorum.max_rate_limit_attempts', 5),
                lockoutSeconds: (int) config('sovereign.quorum.rate_limit_lockout_seconds', 900),
                keyEventLog: $app->make(KeyEventLog::class),
            );
        });

        $this->app->singleton(StoragePodServant::class, function (Application $app): StoragePodServant {
            $fs = $app->bound(FilesystemFactory::class) ? $app->make(FilesystemFactory::class) : null;
            $cm = $app->make(CryptoManager::class);
            $audSeed = $this->resolveNodeSeed('storage_audience_seed');
            $audKey = $cm->driver()->generateSigningKeyPair($cm->defaultSuite(), $audSeed);

            return new StoragePodServant(
                ucanVerifier: $app->make(UcanVerifier::class),
                filesystemFactory: $fs,
                disk: (string) config('sovereign.storage.disk', 'local'),
                storagePrefix: (string) config('sovereign.storage.prefix', 'sovereign-blobs'),
                podAudienceKeyRef: $audKey->keyRef(),
            );
        });

        $this->app->singleton(UcanMiddleware::class, static function (Application $app): UcanMiddleware {
            return new UcanMiddleware(
                verifier: $app->make(UcanVerifier::class),
                authServant: $app->make(AuthServant::class),
            );
        });

        $this->app->singleton(UntrustedCosNamingResolver::class, static function (Application $app): UntrustedCosNamingResolver {
            return new UntrustedCosNamingResolver($app->make(CryptoManager::class));
        });

        $this->app->singleton(ReverbPushNotifier::class, static function (Application $app): ReverbPushNotifier {
            return new ReverbPushNotifier(
                $app->make(EventChannel::class),
                (string) config('sovereign.reverb.push_channel_prefix', 'sovereign.push'),
            );
        });

        $this->app->singleton(OhttpRelayClient::class, static function (Application $app): OhttpRelayClient {
            return new OhttpRelayClient($app->make(CryptoDriverInterface::class));
        });
    }

    public function boot(): void
    {
        // Register native Laravel Auth Guard (`sovereign`)
        Auth::extend('sovereign', function (Application $app, string $name, array $config): SovereignGuard {
            return new SovereignGuard(
                $app->make('request'),
                $app->make(AuthServant::class),
            );
        });

        // Register `sovereign.ucan` route middleware
        if ($this->app->bound(Router::class)) {
            $this->app->make(Router::class)->aliasMiddleware('sovereign.ucan', UcanMiddleware::class);
        }

        // Conditionally activate enabled servants onto ns-orb's POA
        if ($this->app->bound(Orb::class)) {
            $orb = $this->app->make(Orb::class);
            $roles = (array) config('sovereign.roles', []);

            if ((bool) ($roles['auth_orb'] ?? false)) {
                $orb->activateServant('AuthService', $this->app->make(AuthServant::class));
            }
            if ((bool) ($roles['storage_pod'] ?? false)) {
                $orb->activateServant('StoragePodService', $this->app->make(StoragePodServant::class));
            }
            if ((bool) ($roles['witness'] ?? false)) {
                $orb->activateServant('KeyLogService', $this->app->make(KeyLogServant::class));
            }
        }

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/sovereign.php' => config_path('sovereign.php'),
            ], 'sovereign-config');

            $this->publishes([
                __DIR__ . '/../idl/sovereign.idl' => base_path('idl/sovereign.idl'),
            ], 'sovereign-idl');

            $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');

            $this->commands([
                SovereignIdlCompileCommand::class,
                SovereignBridgeConnectCommand::class,
                SovereignWitnessStatusCommand::class,
            ]);
        }
    }

    /**
     * Resolve dedicated node key seed from config/env or a persistent 0600 keyfile,
     * never deriving long-term cryptographic identities from APP_KEY.
     */
    private function resolveNodeSeed(string $configKey): string
    {
        $configured = config("sovereign.node.{$configKey}");
        if (is_string($configured) && $configured !== '') {
            $bin = @hex2bin($configured);

            return ($bin !== false && strlen($bin) >= 32)
                ? substr($bin, 0, 32)
                : hash('sha3-256', $configured, true);
        }

        $keysFile = (string) config('sovereign.node.keys_file', storage_path('sovereign/node_keys.json'));
        $dir = dirname($keysFile);
        if (! is_dir($dir)) {
            mkdir($dir, 0700, true);
        }

        $data = [];
        if (is_file($keysFile)) {
            $raw = file_get_contents($keysFile);
            $decoded = $raw !== false ? json_decode($raw, true) : null;
            if (is_array($decoded)) {
                $data = $decoded;
            }
        }

        if (isset($data[$configKey]) && is_string($data[$configKey])) {
            $bin = @hex2bin($data[$configKey]);
            if ($bin !== false && strlen($bin) === 32) {
                return $bin;
            }
        }

        $seed = random_bytes(32);
        $data[$configKey] = bin2hex($seed);
        file_put_contents($keysFile, json_encode($data, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), LOCK_EX);
        @chmod($keysFile, 0600);

        return $seed;
    }
}
