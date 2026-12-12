<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests;

use Illuminate\Foundation\Testing\RefreshDatabase;
use NevesSoftware\Orb\OrbServiceProvider;
use NevesSoftware\Sovereign\SovereignServiceProvider;
use Orchestra\Testbench\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    use RefreshDatabase;

    protected function getPackageProviders($app): array
    {
        return [
            OrbServiceProvider::class,
            SovereignServiceProvider::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:' . base64_encode(str_repeat('s', 32)));
        $app['config']->set('orb.orb_id', 'sovereign-test-orb');
        $app['config']->set('orb.transport', 'memory');
        $app['config']->set('orb.naming.store', 'memory');
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $app['config']->set('sovereign.crypto.driver', 'sodium');
        $app['config']->set('sovereign.crypto.argon2id.ops_limit', 1);
        $app['config']->set('sovereign.crypto.argon2id.mem_limit', 8192 * 1024);
        $app['config']->set('filesystems.disks.local.root', sys_get_temp_dir() . '/sovereign-test-storage');
    }
}
