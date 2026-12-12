<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Feature;

use NevesSoftware\Sovereign\Tests\TestCase;

final class ArtisanCommandsTest extends TestCase
{
    public function test_sovereign_artisan_commands_run_cleanly(): void
    {
        $outDir = sys_get_temp_dir() . '/sovereign-cmd-idl-' . uniqid();

        $this->artisan('sovereign:idl:compile', [
            '--lang' => 'php',
            '--out' => $outDir,
        ])->assertExitCode(0);

        $this->assertFileExists("{$outDir}/php/Sovereign/AuthServiceStub.php");

        $this->artisan('sovereign:bridge:connect', [
            'alias' => 'witness-eu-1',
            'host' => '127.0.0.1',
            '--port' => 8089,
            '--no-ping' => true,
        ])->assertExitCode(0);

        $this->artisan('sovereign:witness:status')
            ->expectsOutputToContain('sovereign-test-orb')
            ->assertExitCode(0);
    }
}
