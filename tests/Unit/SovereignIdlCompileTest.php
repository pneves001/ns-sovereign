<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Tests\Unit;

use NevesSoftware\Sovereign\Idl\SovereignIdlCompiler;
use PHPUnit\Framework\TestCase;

final class SovereignIdlCompileTest extends TestCase
{
    public function test_compiles_sovereign_idl_across_all_targets_and_produces_valid_php(): void
    {
        $source = file_get_contents(__DIR__ . '/../../idl/sovereign.idl');
        $this->assertNotFalse($source);

        $compiler = new SovereignIdlCompiler();
        $out = $compiler->compile($source, 'all', [
            'php_namespace' => 'NevesSoftware\\Sovereign\\Generated',
            'go_package' => 'sovereigngen',
        ]);

        $this->assertArrayHasKey('php', $out);
        $this->assertArrayHasKey('rust', $out);
        $this->assertArrayHasKey('go', $out);
        $this->assertArrayHasKey('dart', $out);

        $this->assertArrayHasKey('Sovereign/AuthServiceSkeleton.php', $out['php']);
        $this->assertArrayHasKey('Sovereign/StoragePodServiceSkeleton.php', $out['php']);
        $this->assertArrayHasKey('Sovereign/KeyLogServiceSkeleton.php', $out['php']);
        $this->assertStringNotContainsString('ByteSeq', $out['php']['Sovereign/KeyRef.php']);

        foreach ($out['php'] as $rel => $code) {
            $tmp = tempnam(sys_get_temp_dir(), 'sov_php_');
            file_put_contents($tmp, $code);
            $exit = 0;
            $lines = [];
            exec('php -l ' . escapeshellarg($tmp) . ' 2>&1', $lines, $exit);
            @unlink($tmp);
            $this->assertSame(0, $exit, "Syntax error in generated {$rel}: " . implode("\n", $lines));
        }

        $this->assertStringContainsString('pub trait KeyLogService', $out['rust']['sovereign.rs']);
        $this->assertStringContainsString('type StoragePodService interface', $out['go']['sovereign.go']);
        $this->assertStringContainsString('abstract interface class AuthService', $out['dart']['sovereign.dart']);
    }
}
