<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Console;

use Illuminate\Console\Command;
use NevesSoftware\Sovereign\Idl\SovereignIdlCompiler;

final class SovereignIdlCompileCommand extends Command
{
    protected $signature = 'sovereign:idl:compile
        {--lang=all : Target language(s): all, php, rust, go, dart, inertia, typescript, javascript, vue}
        {--out= : Override output base directory}';

    protected $description = 'Compile idl/sovereign.idl using ns-orb multi-target IDL tooling (PHP, Rust, Go, Dart)';

    public function handle(SovereignIdlCompiler $compiler): int
    {
        $idlPath = (string) config('sovereign.idl.source_path', __DIR__ . '/../../idl/sovereign.idl');
        if (! is_file($idlPath)) {
            $this->error("Sovereign IDL file not found at [{$idlPath}].");

            return self::FAILURE;
        }

        $lang = strtolower((string) $this->option('lang'));
        $overrideOut = $this->option('out');
        $configured = (array) config('sovereign.idl.output', []);

        $outputDirs = [
            'php' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/php' : ($configured['php'] ?? base_path('orb-generated/sovereign/php')),
            'rust' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/rust' : ($configured['rust'] ?? base_path('orb-generated/sovereign/rust')),
            'go' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/go' : ($configured['go'] ?? base_path('orb-generated/sovereign/go')),
            'dart' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/dart' : ($configured['dart'] ?? base_path('orb-generated/sovereign/dart')),
            'inertia' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/inertia' : base_path('orb-generated/sovereign/inertia'),
            'typescript' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/ts' : base_path('orb-generated/sovereign/ts'),
            'javascript' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/js' : base_path('orb-generated/sovereign/js'),
            'vue' => $overrideOut ? rtrim((string) $overrideOut, '/') . '/vue' : base_path('orb-generated/sovereign/vue'),
        ];

        $written = $compiler->compileToDisk($idlPath, $lang, $outputDirs, [
            'php_namespace' => (string) config('sovereign.idl.php_namespace', 'NevesSoftware\\Sovereign\\Generated'),
            'go_package' => (string) config('sovereign.idl.go_package', 'sovereigngen'),
        ]);

        foreach ($written as $file) {
            $this->line("  Generated: {$file}");
        }

        $this->info('Compiled ' . count($written) . ' file(s) from [sovereign.idl].');

        return self::SUCCESS;
    }
}
