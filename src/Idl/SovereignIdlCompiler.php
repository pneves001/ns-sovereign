<?php

declare(strict_types=1);

namespace NevesSoftware\Sovereign\Idl;

use NevesSoftware\Orb\Idl\IdlCompiler;

/**
 * Wraps nevessoftware/ns-orb's IdlCompiler without modifying ns-orb internals.
 * Resolves OMG IDL `typedef` aliases before delegating to IdlCompiler so
 * generated PHP, Rust, Go, and Dart outputs use concrete target types cleanly.
 */
final class SovereignIdlCompiler
{
    public function __construct(
        private readonly IdlCompiler $orbCompiler = new IdlCompiler(),
    ) {
    }

    /**
     * @param  array<string, mixed>  $options
     * @return array<string, array<string, string>>
     */
    public function compile(string $idlSource, string $target = 'all', array $options = []): array
    {
        $expanded = $this->expandTypedefs($idlSource);

        return $this->orbCompiler->compile($expanded, $target, $options);
    }

    /**
     * @param  array<string, string>  $outputDirs
     * @param  array<string, mixed>  $options
     * @return list<string>
     */
    public function compileToDisk(string $idlPath, string $target, array $outputDirs, array $options = []): array
    {
        $source = file_get_contents($idlPath);
        if ($source === false) {
            throw new \RuntimeException("Unable to read IDL file: {$idlPath}");
        }

        $compiled = $this->compile($source, $target, $options);
        $written = [];

        foreach ($compiled as $lang => $files) {
            $baseDir = rtrim($outputDirs[$lang] ?? getcwd() . "/orb-generated/{$lang}", '/');
            foreach ($files as $relPath => $content) {
                $fullPath = "{$baseDir}/{$relPath}";
                $dir = dirname($fullPath);
                if (! is_dir($dir)) {
                    mkdir($dir, 0775, true);
                }
                file_put_contents($fullPath, $content);
                $written[] = $fullPath;
            }
        }

        return array_values($written);
    }

    public function expandTypedefs(string $idlSource): string
    {
        $doc = $this->orbCompiler->parseFile($this->writeTemp($idlSource));

        $aliases = [];
        $collect = static function (array $typedefs) use (&$aliases): void {
            foreach ($typedefs as $td) {
                $aliases[$td->name] = (string) $td->target;
            }
        };

        $collect($doc->typedefs);
        foreach ($doc->modules as $mod) {
            $collect($mod->typedefs);
        }

        // Resolve chained typedefs (e.g. ByteSeqList -> sequence<ByteSeq> -> sequence<sequence<octet>>)
        $resolve = static function (string $expr) use (&$aliases): string {
            $prev = null;
            while ($prev !== $expr) {
                $prev = $expr;
                foreach ($aliases as $name => $target) {
                    $expr = preg_replace('/\b' . preg_quote($name, '/') . '\b/', $target, $expr) ?? $expr;
                }
            }

            return $expr;
        };

        $resolvedAliases = [];
        foreach ($aliases as $name => $target) {
            $resolvedAliases[$name] = $resolve($target);
        }

        // Strip comments before substituting typedef identifiers so comments and literals stay intact
        $noBlockComments = preg_replace('/\/\*.*?\*\//s', '', $idlSource) ?? $idlSource;
        $noComments = preg_replace('/\/\/.*$/m', '', $noBlockComments) ?? $noBlockComments;
        $cleaned = preg_replace('/^\s*typedef\s+[^;]+;\s*$/m', '', $noComments) ?? $noComments;
        foreach ($resolvedAliases as $name => $concrete) {
            $cleaned = preg_replace('/(?<!")\b' . preg_quote($name, '/') . '\b(?!")/', $concrete, $cleaned) ?? $cleaned;
        }

        return $cleaned;
    }

    private function writeTemp(string $idlSource): string
    {
        $tmp = tempnam(sys_get_temp_dir(), 'sov_idl_');
        if ($tmp === false) {
            throw new \RuntimeException('Failed to create temporary IDL file.');
        }
        file_put_contents($tmp, $idlSource);
        register_shutdown_function(static function () use ($tmp): void {
            @unlink($tmp);
        });

        return $tmp;
    }
}
