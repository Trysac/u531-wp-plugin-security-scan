<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

use PhpParser\Error;
use PhpParser\NodeTraverser;
use PhpParser\ParserFactory;

/**
 * Static scanner for WordPress plugin PHP code; it reads text and never runs or loads the code.
 */
final class Scanner
{
    /**
     * Largest accepted source file in bytes.
     */
    public const MAX_SOURCE_BYTES = 1048576;

    /**
     * Largest number of PHP files accepted in one directory scan.
     */
    public const MAX_FILES = 5000;

    /**
     * Deepest bracket nesting accepted before a file counts as unparseable.
     */
    public const MAX_NESTING = 500;

    private const MAX_DEPTH = 40;
    private const SKIPPED_DIRECTORIES = ['vendor', 'node_modules', '.git'];
    private const IGNORE_PATTERN = '~(?://|\#|/\*)\s*scan-ignore:\s*([a-z][a-z-]*)\s+(\S.*?)\s*(?:\*/)?$~';

    /**
     * Scans one source text.
     *
     * @param string $source the PHP source text
     * @param string $file the file name used in the findings
     *
     * @throws ScanException when the source is larger than MAX_SOURCE_BYTES
     */
    public static function scanSource(string $source, string $file): Report
    {
        [$findings, $ignored] = self::analyze($source, $file);

        return new Report($findings, $ignored, 1);
    }

    /**
     * Scans every PHP file below a directory, skipping vendor and node_modules.
     *
     * @throws ScanException when the directory cannot be read or a limit is exceeded
     */
    public static function scanDirectory(string $directory): Report
    {
        if (!is_dir($directory)) {
            throw new ScanException('not_a_directory', 'Not a directory: ' . $directory);
        }

        $files = [];
        self::collect($directory, '', $files, 0);

        $findings = [];
        $ignored = [];
        foreach ($files as $relative => $path) {
            [$found, $hidden] = self::analyze(self::read($path), (string) $relative);
            $findings = [...$findings, ...$found];
            $ignored = [...$ignored, ...$hidden];
        }

        return new Report($findings, $ignored, count($files));
    }

    private static function read(string $path): string
    {
        $size = filesize($path);
        if (false !== $size && $size > self::MAX_SOURCE_BYTES) {
            throw new ScanException('source_too_large', 'File is larger than ' . self::MAX_SOURCE_BYTES . ' bytes: ' . $path);
        }

        $source = file_get_contents($path);
        if (false === $source) {
            throw new ScanException('unreadable_file', 'Cannot read file: ' . $path);
        }

        return $source;
    }

    /**
     * @param array<string, string> $files
     */
    private static function collect(string $path, string $relative, array &$files, int $depth): void
    {
        if ($depth > self::MAX_DEPTH) {
            return;
        }

        $entries = scandir($path);
        if (false === $entries) {
            throw new ScanException('unreadable_directory', 'Cannot read directory: ' . $path);
        }
        sort($entries);

        foreach ($entries as $name) {
            if ('.' === $name || '..' === $name) {
                continue;
            }

            $full = $path . '/' . $name;
            $name = '' === $relative ? $name : $relative . '/' . $name;
            if (is_link($full)) {
                continue;
            }

            if (is_dir($full)) {
                if (!in_array(basename($full), self::SKIPPED_DIRECTORIES, true)) {
                    self::collect($full, $name, $files, $depth + 1);
                }

                continue;
            }

            if (is_file($full) && 'php' === strtolower(pathinfo($full, PATHINFO_EXTENSION))) {
                if (count($files) >= self::MAX_FILES) {
                    throw new ScanException('too_many_files', 'More than ' . self::MAX_FILES . ' PHP files.');
                }
                $files[$name] = $full;
            }
        }
    }

    /**
     * @return array{list<Finding>, list<Finding>}
     */
    private static function analyze(string $source, string $file): array
    {
        if (strlen($source) > self::MAX_SOURCE_BYTES) {
            throw new ScanException('source_too_large', 'Source is larger than ' . self::MAX_SOURCE_BYTES . ' bytes: ' . $file);
        }

        $parseError = Rule::byId(Rule::PARSE_ERROR);
        if (self::nesting($source) > self::MAX_NESTING) {
            return [[new Finding($parseError->id, $file, 1, 'Nesting is deeper than ' . self::MAX_NESTING . ' levels.')], []];
        }

        try {
            $statements = new ParserFactory()->createForNewestSupportedVersion()->parse($source);
        } catch (Error $error) {
            $line = max(1, $error->getStartLine());

            return [[new Finding($parseError->id, $file, $line, substr($error->getRawMessage(), 0, 200))], []];
        }

        $analyzer = new Analyzer($file);
        $traverser = new NodeTraverser();
        $traverser->addVisitor($analyzer);
        $traverser->traverse($statements ?? []);

        $suppressions = self::suppressions($source);
        $kept = [];
        $ignored = [];
        foreach ($analyzer->findings() as $finding) {
            $reason = $suppressions[$finding->line][$finding->rule] ?? null;
            if (null === $reason) {
                $kept[] = $finding;
            } else {
                $ignored[] = $finding->withReason($reason);
            }
        }

        return [$kept, $ignored];
    }

    /**
     * @return array<int, array<string, string>>
     */
    private static function suppressions(string $source): array
    {
        $map = [];
        foreach (explode("\n", $source) as $index => $line) {
            if (!str_contains($line, 'scan-ignore:')) {
                continue;
            }

            if (1 === preg_match(self::IGNORE_PATTERN, rtrim($line, "\r"), $match)) {
                $map[$index + 1][$match[1]] = substr($match[2], 0, 200);
            }
        }

        return $map;
    }

    private static function nesting(string $source): int
    {
        $depth = 0;
        $max = 0;
        foreach (\PhpToken::tokenize($source) as $token) {
            $char = $token->text;
            if ('(' === $char || '[' === $char || '{' === $char) {
                ++$depth;
                $max = max($max, $depth);
            } elseif (')' === $char || ']' === $char || '}' === $char) {
                --$depth;
            }
        }

        return $max;
    }
}
