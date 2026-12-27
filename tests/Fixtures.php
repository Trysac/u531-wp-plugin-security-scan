<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

/**
 * Loads the vulnerable and safe plugin snippets from tests/fixtures/snippets.txt.
 *
 * @internal
 */
final class Fixtures
{
    /**
     * Returns every snippet with its kind, rule, name and code.
     *
     * @return list<array{kind: string, rule: string, name: string, code: string}>
     */
    public static function cases(): array
    {
        $text = file_get_contents(__DIR__ . '/fixtures/snippets.txt');
        if (false === $text) {
            throw new \RuntimeException('snippets.txt is missing');
        }

        $cases = [];
        foreach (explode("\n=== ", "\n" . $text) as $block) {
            if ('' === trim($block)) {
                continue;
            }

            $parts = explode("\n", $block, 2);
            $header = explode(' ', trim($parts[0]));
            $cases[] = [
                'kind' => $header[0],
                'rule' => $header[1] ?? '',
                'name' => $header[2] ?? '',
                'code' => trim($parts[1] ?? ''),
            ];
        }

        return $cases;
    }
}
