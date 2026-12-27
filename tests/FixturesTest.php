<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

use PHPUnit\Framework\Attributes\TestDox;
use PHPUnit\Framework\TestCase;
use Trysac\WpPluginSecurityScan\Finding;
use Trysac\WpPluginSecurityScan\Rule;
use Trysac\WpPluginSecurityScan\Scanner;

/**
 * Measures detection on the fixture snippets and compares it with the README table.
 *
 * @internal
 */
final class FixturesTest extends TestCase
{
    #[TestDox('the measured table matches the fixtures')]
    public function testTheMeasuredTableMatchesTheFixtures(): void
    {
        $names = [Rule::UNESCAPED_OUTPUT, Rule::UNPREPARED_SQL, Rule::MISSING_NONCE];
        /** @var array<string, array{vulnerable: int, detected: int, missed: int, safe: int, false: int}> $stats */
        $stats = [];
        foreach ($names as $name) {
            $stats[$name] = ['vulnerable' => 0, 'detected' => 0, 'missed' => 0, 'safe' => 0, 'false' => 0];
        }

        foreach (Fixtures::cases() as $case) {
            if (!isset($stats[$case['rule']])) {
                self::fail('unknown rule in fixtures: ' . $case['rule']);
            }

            $report = Scanner::scanSource($case['code'], $case['name'] . '.php');
            $rules = array_map(static fn(Finding $f): string => $f->rule, $report->findings);
            if ('vulnerable' === $case['kind']) {
                ++$stats[$case['rule']]['vulnerable'];
                if (in_array($case['rule'], $rules, true)) {
                    ++$stats[$case['rule']]['detected'];
                } else {
                    ++$stats[$case['rule']]['missed'];
                }
            } else {
                ++$stats[$case['rule']]['safe'];
                if ([] !== $report->findings) {
                    ++$stats[$case['rule']]['false'];
                }
            }
        }

        $readme = file_get_contents(dirname(__DIR__) . '/README.md');
        self::assertIsString($readme);

        $total = ['vulnerable' => 0, 'detected' => 0, 'missed' => 0, 'safe' => 0, 'false' => 0];
        foreach ($stats as $name => $row) {
            self::assertStringContainsString(self::row($name, $row), $readme);
            foreach ($row as $key => $value) {
                $total[$key] += $value;
            }
        }
        self::assertStringContainsString(self::row('**Total**', $total), $readme);

        self::assertGreaterThanOrEqual(12, $total['vulnerable']);
        self::assertGreaterThanOrEqual(12, $total['safe']);
        self::assertSame(0, $total['false']);
        self::assertSame($total['vulnerable'], $total['detected'] + $total['missed']);
    }

    /**
     * @param array{vulnerable: int, detected: int, missed: int, safe: int, false: int} $row
     */
    private static function row(string $name, array $row): string
    {
        return sprintf(
            '| %s | %d | %d | %d | %d | %d |',
            $name,
            $row['vulnerable'],
            $row['detected'],
            $row['missed'],
            $row['safe'],
            $row['false'],
        );
    }
}
