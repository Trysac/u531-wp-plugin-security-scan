<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

use PHPUnit\Framework\TestCase;
use Trysac\WpPluginSecurityScan\Finding;
use Trysac\WpPluginSecurityScan\Report;
use Trysac\WpPluginSecurityScan\Rule;
use Trysac\WpPluginSecurityScan\ScanException;

/**
 * Tests of Rule, Finding, Report and ScanException.
 *
 * @internal
 */
final class ReportTest extends TestCase
{
    public function testRuleCatalogue(): void
    {
        $ids = array_map(static fn(Rule $rule): string => $rule->id, Rule::all());

        self::assertSame(['unescaped-output', 'unprepared-sql', 'missing-nonce', 'parse-error'], $ids);
        self::assertSame(Rule::MISSING_NONCE, Rule::byId('missing-nonce')->id);
        self::assertNotSame('', Rule::byId('parse-error')->description);
    }

    public function testUnknownRuleHasAStableCode(): void
    {
        try {
            Rule::byId('nope');
            self::fail('expected a ScanException');
        } catch (ScanException $error) {
            self::assertSame('unknown_rule', $error->errorCode());
            self::assertSame('Unknown rule: nope', $error->getMessage());
        }
    }

    public function testExceptionCutsTheMessageAndKeepsTheCause(): void
    {
        $cause = new \RuntimeException('cause');
        $error = new ScanException('code_x', str_repeat('m', 500), $cause);

        self::assertSame(200, strlen($error->getMessage()));
        self::assertSame('code_x', $error->errorCode());
        self::assertSame($cause, $error->getPrevious());
    }

    public function testFindingToArray(): void
    {
        $finding = new Finding('r', 'f.php', 3, 'm');

        self::assertSame(['rule' => 'r', 'file' => 'f.php', 'line' => 3, 'message' => 'm'], $finding->toArray());
        self::assertSame('why', $finding->withReason('why')->reason);
        self::assertSame(
            ['rule' => 'r', 'file' => 'f.php', 'line' => 3, 'message' => 'm', 'reason' => 'why'],
            $finding->withReason('why')->toArray(),
        );
    }

    public function testReportOrdersByFileLineAndRule(): void
    {
        $report = new Report([
            new Finding('b-rule', 'b.php', 1, 'm'),
            new Finding('b-rule', 'a.php', 5, 'm'),
            new Finding('z-rule', 'a.php', 2, 'm'),
            new Finding('b-rule', 'a.php', 2, 'm'),
        ], [], 2);

        self::assertSame(
            ['a.php:2:b-rule', 'a.php:2:z-rule', 'a.php:5:b-rule', 'b.php:1:b-rule'],
            array_map(static fn(Finding $f): string => $f->file . ':' . $f->line . ':' . $f->rule, $report->findings),
        );
    }

    public function testToJsonShape(): void
    {
        $report = new Report(
            [new Finding('r', 'a.php', 1, 'm')],
            [new Finding('s', 'a.php', 2, 'n')->withReason('ok')],
            4,
        );

        $decoded = json_decode($report->toJson(), true, 512, JSON_THROW_ON_ERROR);

        self::assertSame([
            'files_scanned' => 4,
            'findings' => [['rule' => 'r', 'file' => 'a.php', 'line' => 1, 'message' => 'm']],
            'ignored' => [['rule' => 's', 'file' => 'a.php', 'line' => 2, 'message' => 'n', 'reason' => 'ok']],
        ], $decoded);
        self::assertSame($report->toJson(), $report->toJson());
    }
}
