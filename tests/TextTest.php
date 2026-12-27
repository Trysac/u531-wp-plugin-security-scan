<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

use PHPUnit\Framework\TestCase;
use Trysac\WpPluginSecurityScan\Finding;
use Trysac\WpPluginSecurityScan\Report;
use Trysac\WpPluginSecurityScan\Rule;
use Trysac\WpPluginSecurityScan\Scanner;

/**
 * Tests of the text rendering of a report.
 *
 * @internal
 */
final class TextTest extends TestCase
{
    public function testEmptyReportOnlyHasTheSummary(): void
    {
        $report = new Report([], [], 3);

        self::assertSame("0 finding(s), 0 ignored, 3 file(s) scanned.\n", $report->toText());
    }

    public function testFindingsAndIgnoredAreListed(): void
    {
        $report = new Report(
            [new Finding(Rule::MISSING_NONCE, 'a.php', 7, 'm')],
            [new Finding(Rule::UNESCAPED_OUTPUT, 'a.php', 2, 'n')->withReason('reviewed')],
            1,
        );

        self::assertSame(
            "a.php:7: [missing-nonce] m\nignored a.php:2: [unescaped-output] reviewed\n1 finding(s), 1 ignored, 1 file(s) scanned.\n",
            $report->toText(),
        );
    }

    public function testScanOutputNamesFileLineAndRule(): void
    {
        $text = Scanner::scanSource('<?php echo $_GET["q"];', 'a.php')->toText();

        self::assertStringStartsWith('a.php:1: [unescaped-output] ', $text);
    }
}
