<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Trysac\WpPluginSecurityScan\Scanner;

/**
 * Property tests: a simple oracle for escaped echoes, and determinism on generated programs.
 *
 * @internal
 */
final class TextPropertiesTest extends TestCase
{
    /**
     * @return array<string, array{string, bool}>
     */
    public static function echoes(): array
    {
        $sources = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER'];
        $inner = [
            '%s' => false,
            'esc_html(%s)' => true,
            'esc_attr(%s)' => true,
            'absint(%s)' => true,
            '(int) %s' => true,
            'esc_url(%s)' => true,
        ];
        $outer = [
            '%s' => false,
            '"x" . %s' => false,
            '%s . "x"' => false,
            'strtoupper(%s)' => false,
            'esc_html(%s)' => true,
        ];

        $cases = [];
        foreach ($sources as $source) {
            foreach ($inner as $innerFormat => $innerSafe) {
                foreach ($outer as $outerFormat => $outerSafe) {
                    $expression = sprintf($outerFormat, sprintf($innerFormat, $source . '["k"]'));
                    $cases[$expression] = ['<?php echo ' . $expression . ';', !$innerSafe && !$outerSafe];
                }
            }
        }

        return $cases;
    }

    /**
     * @return array<string, array{string}>
     */
    public static function programs(): array
    {
        $fragments = [
            'echo $_GET["a"];',
            'function f() { $v = $_POST["x"]; echo $v; }',
            'add_action("admin_post_s", "s");',
            'function s() { update_option("o", $_POST["o"]); }',
            'function g($i) { global $wpdb; $wpdb->query("DELETE FROM t WHERE id = $i"); }',
            'echo esc_html($_GET["q"]);',
            'function (',
            'echo $_COOKIE["c"]; // scan-ignore: unescaped-output because',
        ];

        mt_srand(7);
        $programs = [];
        for ($i = 0; $i < 30; ++$i) {
            $parts = [];
            $count = mt_rand(1, 6);
            for ($j = 0; $j < $count; ++$j) {
                $parts[] = $fragments[mt_rand(0, count($fragments) - 1)];
            }
            $programs['program ' . $i] = ["<?php\n" . implode("\n", $parts)];
        }

        return $programs;
    }

    #[DataProvider('echoes')]
    public function testAnEchoIsReportedExactlyWhenNothingEscapesIt(string $code, bool $flagged): void
    {
        $report = Scanner::scanSource($code, 'p.php');

        self::assertCount($flagged ? 1 : 0, $report->findings);
    }

    #[DataProvider('programs')]
    public function testScansAreDeterministicAndOrdered(string $code): void
    {
        $first = Scanner::scanSource($code, 'p.php');
        $second = Scanner::scanSource($code, 'p.php');

        self::assertSame($first->toJson(), $second->toJson());

        $previous = null;
        foreach ($first->findings as $finding) {
            self::assertGreaterThanOrEqual(1, $finding->line);
            if (null !== $previous) {
                self::assertLessThanOrEqual(
                    0,
                    [$previous->file, $previous->line, $previous->rule] <=> [$finding->file, $finding->line, $finding->rule],
                );
            }
            $previous = $finding;
        }
    }
}
