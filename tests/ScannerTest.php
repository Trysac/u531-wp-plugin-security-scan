<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Trysac\WpPluginSecurityScan\Finding;
use Trysac\WpPluginSecurityScan\Rule;
use Trysac\WpPluginSecurityScan\ScanException;
use Trysac\WpPluginSecurityScan\Scanner;

/**
 * Tests of the three rules, suppression comments and parse errors.
 *
 * @internal
 */
final class ScannerTest extends TestCase
{
    /**
     * @return array<string, array{string}>
     */
    public static function flaggedOutputs(): array
    {
        return [
            'concat assign' => ['<?php $a = $_GET["a"]; $b = "x"; $b .= $a; echo $b;'],
            'coalesce' => ['<?php echo $_GET["a"] ?? "d";'],
            'ternary branch' => ['<?php echo isset($x) ? $_GET["a"] : "n";'],
            'short ternary condition' => ['<?php echo $_GET["a"] ?: "n";'],
            'short ternary else' => ['<?php echo $a ?: $_GET["a"];'],
            'function argument' => ['<?php echo strtoupper($_GET["a"]);'],
            'dynamic function' => ['<?php echo $fn($_GET["a"]);'],
            'string cast' => ['<?php echo (string) $_GET["a"];'],
            'whole superglobal' => ['<?php echo $_GET;'],
            'assignment value' => ['<?php echo $x = $_GET["a"];'],
            'second expression' => ['<?php echo "a", $_GET["a"];'],
            'short echo tag' => ['<?= $_GET["a"] ?>'],
            'closure' => ['<?php $f = function () { echo $_GET["a"]; };'],
            'interpolated element' => ['<?php echo "x {$_GET["a"]} y";'],
            'interpolated variable' => ['<?php $v = $_GET["a"]; echo "{$v}";'],
            'print' => ['<?php print $_POST["a"];'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function cleanOutputs(): array
    {
        return [
            'arithmetic' => ['<?php echo $a + 1;'],
            'overwritten' => ['<?php $v = $_GET["a"]; $v = "safe"; echo $v;'],
            'kses' => ['<?php echo wp_kses_post($_POST["c"]);'],
            'numeric casts' => ['<?php echo (float) $_GET["f"], (bool) $_GET["b"];'],
            'condition only' => ['<?php echo $_GET["a"] ? "y" : "n";'],
            'no leak between functions' => ['<?php function a() { $v = $_GET["a"]; } function b() { echo $v; }'],
            'translation and option' => ['<?php echo esc_html__("x") . get_option("y");'],
            'property' => ['<?php echo $obj->name;'],
            'plain variable' => ['<?php echo "plain $name";'],
            'escaped variable' => ['<?php $v = $_GET["a"]; echo esc_html($v);'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function flaggedQueries(): array
    {
        return [
            'interpolated' => ['<?php $wpdb->query("DELETE FROM t WHERE id = $id");'],
            'this wpdb' => ['<?php $this->wpdb->query("DELETE FROM t WHERE id = $id");'],
            'superglobal' => ['<?php $wpdb->query("SELECT " . $_GET["x"]);'],
            'array element' => ['<?php $wpdb->get_results("SELECT " . $row["id"]);'],
            'implode' => ['<?php $wpdb->query(implode(",", $ids));'],
            'ternary' => ['<?php $wpdb->query($a ? "x $id" : "y");'],
            'short ternary' => ['<?php $wpdb->query($a ?: "x $id");'],
            'property' => ['<?php $wpdb->query("x $this->table");'],
            'dynamic variable' => ['<?php $wpdb->query("x {$$n}");'],
            'string cast' => ['<?php $wpdb->query((string) $_GET["x"]);'],
            'appended' => ['<?php $q = "SELECT "; $q .= $_GET["x"]; $wpdb->query($q);'],
            'assignment' => ['<?php $wpdb->query($q = "x $id");'],
            'coalesce' => ['<?php $wpdb->query("x " . ($a ?? $id));'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function cleanQueries(): array
    {
        return [
            'prepare' => ['<?php $wpdb->query($wpdb->prepare("DELETE FROM t WHERE id = %d", $id));'],
            'prefix' => ['<?php $wpdb->query("DELETE FROM $wpdb->prefix WHERE x = 1");'],
            'posts' => ['<?php $wpdb->query("DELETE FROM $wpdb->posts WHERE x = 1");'],
            'cast' => ['<?php $wpdb->query("x " . (int) $id);'],
            'absint' => ['<?php $wpdb->query("x " . absint($id));'],
            'bare variable' => ['<?php $wpdb->query($sql);'],
            'esc_sql' => ['<?php $wpdb->query("x " . esc_sql($v));'],
            'constants' => ['<?php $wpdb->query("x " . PHP_EOL . self::TABLE);'],
            'property' => ['<?php $wpdb->query($this->table);'],
            'other object' => ['<?php $db->query("x $id");'],
            'no arguments' => ['<?php $wpdb->query();'],
            'dynamic method' => ['<?php $wpdb->$method("x $id");'],
            'other method' => ['<?php $wpdb->insert("t", $data);'],
            'prepare itself' => ['<?php $wpdb->prepare("x $id");'],
            'method result' => ['<?php $wpdb->query($this->build($_GET["x"]));'],
            'cast at top' => ['<?php $wpdb->query((int) $id);'],
            'prepared variable' => ['<?php $q = $wpdb->prepare("x %d", $id); $wpdb->get_var($q);'],
            'plain string' => ['<?php $wpdb->query("SELECT 1");'],
            'number variable' => ['<?php $n = 5; $wpdb->query("x $n");'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function superglobals(): array
    {
        return [
            '_GET' => ['$_GET'],
            '_POST' => ['$_POST'],
            '_REQUEST' => ['$_REQUEST'],
            '_COOKIE' => ['$_COOKIE'],
            '_SERVER' => ['$_SERVER'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function queryMethods(): array
    {
        return [
            'query' => ['query'],
            'get_results' => ['get_results'],
            'get_row' => ['get_row'],
            'get_var' => ['get_var'],
            'get_col' => ['get_col'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function handlerHooks(): array
    {
        return [
            'admin_post_save' => ['admin_post_save'],
            'wp_ajax_save' => ['wp_ajax_save'],
            'admin_post_nopriv_save' => ['admin_post_nopriv_save'],
            'wp_ajax_nopriv_save' => ['wp_ajax_nopriv_save'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function nonceGuards(): array
    {
        return [
            'check_admin_referer' => ['check_admin_referer'],
            'check_ajax_referer' => ['check_ajax_referer'],
            'wp_verify_nonce' => ['wp_verify_nonce'],
        ];
    }

    public function testUnescapedGetIsReported(): void
    {
        $report = Scanner::scanSource('<?php echo $_GET["q"];', 'a.php');

        self::assertCount(1, $report->findings);
        self::assertSame('unescaped-output', $report->findings[0]->rule);
        self::assertSame('a.php', $report->findings[0]->file);
        self::assertSame(1, $report->findings[0]->line);
    }

    public function testEscapedAndLiteralOutputsGiveNoFindings(): void
    {
        $escaped = <<<'PHP'
            <?php echo esc_html($_GET['q']);
            PHP;
        $attribute = <<<'PHP'
            <?php echo esc_attr($x);
            PHP;
        $cast = <<<'PHP'
            <?php echo (int) $_GET['n'];
            PHP;
        $literal = <<<'PHP'
            <?php echo 'text';
            PHP;

        foreach ([$escaped, $attribute, $cast, $literal] as $code) {
            self::assertSame([], Scanner::scanSource($code, 'a.php')->findings);
        }
    }

    #[DataProvider('superglobals')]
    public function testVariableAssignedFromARequestSourceIsReportedAtTheEcho(string $global): void
    {
        $code = implode("\n", ['<?php', 'function f() {', '    $v = ' . $global . '["a"];', '    echo $v;', '}']);
        $report = Scanner::scanSource($code, 'a.php');

        self::assertCount(1, $report->findings);
        self::assertArrayHasKey(0, $report->findings);
        self::assertSame(Rule::UNESCAPED_OUTPUT, $report->findings[0]->rule);
        self::assertSame(4, $report->findings[0]->line);
    }

    #[DataProvider('flaggedOutputs')]
    public function testFlagsTaintedOutput(string $code): void
    {
        self::assertSame([Rule::UNESCAPED_OUTPUT], self::rules($code));
    }

    #[DataProvider('cleanOutputs')]
    public function testAcceptsSafeOutput(string $code): void
    {
        self::assertSame([], self::rules($code));
    }

    public function testUnpreparedQueryIsReportedAndPreparedOneIsNot(): void
    {
        $unsafe = Scanner::scanSource('<?php $wpdb->query("DELETE FROM t WHERE id = $id");', 'a.php');
        self::assertSame(['unprepared-sql'], array_map(static fn(Finding $f): string => $f->rule, $unsafe->findings));

        $prepared = <<<'PHP'
            <?php $wpdb->query($wpdb->prepare('DELETE FROM t WHERE id = %d', $id));
            PHP;
        self::assertSame([], Scanner::scanSource($prepared, 'a.php')->findings);
    }

    #[DataProvider('queryMethods')]
    public function testEveryCoveredQueryMethodIsChecked(string $method): void
    {
        self::assertSame([Rule::UNPREPARED_SQL], self::rules('<?php $wpdb->' . $method . '("SELECT 1 FROM t WHERE id = $id");'));
    }

    public function testPrefixAndPostsTablesGiveNoFindings(): void
    {
        self::assertSame([], self::rules('<?php $wpdb->query("SELECT * FROM $wpdb->prefix");'));
        self::assertSame([], self::rules('<?php $wpdb->query("SELECT * FROM $wpdb->posts");'));
    }

    #[DataProvider('flaggedQueries')]
    public function testFlagsStringBuiltQueries(string $code): void
    {
        self::assertSame([Rule::UNPREPARED_SQL], self::rules($code));
    }

    #[DataProvider('cleanQueries')]
    public function testAcceptsSafeQueries(string $code): void
    {
        self::assertSame([], self::rules($code));
    }

    #[DataProvider('handlerHooks')]
    public function testHandlerWithoutNonceIsReportedAtTheFunctionLine(string $hook): void
    {
        $report = Scanner::scanSource(self::handler($hook, ''), 'a.php');

        self::assertCount(1, $report->findings);
        self::assertSame(Rule::MISSING_NONCE, $report->findings[0]->rule);
        self::assertSame(3, $report->findings[0]->line);
    }

    #[DataProvider('nonceGuards')]
    public function testNonceChecksSatisfyTheRule(string $guard): void
    {
        self::assertSame([], self::rules(self::handler('admin_post_save', '    ' . $guard . '("save");')));
    }

    public function testOtherHooksAreNotHandlers(): void
    {
        self::assertSame([], self::rules(self::handler('init', '')));
    }

    public function testMethodClosureAndStaticStringHandlers(): void
    {
        $method = implode("\n", [
            '<?php',
            'class P {',
            '    function __construct() { add_action("admin_post_x", [$this, "save"]); }',
            '    function save() { $a = $_POST["a"]; }',
            '}',
        ]);
        $report = Scanner::scanSource($method, 'p.php');
        self::assertSame([Rule::MISSING_NONCE], array_map(static fn(Finding $f): string => $f->rule, $report->findings));
        self::assertArrayHasKey(0, $report->findings);
        self::assertSame(4, $report->findings[0]->line);

        $closure = "<?php\nadd_action(\"admin_post_x\", function () { \$a = \$_POST[\"a\"]; });";
        $closureReport = Scanner::scanSource($closure, 'c.php');
        self::assertCount(1, $closureReport->findings);
        self::assertArrayHasKey(0, $closureReport->findings);
        self::assertSame(2, $closureReport->findings[0]->line);

        $static = '<?php add_action("wp_ajax_nopriv_x", "P::save"); class P { static function save() { $a = $_REQUEST["a"]; } }';
        self::assertSame([Rule::MISSING_NONCE], self::rules($static));
    }

    public function testCallbacksThatCannotBeResolvedAreIgnored(): void
    {
        self::assertSame([], self::rules('<?php add_action("admin_post_x", [$a, $b, $c]); add_action("admin_post_y"); add_action("admin_post_z", $callback);'));
    }

    public function testIgnoreCommentWithReasonHidesTheFinding(): void
    {
        $report = Scanner::scanSource('<?php echo $_GET["q"]; // scan-ignore: unescaped-output reason', 'a.php');

        self::assertSame([], $report->findings);
        self::assertCount(1, $report->ignored);
        self::assertSame(Rule::UNESCAPED_OUTPUT, $report->ignored[0]->rule);
        self::assertSame('reason', $report->ignored[0]->reason);
    }

    public function testIgnoreCommentWithoutReasonDoesNotHide(): void
    {
        $report = Scanner::scanSource('<?php echo $_GET["q"]; // scan-ignore: unescaped-output', 'a.php');

        self::assertCount(1, $report->findings);
        self::assertSame([], $report->ignored);
    }

    public function testIgnoreCommentForAnotherRuleOrLineDoesNotHide(): void
    {
        $other = Scanner::scanSource('<?php echo $_GET["q"]; // scan-ignore: unprepared-sql reason', 'a.php');
        self::assertCount(1, $other->findings);

        $otherLine = Scanner::scanSource("<?php\n// scan-ignore: unescaped-output reason\necho \$_GET[\"q\"];", 'a.php');
        self::assertCount(1, $otherLine->findings);
    }

    public function testHashAndBlockCommentsWork(): void
    {
        $hash = Scanner::scanSource('<?php echo $_GET["q"]; # scan-ignore: unescaped-output trusted', 'a.php');
        self::assertSame([], $hash->findings);
        self::assertArrayHasKey(0, $hash->ignored);
        self::assertSame('trusted', $hash->ignored[0]->reason);

        $block = Scanner::scanSource('<?php echo $_GET["q"]; /* scan-ignore: unescaped-output because */', 'a.php');
        self::assertSame([], $block->findings);
        self::assertArrayHasKey(0, $block->ignored);
        self::assertSame('because', $block->ignored[0]->reason);
    }

    public function testSyntaxErrorGivesAParseErrorFinding(): void
    {
        $report = Scanner::scanSource("<?php\n\$a = ;\n", 'broken.php');

        self::assertCount(1, $report->findings);
        self::assertSame(Rule::PARSE_ERROR, $report->findings[0]->rule);
        self::assertSame('broken.php', $report->findings[0]->file);
        self::assertSame(2, $report->findings[0]->line);
    }

    public function testDeepNestingIsRejectedAsAParseError(): void
    {
        $report = Scanner::scanSource('<?php ' . str_repeat('(', Scanner::MAX_NESTING + 1), 'deep.php');

        self::assertSame([Rule::PARSE_ERROR], array_map(static fn(Finding $f): string => $f->rule, $report->findings));
    }

    public function testBracketsInCommentsDoNotCountAsNesting(): void
    {
        $code = '<?php /* ' . str_repeat('(', 600) . ' */ echo $_GET["a"];';

        self::assertSame([Rule::UNESCAPED_OUTPUT], self::rules($code));
    }

    public function testOversizedSourceIsRefused(): void
    {
        try {
            Scanner::scanSource(str_repeat('a', Scanner::MAX_SOURCE_BYTES + 1), 'big.php');
            self::fail('expected a ScanException');
        } catch (ScanException $error) {
            self::assertSame('source_too_large', $error->errorCode());
        }
    }

    public function testSourceWithoutPhpGivesNoFindings(): void
    {
        self::assertSame([], self::rules('plain text'));
        self::assertSame([], self::rules(''));
    }

    /**
     * @return list<string>
     */
    private static function rules(string $code): array
    {
        return array_map(static fn(Finding $f): string => $f->rule, Scanner::scanSource($code, 'x.php')->findings);
    }

    private static function handler(string $hook, string $guard): string
    {
        return implode("\n", [
            '<?php',
            "add_action('" . $hook . "', 'save');",
            'function save() {',
            $guard,
            '    update_option("x", $_POST["x"]);',
            '}',
        ]);
    }
}
