<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan\Tests;

use PHPUnit\Framework\TestCase;
use Trysac\WpPluginSecurityScan\Finding;
use Trysac\WpPluginSecurityScan\ScanException;
use Trysac\WpPluginSecurityScan\Scanner;

/**
 * Tests of directory scanning on temporary plugin trees.
 *
 * @internal
 */
final class DirectoryTest extends TestCase
{
    private string $root = '';

    protected function setUp(): void
    {
        $base = tempnam(sys_get_temp_dir(), 'wpss');
        if (false === $base) {
            self::fail('cannot create a temporary directory');
        }
        unlink($base);
        mkdir($base);
        $this->root = $base;
    }

    protected function tearDown(): void
    {
        self::removeTree($this->root);
    }

    public function testSkipsVendorAndNodeModulesAndOrdersFindings(): void
    {
        $vulnerable = '<?php echo $_GET["v"];';
        $this->write('b.php', '<?php echo $_GET["b"];');
        $this->write('a.php', implode("\n", [
            '<?php',
            'echo $_GET["z"];',
            'function f($i) { global $wpdb; $wpdb->query("DELETE FROM t WHERE id = $i"); }',
            'echo $_POST["y"];',
        ]));
        $this->write('sub/c.php', '<?php function (');
        $this->write('vendor/v.php', $vulnerable);
        $this->write('node_modules/n.php', $vulnerable);
        $this->write('sub/vendor/w.php', $vulnerable);
        $this->write('notes.txt', $vulnerable);

        $report = Scanner::scanDirectory($this->root);

        self::assertSame([
            'a.php unescaped-output 2',
            'a.php unprepared-sql 3',
            'a.php unescaped-output 4',
            'b.php unescaped-output 1',
            'sub/c.php parse-error 1',
        ], array_map(static fn(Finding $f): string => $f->file . ' ' . $f->rule . ' ' . $f->line, $report->findings));
        self::assertSame(3, $report->filesScanned);
    }

    public function testJsonIsIdenticalOnTwoRuns(): void
    {
        $this->write('b.php', '<?php echo $_GET["b"]; // scan-ignore: unescaped-output reviewed');
        $this->write('a.php', '<?php echo $_GET["a"];');

        self::assertSame(Scanner::scanDirectory($this->root)->toJson(), Scanner::scanDirectory($this->root)->toJson());
    }

    public function testRejectsAMissingDirectory(): void
    {
        try {
            Scanner::scanDirectory($this->root . '/missing');
            self::fail('expected a ScanException');
        } catch (ScanException $error) {
            self::assertSame('not_a_directory', $error->errorCode());
        }
    }

    public function testRejectsAnOversizedFile(): void
    {
        $this->write('big.php', str_repeat('a', Scanner::MAX_SOURCE_BYTES + 1));

        try {
            Scanner::scanDirectory($this->root);
            self::fail('expected a ScanException');
        } catch (ScanException $error) {
            self::assertSame('source_too_large', $error->errorCode());
        }
    }

    public function testAnEmptyDirectoryGivesAnEmptyReport(): void
    {
        $report = Scanner::scanDirectory($this->root);

        self::assertSame([], $report->findings);
        self::assertSame(0, $report->filesScanned);
    }

    private function write(string $relative, string $content): void
    {
        $path = $this->root . '/' . $relative;
        if (!is_dir(dirname($path))) {
            mkdir(dirname($path), 0o777, true);
        }
        file_put_contents($path, $content);
    }

    private static function removeTree(string $path): void
    {
        if (is_dir($path) && !is_link($path)) {
            $entries = scandir($path);
            foreach (false === $entries ? [] : $entries as $entry) {
                if ('.' !== $entry && '..' !== $entry) {
                    self::removeTree($path . '/' . $entry);
                }
            }
            rmdir($path);
        } elseif (file_exists($path) || is_link($path)) {
            unlink($path);
        }
    }
}
