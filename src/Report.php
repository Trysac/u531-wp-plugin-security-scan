<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

/**
 * The result of a scan: findings and ignored findings ordered by file, line and rule.
 */
final readonly class Report
{
    /**
     * Findings that were not suppressed.
     *
     * @var list<Finding>
     */
    public array $findings;

    /**
     * Findings hidden by a scan-ignore comment with a reason.
     *
     * @var list<Finding>
     */
    public array $ignored;

    /**
     * Number of files that were scanned.
     */
    public int $filesScanned;

    /**
     * Creates a report and orders both lists.
     *
     * @param list<Finding> $findings the reported findings in any order
     * @param list<Finding> $ignored the suppressed findings in any order
     */
    public function __construct(array $findings, array $ignored, int $filesScanned)
    {
        $this->findings = self::sorted($findings);
        $this->ignored = self::sorted($ignored);
        $this->filesScanned = $filesScanned;
    }

    /**
     * Renders the report as plain text, one finding per line.
     */
    public function toText(): string
    {
        $lines = [];
        foreach ($this->findings as $finding) {
            $lines[] = sprintf('%s:%d: [%s] %s', $finding->file, $finding->line, $finding->rule, $finding->message);
        }
        foreach ($this->ignored as $finding) {
            $lines[] = sprintf('ignored %s:%d: [%s] %s', $finding->file, $finding->line, $finding->rule, $finding->reason ?? '');
        }
        $lines[] = sprintf(
            '%d finding(s), %d ignored, %d file(s) scanned.',
            count($this->findings),
            count($this->ignored),
            $this->filesScanned,
        );

        return implode("\n", $lines) . "\n";
    }

    /**
     * Renders the report as JSON; the same report always gives the same bytes.
     */
    public function toJson(): string
    {
        return json_encode([
            'files_scanned' => $this->filesScanned,
            'findings' => array_map(static fn(Finding $finding): array => $finding->toArray(), $this->findings),
            'ignored' => array_map(static fn(Finding $finding): array => $finding->toArray(), $this->ignored),
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    }

    /**
     * @param list<Finding> $findings
     *
     * @return list<Finding>
     */
    private static function sorted(array $findings): array
    {
        usort($findings, static fn(Finding $a, Finding $b): int => self::compare($a, $b));

        return $findings;
    }

    private static function compare(Finding $a, Finding $b): int
    {
        $order = strcmp($a->file, $b->file);
        if (0 !== $order) {
            return $order;
        }

        $order = $a->line <=> $b->line;
        if (0 !== $order) {
            return $order;
        }

        return strcmp($a->rule, $b->rule);
    }
}
