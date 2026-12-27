<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

/**
 * A detection rule with its stable id and a one-sentence description.
 */
final readonly class Rule
{
    /**
     * Id of the rule for output that is printed without escaping.
     */
    public const UNESCAPED_OUTPUT = 'unescaped-output';

    /**
     * Id of the rule for SQL built by joining strings.
     */
    public const UNPREPARED_SQL = 'unprepared-sql';

    /**
     * Id of the rule for form handlers without a nonce check.
     */
    public const MISSING_NONCE = 'missing-nonce';

    /**
     * Id of the rule for files that cannot be parsed.
     */
    public const PARSE_ERROR = 'parse-error';

    /**
     * The stable rule id.
     */
    public string $id;

    /**
     * One sentence that explains the problem.
     */
    public string $description;

    private function __construct(string $id, string $description)
    {
        $this->id = $id;
        $this->description = $description;
    }

    /**
     * Returns every rule of the library.
     *
     * @return list<Rule>
     */
    public static function all(): array
    {
        return [
            new self(self::UNESCAPED_OUTPUT, 'Request data reaches output without escaping.'),
            new self(self::UNPREPARED_SQL, 'A $wpdb query is built from strings instead of $wpdb->prepare().'),
            new self(self::MISSING_NONCE, 'A form or AJAX handler reads POST data without a nonce check.'),
            new self(self::PARSE_ERROR, 'The file could not be parsed.'),
        ];
    }

    /**
     * Looks a rule up by id.
     *
     * @throws ScanException when the id is unknown
     */
    public static function byId(string $id): self
    {
        foreach (self::all() as $rule) {
            if ($rule->id === $id) {
                return $rule;
            }
        }

        throw new ScanException('unknown_rule', 'Unknown rule: ' . $id);
    }
}
