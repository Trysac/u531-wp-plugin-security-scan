<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

/**
 * One problem found in one file at one line.
 */
final readonly class Finding
{
    /**
     * The id of the rule that produced the finding.
     */
    public string $rule;

    /**
     * The file name as given to the scanner.
     */
    public string $file;

    /**
     * The line of the problem, starting at 1.
     */
    public int $line;

    /**
     * The explanation of the problem.
     */
    public string $message;

    /**
     * The reason given in a scan-ignore comment, null for reported findings.
     */
    public ?string $reason;

    /**
     * Creates a finding.
     */
    public function __construct(string $rule, string $file, int $line, string $message, ?string $reason = null)
    {
        $this->rule = $rule;
        $this->file = $file;
        $this->line = $line;
        $this->message = $message;
        $this->reason = $reason;
    }

    /**
     * Returns a copy that carries the reason of a scan-ignore comment.
     */
    public function withReason(string $reason): self
    {
        return new self($this->rule, $this->file, $this->line, $this->message, $reason);
    }

    /**
     * Returns the finding as a plain array with a fixed key order.
     *
     * @return array<string, int|string>
     */
    public function toArray(): array
    {
        $data = [
            'rule' => $this->rule,
            'file' => $this->file,
            'line' => $this->line,
            'message' => $this->message,
        ];
        if (null !== $this->reason) {
            $data['reason'] = $this->reason;
        }

        return $data;
    }
}
