<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

/**
 * Mutable state of one function body while it is analysed; internal to Analyzer.
 *
 * @internal
 */
final class Scope
{
    /**
     * Lower-cased name of the function or method, null for closures and the file scope.
     */
    public ?string $name;

    /**
     * First line of the function.
     */
    public int $line;

    /**
     * Object id of the syntax node.
     */
    public int $nodeId;

    /**
     * Whether the body reads POST or REQUEST data.
     */
    public bool $readsPost = false;

    /**
     * Whether the body calls a nonce check function.
     */
    public bool $hasNonce = false;

    /**
     * Whether each assigned variable holds request data.
     *
     * @var array<string, bool>
     */
    public array $tainted = [];

    /**
     * Whether each assigned variable holds an unsafe SQL fragment.
     *
     * @var array<string, bool>
     */
    public array $sql = [];

    /**
     * Creates the scope.
     */
    public function __construct(?string $name, int $line, int $nodeId)
    {
        $this->name = $name;
        $this->line = $line;
        $this->nodeId = $nodeId;
    }
}
