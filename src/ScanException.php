<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

/**
 * The single error type of the library; errorCode() gives a stable machine-readable code.
 */
final class ScanException extends \RuntimeException
{
    private readonly string $errorCode;

    /**
     * Creates the error; the message is cut to 200 characters.
     *
     * @param string $errorCode stable machine-readable code such as source_too_large
     */
    public function __construct(string $errorCode, string $message, ?\Throwable $previous = null)
    {
        parent::__construct(substr($message, 0, 200), 0, $previous);
        $this->errorCode = $errorCode;
    }

    /**
     * Returns the stable machine-readable error code.
     */
    public function errorCode(): string
    {
        return $this->errorCode;
    }
}
