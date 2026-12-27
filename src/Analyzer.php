<?php

declare(strict_types=1);

namespace Trysac\WpPluginSecurityScan;

use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\Expr;
use PhpParser\Node\FunctionLike;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use PhpParser\NodeVisitorAbstract;

/**
 * Walks one syntax tree and collects findings; internal to Scanner.
 *
 * @internal
 */
final class Analyzer extends NodeVisitorAbstract
{
    private const SUPERGLOBALS = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_SERVER'];
    private const ESCAPERS = [
        'esc_html', 'esc_attr', 'esc_url', 'esc_url_raw', 'esc_js', 'esc_textarea', 'esc_html__', 'esc_attr__',
        'wp_kses', 'wp_kses_post', 'wp_kses_data', 'absint', 'intval', 'floatval', 'htmlspecialchars',
        'htmlentities', 'wp_json_encode', 'number_format', 'count', 'strlen',
    ];
    private const SQL_SAFE = ['absint', 'intval', 'floatval', 'esc_sql'];
    private const SQL_METHODS = ['query', 'get_results', 'get_row', 'get_var', 'get_col'];
    private const NONCE_FUNCTIONS = ['check_admin_referer', 'check_ajax_referer', 'wp_verify_nonce'];
    private const HOOK_PREFIXES = ['admin_post_', 'wp_ajax_'];

    private Scope $current;

    /** @var list<Scope> */
    private array $parents = [];

    /** @var list<Scope> */
    private array $finished = [];

    /** @var list<Finding> */
    private array $findings = [];

    /** @var array<string, true> */
    private array $handlerNames = [];

    /** @var array<int, true> */
    private array $handlerClosures = [];

    /**
     * Creates an analyzer for the file with the given name.
     */
    public function __construct(private readonly string $file)
    {
        $this->current = new Scope(null, 1, 0);
    }

    /**
     * Opens a scope for functions and records what each node tells.
     */
    public function enterNode(Node $node): null
    {
        if ($node instanceof FunctionLike) {
            $this->push($node);
        }

        if ($node instanceof Expr\Variable && ('_POST' === $node->name || '_REQUEST' === $node->name)) {
            $this->current->readsPost = true;
        } elseif ($node instanceof Stmt\Echo_) {
            $this->checkOutput($node->exprs, $node->getStartLine());
        } elseif ($node instanceof Expr\Print_) {
            $this->checkOutput([$node->expr], $node->getStartLine());
        } elseif ($node instanceof Expr\Assign || $node instanceof Expr\AssignOp\Concat) {
            $this->track($node);
        } elseif ($node instanceof Expr\FuncCall) {
            $this->onFunctionCall($node);
        } elseif ($node instanceof Expr\MethodCall) {
            $this->onMethodCall($node);
        }

        return null;
    }

    /**
     * Closes the scope of a function.
     */
    public function leaveNode(Node $node): null
    {
        if ($node instanceof FunctionLike) {
            $this->finished[] = $this->current;
            $parent = array_pop($this->parents);
            if (null !== $parent) {
                $this->current = $parent;
            }
        }

        return null;
    }

    /**
     * Returns the findings once the traversal is over, including missing nonce checks.
     *
     * @return list<Finding>
     */
    public function findings(): array
    {
        $out = $this->findings;
        foreach ($this->finished as $scope) {
            $handler = (null !== $scope->name && isset($this->handlerNames[$scope->name]))
                || isset($this->handlerClosures[$scope->nodeId]);
            if ($handler && $scope->readsPost && !$scope->hasNonce) {
                $out[] = new Finding(
                    Rule::MISSING_NONCE,
                    $this->file,
                    $scope->line,
                    Rule::byId(Rule::MISSING_NONCE)->description,
                );
            }
        }

        return $out;
    }

    private function push(FunctionLike $function): void
    {
        $name = null;
        if ($function instanceof Stmt\Function_ || $function instanceof Stmt\ClassMethod) {
            $name = strtolower($function->name->toString());
        }
        $this->parents[] = $this->current;
        $this->current = new Scope($name, $function->getStartLine(), spl_object_id($function));
    }

    private function report(string $rule, int $line): void
    {
        $this->findings[] = new Finding($rule, $this->file, $line, Rule::byId($rule)->description);
    }

    /**
     * @param array<Expr> $exprs
     */
    private function checkOutput(array $exprs, int $line): void
    {
        foreach ($exprs as $expr) {
            if ($this->unsafe($expr, $this->current)) {
                $this->report(Rule::UNESCAPED_OUTPUT, $line);

                return;
            }
        }
    }

    private function track(Expr\Assign|Expr\AssignOp\Concat $node): void
    {
        $name = $node->var instanceof Expr\Variable && is_string($node->var->name) ? $node->var->name : null;
        if (null === $name) {
            return;
        }

        if ($node instanceof Expr\Assign) {
            $this->current->tainted[$name] = $this->unsafe($node->expr, $this->current);
            $this->current->sql[$name] = $this->sqlUnsafe($node->expr, $this->current, true);

            return;
        }

        if ($this->unsafe($node->expr, $this->current)) {
            $this->current->tainted[$name] = true;
        }
        if ($this->sqlUnsafe($node->expr, $this->current, false)) {
            $this->current->sql[$name] = true;
        }
    }

    private function functionName(Expr\FuncCall $call): ?string
    {
        return $call->name instanceof Name ? strtolower($call->name->getLast()) : null;
    }

    private function onFunctionCall(Expr\FuncCall $call): void
    {
        $name = $this->functionName($call);
        if (null === $name) {
            return;
        }

        if (in_array($name, self::NONCE_FUNCTIONS, true)) {
            $this->current->hasNonce = true;
        } elseif ('add_action' === $name) {
            $this->register($call);
        }
    }

    private function register(Expr\FuncCall $call): void
    {
        $first = $call->args[0] ?? null;
        $second = $call->args[1] ?? null;
        if (!$first instanceof Arg || !$second instanceof Arg || !$first->value instanceof Scalar\String_) {
            return;
        }

        $isHandlerHook = false;
        foreach (self::HOOK_PREFIXES as $prefix) {
            if (str_starts_with($first->value->value, $prefix)) {
                $isHandlerHook = true;
            }
        }
        if (!$isHandlerHook) {
            return;
        }

        $callback = $second->value;
        if ($callback instanceof Scalar\String_) {
            $this->addHandlerName($callback->value);
        } elseif ($callback instanceof Expr\Closure) {
            $this->handlerClosures[spl_object_id($callback)] = true;
        } elseif ($callback instanceof Expr\Array_) {
            $items = array_values($callback->items);
            $method = $items[1] ?? null;
            if (2 === count($items) && $method instanceof Node\ArrayItem && $method->value instanceof Scalar\String_) {
                $this->addHandlerName($method->value->value);
            }
        }
    }

    private function addHandlerName(string $name): void
    {
        $position = strrpos($name, '::');
        if (false !== $position) {
            $name = substr($name, $position + 2);
        }
        $this->handlerNames[strtolower($name)] = true;
    }

    private function onMethodCall(Expr\MethodCall $call): void
    {
        if (!$call->name instanceof Identifier || !$this->isWpdb($call->var)) {
            return;
        }
        if (!in_array(strtolower($call->name->toString()), self::SQL_METHODS, true)) {
            return;
        }

        $arg = $call->args[0] ?? null;
        if ($arg instanceof Arg && $this->sqlUnsafe($arg->value, $this->current, true)) {
            $this->report(Rule::UNPREPARED_SQL, $call->getStartLine());
        }
    }

    private function isWpdb(Node $node): bool
    {
        if ($node instanceof Expr\Variable) {
            return 'wpdb' === $node->name;
        }

        return $node instanceof Expr\PropertyFetch
            && $node->name instanceof Identifier
            && 'wpdb' === $node->name->toString();
    }

    private function anyArgument(Expr\FuncCall $call, Scope $scope, bool $sql): bool
    {
        foreach ($call->args as $arg) {
            if (!$arg instanceof Arg) {
                continue;
            }

            $bad = $sql ? $this->sqlUnsafe($arg->value, $scope, false) : $this->unsafe($arg->value, $scope);
            if ($bad) {
                return true;
            }
        }

        return false;
    }

    private function unsafe(Expr $expr, Scope $scope): bool
    {
        if ($expr instanceof Expr\Variable) {
            return is_string($expr->name)
                && (in_array($expr->name, self::SUPERGLOBALS, true) || ($scope->tainted[$expr->name] ?? false));
        }

        if ($expr instanceof Expr\Cast\Int_ || $expr instanceof Expr\Cast\Double || $expr instanceof Expr\Cast\Bool_) {
            return false;
        }

        if ($expr instanceof Expr\Cast\String_ || $expr instanceof Expr\Assign) {
            return $this->unsafe($expr->expr, $scope);
        }

        if ($expr instanceof Expr\ArrayDimFetch) {
            return $this->unsafe($expr->var, $scope);
        }

        if ($expr instanceof Expr\BinaryOp\Concat || $expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->unsafe($expr->left, $scope) || $this->unsafe($expr->right, $scope);
        }

        if ($expr instanceof Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr && $this->unsafe($part, $scope)) {
                    return true;
                }
            }

            return false;
        }

        if ($expr instanceof Expr\Ternary) {
            return $this->unsafe($expr->if ?? $expr->cond, $scope) || $this->unsafe($expr->else, $scope);
        }

        if ($expr instanceof Expr\FuncCall) {
            $name = $this->functionName($expr);
            if (null !== $name && in_array($name, self::ESCAPERS, true)) {
                return false;
            }

            return $this->anyArgument($expr, $scope, false);
        }

        return false;
    }

    private function sqlUnsafe(Expr $expr, Scope $scope, bool $top): bool
    {
        if ($expr instanceof Expr\Variable) {
            if (!is_string($expr->name)) {
                return !$top;
            }
            if (in_array($expr->name, self::SUPERGLOBALS, true)) {
                return true;
            }

            return $scope->sql[$expr->name] ?? !$top;
        }

        if ($expr instanceof Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Expr && $this->sqlUnsafe($part, $scope, false)) {
                    return true;
                }
            }

            return false;
        }

        if ($expr instanceof Scalar\String_ || $expr instanceof Scalar\Int_ || $expr instanceof Scalar\Float_) {
            return false;
        }

        if ($expr instanceof Expr\Cast\Int_ || $expr instanceof Expr\Cast\Double || $expr instanceof Expr\Cast\Bool_) {
            return false;
        }

        if ($expr instanceof Expr\Cast\String_) {
            return $this->sqlUnsafe($expr->expr, $scope, $top);
        }

        if ($expr instanceof Expr\Assign) {
            return $this->sqlUnsafe($expr->expr, $scope, $top);
        }

        if ($expr instanceof Expr\ArrayDimFetch) {
            return $this->sqlUnsafe($expr->var, $scope, $top);
        }

        if ($expr instanceof Expr\BinaryOp\Concat || $expr instanceof Expr\BinaryOp\Coalesce) {
            return $this->sqlUnsafe($expr->left, $scope, false) || $this->sqlUnsafe($expr->right, $scope, false);
        }

        if ($expr instanceof Expr\PropertyFetch) {
            return !$top && !$this->isWpdb($expr->var);
        }

        if ($expr instanceof Expr\Ternary) {
            return $this->sqlUnsafe($expr->if ?? $expr->cond, $scope, $top) || $this->sqlUnsafe($expr->else, $scope, $top);
        }

        if ($expr instanceof Expr\FuncCall) {
            $name = $this->functionName($expr);
            if (null !== $name && in_array($name, self::SQL_SAFE, true)) {
                return false;
            }

            return $this->anyArgument($expr, $scope, true);
        }

        return false;
    }
}
