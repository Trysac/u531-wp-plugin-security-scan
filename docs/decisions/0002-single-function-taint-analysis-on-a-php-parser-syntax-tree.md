# Single-function taint analysis on a php-parser syntax tree

Status: accepted (generated, pending human review)

## Context

The scanner must find missing nonce checks, unescaped output and unprepared SQL in plugin code without running it, with file and line, deterministic output and no false alarms on common safe idioms.

## Decision

Parse each file with nikic/php-parser and walk the tree once with a visitor that keeps one scope per function. Taint is tracked in source order within a scope and never across functions or files. Handlers are found from add_action registrations on admin_post_ and wp_ajax_ hooks and checked after the walk. Suppression uses a same-line scan-ignore comment that needs a reason. Reports are sorted by file, line and rule.

## Consequences

Results are fast, explainable and byte-stable. Flows across functions, dynamic hook names and helper-built queries are missed; the README measures and lists these misses. Branches and loops are not modelled, so a variable cleaned in one branch counts as cleaned.
