# Testing

## Running

```sh
php vendor/bin/phpunit   # PHPUnit tests
```

## Test files

Tests live in `tests/` in the namespace `Trysac\WpPluginSecurityScan\Tests`.

- `tests/ScannerTest.php`: the three rules and parse errors. It covers flagged and clean outputs, flagged and clean queries for every covered `$wpdb` method, the handler hooks and nonce guards, method, closure and static-string handlers, the suppression comment with and without a reason, deep nesting, oversized sources and source without PHP.
- `tests/DirectoryTest.php`: directory scans on temporary trees. It covers skipping `vendor`, `node_modules` and `.git`, ordering of findings, identical JSON on two runs, a missing directory, an oversized file and an empty directory.
- `tests/ReportTest.php`: the rule catalogue, the unknown-rule error code, the exception message cut and cause, `Finding::toArray()`, report ordering and the JSON shape.
- `tests/FixturesTest.php`: reads the snippets in `tests/fixtures/snippets.txt` and checks that the detection table in the README matches the measured counts, that there are at least 12 vulnerable and 12 safe snippets, and that no safe snippet gives a finding.
- `tests/TextPropertiesTest.php`: data-provider tests that generate echo expressions from request sources and wrappers and compare the result with a simple oracle for escaped output.
- `tests/Fixtures.php`: helper that parses `tests/fixtures/snippets.txt` into cases.
- `tests/fixtures/snippets.txt`: the vulnerable and safe snippets, each labelled with its kind, rule and name.

## Policy

- Tests exercise the public API and assert returned values, thrown exceptions and their error codes.
- Tests do not use the network and do not depend on the wall clock.
- Directory tests create and remove their own temporary directories.
