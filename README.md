# wp-plugin-security-scan

A static scanner for WordPress plugin PHP code. It reads the syntax tree and reports three repeated mistakes, each with file, line and reason: a form handler with no nonce check, output that is not escaped, and SQL built by joining strings.

The scanner reads plugin files as text, loads no WordPress code and runs no plugin code. It is a first filter and does not prove that a plugin is secure.

## Installation

The package is not published. Install it from the repository:

```bash
composer config repositories.wpss vcs https://github.com/Trysac/u531-wp-plugin-security-scan
composer require trysac/u531-wp-plugin-security-scan:dev-main
```

## Usage

```php
<?php
require 'vendor/autoload.php';

use Trysac\WpPluginSecurityScan\Scanner;

$report = Scanner::scanSource('<?php echo $_GET["q"];', 'a.php');
echo $report->toText();
```

- `Scanner::scanSource($source, $file)` scans one text; `Scanner::scanDirectory($dir)` scans every `.php` file below a directory and skips `vendor`, `node_modules` and `.git`.
- `Report` has `findings`, `ignored`, `filesScanned`, `toText()` and `toJson()`; findings are ordered by file, line and rule, so two runs give identical bytes.
- A `Finding` has `rule`, `file`, `line`, `message` and, for ignored ones, `reason`.
- `Rule` lists the rule ids: `unescaped-output`, `unprepared-sql`, `missing-nonce`, `parse-error`.
- A file with a syntax error gives a `parse-error` finding and the other files are still scanned.
- Hide a reviewed finding with a comment on the same line: `// scan-ignore: unescaped-output reason`. Without a reason the comment does not hide it.
- Errors: a file over 1 MiB, more than 5000 files or a missing directory raise `ScanException`, which has a stable `errorCode()`. Bracket nesting over 500 levels is reported as `parse-error`.

## Detection table

Measured by the test `the measured table matches the fixtures` on the snippets in `tests/fixtures/snippets.txt`.

| Rule | Vulnerable snippets | Detected | Missed | Safe snippets | False alarms |
|---|---|---|---|---|---|
| unescaped-output | 6 | 5 | 1 | 6 | 0 |
| unprepared-sql | 5 | 4 | 1 | 4 | 0 |
| missing-nonce | 4 | 3 | 1 | 4 | 0 |
| **Total** | 15 | 12 | 3 | 14 | 0 |

The three missed cases are known limits: request data returned by one function and echoed in another, a query built by a helper method, and a hook name held in a variable.

## Limitations

- Taint is followed inside one function only, never across functions or files.
- Only PHP is read: no JavaScript, no fixing of code, no themes.
- A clean report is not a proof of security.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model and limits.

## How to verify

```bash
composer install
php vendor/bin/phpunit
php scripts/check.php
```

## License

MIT.
