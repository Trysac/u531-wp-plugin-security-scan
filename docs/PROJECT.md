# Project record

## Objective

Provide a static scanner for WordPress plugin PHP code that finds missing nonce checks, unescaped output and unprepared SQL, and reports each case with its file, line and reason, without running the plugin.

## Scope

- In scope: the public API `Scanner`, `Finding`, `Rule` and `Report` (with `toText()` and `toJson()`), documented in [README.md](../README.md) and tested.
- In scope: detection of the three rules on PHP source text, detection of syntax errors as `parse-error`, and suppression of findings by reasoned `scan-ignore` comments.
- Out of scope: taint tracking across functions or files, JavaScript, fixing code, and themes.

## Timeline

| Date | Event                                                 |
| ---- | ----------------------------------------------------- |
| 2026 | Repository created from the factory utility template. |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric                  | Value               |
| ----------------------- | ------------------- |
| Tokens (input / output) | 379802 / 99297      |
| Hours (human)           | pending measurement |
| Cost (USD)              | 0.6742              |
