# Security and threat model

The scanner reads untrusted plugin files as text. It never includes, evaluates or runs them, and it loads no WordPress code.

## Defended

- Plugin code is parsed, not executed: no `include`, `eval` or callback of the scanned code runs.
- Source files larger than 1 MiB are refused before parsing with `ScanException` (`source_too_large`).
- A scan of a directory stops with `ScanException` (`too_many_files`) when more than 5000 PHP files are found.
- Bracket nesting over 500 levels is reported as `parse-error` before parsing, to bound recursion.
- Directories deeper than 40 levels are not descended into, and symbolic links are not followed.
- `vendor`, `node_modules` and `.git` directories are skipped in directory scans.
- Error messages are cut to 200 characters.
- Output is sorted by file, line and rule, so the same input gives the same JSON bytes.

## Not defended

- Very long operator chains inside the size limit can still use much memory; run scans of hostile code with a memory limit.
- Taint is followed only inside one function. Flows across functions or files, through helper methods, or through dynamic hook names are not detected.
- JavaScript, themes and server configuration are not analysed.
- A clean report does not show that a plugin is safe: it is a first filter only.
- Suppression comments are matched textually, so a string that contains a `scan-ignore` comment also hides a finding. Review the `ignored` list.

## Suppression comments

A `scan-ignore: rule reason` comment hides one finding on its own line and lists it under `ignored` with its reason. A comment without a reason hides nothing.
