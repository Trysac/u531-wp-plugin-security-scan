# Architecture

`wp-plugin-security-scan` is a small pipeline over one file at a time. Its classes are `Scanner`, `Analyzer` (internal), `Scope` (internal), `Finding`, `Report`, `Rule` and `ScanException`.

1. `Scanner` checks the size and bracket nesting of the source, parses it with nikic/php-parser and runs an `Analyzer` over the tree.
2. `Analyzer` is a node visitor. It keeps one `Scope` per function, method or closure, plus one for the file. A scope records which variables hold request data (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER`), which hold unsafe SQL fragments, whether the body reads `$_POST` or `$_REQUEST`, and whether it calls a nonce check.
3. Output rule: each `echo` or `print` expression is unsafe when request data reaches it without an escaping function or a numeric cast.
4. SQL rule: the first argument of `query`, `get_results`, `get_row`, `get_var` and `get_col` on `$wpdb` is unsafe when it is built from non-literal parts. Properties of `$wpdb`, numeric casts, `esc_sql` and `$wpdb->prepare()` results are safe.
5. Nonce rule: functions registered through `add_action` on a hook starting with `admin_post_` or `wp_ajax_` that read `$_POST` or `$_REQUEST` without `check_admin_referer`, `check_ajax_referer` or `wp_verify_nonce` are reported at the function line.
6. `Scanner` moves findings hidden by a `scan-ignore` comment with a reason into `ignored`.
7. `Report` orders findings by file, line and rule and renders text or JSON.

Taint is followed in source order inside one function, with no branches or loops modelled. This keeps the scan simple and its answers explainable, and it is why cross-function flows are missed.
