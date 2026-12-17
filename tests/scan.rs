mod common;
use common::{cli, Tree};
use reproof::{scan_paths, Language, ScanOptions};

#[test]
fn php_calls_and_payloads() {
    let dir = Tree::new();
    let src = r##"<?php
preg_match('/(a+)+$/imsx', $s);
preg_match_all("#\d+#", $s);
preg_replace('~a\'b~', '', $s);
preg_replace_callback('@a@', $f, $s);
preg_split('!a!', $s);
# preg_grep('/bad/', $s);
"##;
    dir.put("a.php", src);
    dir.put("b.phtml", r#"preg_grep('%a\%b%', $list);"#);
    let report = dir.scan();
    assert!(report.diagnostics.is_empty(), "{report:?}");
    let o = &report.occurrences;
    assert_eq!(o.len(), 6);
    assert!(o.iter().all(|p| p.language == Language::Php));
    assert_eq!(o[0].raw_flags, "imsx");
    assert_eq!(o[0].raw_pattern, "(a+)+$");
    assert_eq!(o[0].payload_start, src.find("(a+)").unwrap());
    assert!(
        o[0].flags.ignore_case && o[0].flags.multi_line && o[0].flags.dot_all && o[0].flags.verbose
    );
    assert!(o[0].analysis.has_findings());
    assert_eq!(o[1].decoded_pattern, r"\d+");
    assert_eq!(o[2].decoded_pattern, "a'b");
    assert_eq!(o[5].decoded_pattern, r"a\%b");
}

#[test]
fn php_bad_patterns_do_not_stop_extraction() {
    let dir = Tree::new();
    dir.put(
        "a.php",
        r#"
preg_match('plain', $s);
preg_match('/bad', $s);
preg_match('/bad/z', $s);
preg_match("/$dynamic/", $s);
preg_match('/ok/', $s);
"#,
    );
    let report = dir.scan();
    assert_eq!(report.diagnostics.len(), 4);
    assert!(report.diagnostics[..2]
        .iter()
        .all(|d| d.message.contains("delimiter") && !d.fatal));
    assert_eq!(report.occurrences[0].decoded_pattern, "ok");
}

#[test]
fn csharp_arguments_options_and_joins() {
    let dir = Tree::new();
    dir.put(
        "a.cs",
        r#"
new Regex(@"\d""a" +
    "\\w", RegexOptions.IgnoreCase | RegexOptions.Multiline |
    RegexOptions.Singleline | RegexOptions.IgnorePatternWhitespace);
Regex.IsMatch(get(x,y), @"(a+)+$");
Regex.Match("input", "a");
Regex.Matches(x, @"b");
Regex.Replace(x, "c", "(a+)+$", RegexOptions.IgnoreCase);
Regex.Split(x, "d", RegexOptions.Multiline);
Regex.Split(x, variable);
new Regex(@"e", unknown);
// new Regex("skipped");
"#,
    );
    let report = dir.scan();
    assert_eq!(report.diagnostics.len(), 2, "{report:?}");
    let o = &report.occurrences;
    assert_eq!(
        o.iter()
            .map(|p| p.decoded_pattern.as_str())
            .collect::<Vec<_>>(),
        [r#"\d"a\w"#, "(a+)+$", "a", "b", "c", "d"]
    );
    assert_eq!(o[0].position(4), (3, 6));
    assert!(
        o[0].assumed_search
            && o[0].flags.ignore_case
            && o[0].flags.multi_line
            && o[0].flags.dot_all
            && o[0].flags.verbose
    );
    assert!(o[4].flags.ignore_case && o[5].flags.multi_line);
    assert_eq!(report.findings().count(), 1);
}

#[test]
fn comment_scope_and_rule_selection() {
    let dir = Tree::new();
    dir.put(
        "a.py",
        r#"# reproof:ignore[REDO-001]
re.compile('(a+)+$')
re.compile('(a+)+$') # reproof:ignore[REDO-002]
re.compile('^a+a+$') # reproof:ignore[REDO-001,REDO-002]
re.compile('(a+)+$')
# reproof:ignore

re.compile('(a+)+$')
"#,
    );
    dir.put(
        "b.cs",
        r#"/* reproof:ignore */
new Regex(@"(a+)+$");
new Regex(@"(a+)+$"); var s = @"// reproof:ignore";
"#,
    );
    dir.put("c.php", "preg_match('/(a+)+$/', $s); /* reproof:ignore */");
    dir.put("d.js", "// reproof:ignore\r\nconst x = /(a+)+$/;");
    let report = dir.scan();
    assert_eq!(report.suppressed, 5, "{report:?}");
    assert_eq!(
        report.findings().map(|(o, _)| o.line).collect::<Vec<_>>(),
        [3, 5, 8, 3]
    );
    let audit = scan_paths(
        std::slice::from_ref(&dir.0),
        &ScanOptions {
            respect_ignores: false,
            ..Default::default()
        },
    );
    assert_eq!(audit.suppressed, 0);
    assert_eq!(audit.findings().count(), 9);
}

#[test]
fn audit_cli_and_formats() {
    let dir = Tree::new();
    let file = dir.put("example.txt", r#"new Regex(@"(a+)+$"); // reproof:ignore"#);
    let path = file.to_str().unwrap();
    let text = cli(&["scan", "--lang", "cs", path], 0);
    assert!(text.contains("Suppressed: 1") && !text.contains("REDO-001"));
    for (format, empty) in [("json", r#""findings":[]"#), ("sarif", r#""results":[]"#)] {
        assert!(cli(&["scan", "--lang=cs", path, "--format", format], 0).contains(empty));
        let audit = cli(
            &["scan", "--lang=cs", path, "--format", format, "--no-ignore"],
            1,
        );
        assert!(!audit.contains(empty) && audit.contains("REDO-001"));
    }
    cli(&["check", "abc", "--no-ignore"], 2);
    cli(&["scan", path, "--no-ignore=true"], 2);
    dir.put("example.txt", "preg_match('/(a+)+$/', $s);");
    cli(&["scan", path, "--lang=php"], 1);
}

#[test]
fn block_comment_and_multiline_scope() {
    let dir = Tree::new();
    dir.put(
        "x.cs",
        r#"/* reproof:ignore */ new Regex("(a+)+$");
new Regex("(a+)+$");
new Regex("(a+)" +
    @"+$"); // reproof:ignore
new Regex("(a+)+$"); // reproof:ignore[REDO-001
"#,
    );
    let report = dir.scan();
    assert_eq!(report.suppressed, 2);
    assert_eq!(
        report.findings().map(|(o, _)| o.line).collect::<Vec<_>>(),
        [2, 5]
    );
}
