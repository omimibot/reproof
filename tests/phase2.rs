mod common;
use common::{cli, Tree};
use reproof::{scan_paths, MatchMode, ScanOptions};
use std::fs;
#[cfg(unix)]
use std::process::Command;

#[test]
fn python_calls_and_offsets() {
    let dir = Tree::new();
    let src = concat!(
        "π\t= re.compile(r\"\"\"α\r\nβ\"\"\", re.I | re.S)\r\n",
        r#"
re.match("\\d\w\n", call(x,y), re.M)
re.fullmatch('x', s, flags=re.IGNORECASE)
re.sub('y', f(a,b), s, 0, re.DOTALL)
re.subn('z', f(a,b), s, flags=(re.I | (re.S)))
re.split("x", s, 2, re.S)
re.findall("x", s)
re.finditer("x", s)
regex.compile(r'x')
# re.compile("comment")
"re.search('unrelated', s)"
re.search(f"computed {x}", s)
re.compile(r"x", re.ASCII)
"#
    );
    dir.put("a.py", src);
    let report = dir.scan();
    assert_eq!(report.diagnostics.len(), 1);
    let o = &report.occurrences;
    assert_eq!(o.len(), 10);
    assert_eq!(o[9].raw_flags, "re.ASCII");
    assert_eq!(
        (o[0].line, o[0].column, o[0].end_line, o[0].end_column),
        (1, 20, 2, 2)
    );
    assert_eq!(o[0].raw_flags, "re.I | re.S");
    assert!(o[0].flags.ignore_case && o[0].flags.dot_all && o[0].assumed_search);
    assert_eq!(o[1].line, 4);
    assert_eq!(o[1].mode, MatchMode::MatchAtStart);
    assert_eq!(o[1].decoded_pattern, "\\d\\w\n");
    let span = o[1].source_map[0];
    assert_eq!(&src[span.start..span.end], "\\\\");
    assert!(o[1].flags.multi_line);
    assert_eq!(o[2].mode, MatchMode::FullMatch);
    assert_eq!(o[4].raw_flags, "(re.I | (re.S))");
    assert!(o[3].flags.dot_all && o[4].flags.ignore_case && o[5].flags.dot_all);
}

#[test]
fn slash_contexts() {
    let dir = Tree::new();
    dir.put(
        "a.tsx",
        r#"
x / bogus / y; foo() / bogus / y; arr[i] / bogus / y; x++ / bogus / y; x-- / bogus / y;
obj.if(x) / bogus / y; "v" / bogus / y; 1 / bogus / y;
// const x = /comment/
if (ok(x)) /* comment */ /a[\/]b\/c/gim.test(x);
const a = /[a/]/s; function f(){return /b/}
const t = `ignored /x/`; const e = <div>/ignored/</div>;
const c = new RegExp("\\d", "i"); RegExp('x','gs');
RegExp(x); RegExp("x"+y); /x/y; /x/u; /x/v; /x/d;
"#,
    );
    let report = dir.scan();
    let o = &report.occurrences;
    assert_eq!(
        o.iter()
            .map(|o| o.decoded_pattern.as_str())
            .collect::<Vec<_>>(),
        [r"a[\/]b\/c", "[a/]", "b", r"\d", "x"]
    );
    assert!(o[0].flags.ignore_case && o[0].flags.multi_line && o[1].flags.dot_all);
    assert!(o[4].flags.dot_all && o[4].assumed_search);
    assert_eq!(report.diagnostics.len(), 8);
}

#[test]
fn java_and_ruby() {
    let dir = Tree::new();
    dir.put(
        "A.java",
        r#"
Pattern.compile("\\d", Pattern.CASE_INSENSITIVE | Pattern.MULTILINE | Pattern.DOTALL);
s.matches("x"); s.split("abc", 2); s.replaceAll("y", "");
Pattern.compile("\u1234"); Pattern.compile("""abc"""); s.matches(variable);
"#,
    );
    dir.put(
        "b.rb",
        r##"
a = /^x$/im
b = Regexp.new("\\w")
c = /#{dynamic}/
d = Regexp.new("#{dynamic}")
"##,
    );
    let report = dir.scan();
    let o = &report.occurrences;
    assert_eq!(o.len(), 6);
    assert_eq!(o[0].decoded_pattern, r"\d");
    assert!(o[0].flags.ignore_case && o[0].flags.multi_line && o[0].flags.dot_all);
    assert_eq!(o[1].mode, MatchMode::FullMatch);
    assert!(o[4].flags.multi_line && o[4].flags.dot_all);
    assert_eq!(o[5].decoded_pattern, r"\w");
    assert!(o[5].flags.multi_line && !o[5].flags.dot_all);
    assert!(report.diagnostics.len() >= 5);
}

#[test]
fn traversal_limits_and_errors() {
    let dir = Tree::new();
    let file = dir.put("src/x.py", "re.compile('x')");
    for name in [".git", "target", "node_modules", ".venv", "dist", "build"] {
        dir.put(&format!("{name}/x.py"), "re.compile('x')");
    }
    dir.put("x.min.mjs", "/x/");
    dir.put("x.js", [0]);
    dir.put("long.ts", vec![b'a'; 32769]);
    dir.put("bad.py", [0xff]);
    fs::File::create(dir.0.join("large.rb"))
        .unwrap()
        .set_len(4194305)
        .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dir.0, dir.0.join("link")).unwrap();
    let report = scan_paths(
        &[dir.0.clone(), dir.0.join("missing"), file.clone()],
        &ScanOptions::default(),
    );
    assert_eq!(report.occurrences.len(), 1);
    assert_eq!(report.diagnostics.len(), 2);
    assert!(report.diagnostics.iter().all(|d| d.fatal));
    for key in ["size", "bundle", "binary", "minified"] {
        assert_eq!(report.skipped[key], 1)
    }
    assert_eq!(report.skipped["ignored_directory"], 6);
    #[cfg(unix)]
    {
        assert_eq!(report.skipped["symlink"], 1);
        let link = dir.0.join("link");
        let file_link = dir.0.join("file_link.py");
        std::os::unix::fs::symlink(&file, &file_link).unwrap();
        let report = scan_paths(&[link, file_link], &ScanOptions::default());
        assert!(report.occurrences.is_empty());
        assert_eq!(report.skipped["symlink"], 2);
    }
}

#[test]
fn exit_policy_and_strict() {
    let poly = "^[a-z]+[A-Za-z0-9]*$";
    for (threshold, status) in [("low", 1), ("medium", 1), ("high", 0), ("critical", 0)] {
        assert!(cli(&["check", poly, "--fail-on", threshold], status).contains("REDO-002"));
    }
    assert!(!cli(&["check", poly, "--min-complexity", "exp"], 0).contains("REDO-002"));
    cli(&["check", "(a+)+$", "--fail-on", "critical"], 1);
    cli(&["check", "("], 2);
    cli(&["check", r"\1"], 0);
    cli(&["check", "--", "-"], 0);
    for v in ["0", "-1", "10000001", "abc"] {
        cli(&["check", "x", "--max-steps", v], 2);
    }
    let mut args = vec!["check", "(a+)+$", "--max-steps", "5", "--format", "json"];
    assert!(cli(&args, 0).contains("StaticOnly"));
    args.push("--strict");
    let s = cli(&args, 0);
    assert!(s.contains("LimitExceeded") && !s.contains("\"candidates\""));
}

#[test]
fn deterministic_reports_and_collisions() {
    let dir = Tree::new();
    let file = dir.put("é #.py", "π = re.compile(r'(a+)+$')\r\nre.compile('(')");
    let path = file.to_str().unwrap();
    let args = ["scan", path, "--format", "sarif"];
    let s = cli(&args, 1);
    assert_eq!(s, cli(&args, 1));
    assert!(
        s.contains("%C3%A9%20%23.py")
            && s.contains("\"startColumn\":18")
            && s.contains("\"endColumn\":24")
    );
    assert!(s.contains("ParseError") && s.contains("\"executionSuccessful\":true"));
    assert!(!cli(&["check", "(a+)+$", "--format", "sarif"], 1).contains("\"locations\""));
    let orig = fs::read(&file).unwrap();
    cli(&["scan", dir.0.to_str().unwrap(), "--output", path], 2);
    assert_eq!(fs::read(file).unwrap(), orig);
}

#[test]
fn forced_language_and_output() {
    let dir = Tree::new();
    let file = dir.put("source", "re.compile('(a+)+$')");
    let dest = dir.0.join("out.json");
    let args = [
        "scan",
        "--lang",
        "py",
        "--format",
        "json",
        "--output",
        dest.to_str().unwrap(),
        "--",
        file.to_str().unwrap(),
    ];
    assert_eq!(cli(&args, 1), "");
    let json = fs::read_to_string(dest).unwrap();
    assert!(json.contains("REDO-001"));
    let missing = dir.0.join("missing");
    let report = cli(
        &[
            "scan",
            "--lang",
            "py",
            file.to_str().unwrap(),
            missing.to_str().unwrap(),
        ],
        2,
    );
    assert!(report.contains("REDO-001") && report.contains("metadata"));
}
#[cfg(unix)]
#[test]
fn native_paths_and_aliases() {
    let dir = Tree::new();
    #[cfg(target_os = "linux")]
    let (file, expected_uri) = {
        use std::os::unix::ffi::OsStrExt;
        (
            dir.0.join(std::ffi::OsStr::from_bytes(b"test-\xff.js")),
            "test-%FF.js",
        )
    };
    #[cfg(not(target_os = "linux"))]
    let (file, expected_uri) = (dir.0.join("test-é.js"), "test-%C3%A9.js");
    let body = "const r = /(a+)+$/;";
    fs::write(&file, body).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_reproof"))
        .args(["scan", "--format", "sarif"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains(expected_uri));
    let alias = dir.0.join("alias");
    fs::hard_link(&file, &alias).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_reproof"))
        .arg("scan")
        .arg(&file)
        .arg("--output")
        .arg(alias)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_to_string(file).unwrap(), body);
}

#[test]
fn javascript_unicode_lines_and_string_escapes() {
    let dir = Tree::new();
    dir.put(
        "unicode.js",
        concat!(
            "// comment\u{2028}const x = /(a+)+$/;\u{2029}",
            r#"RegExp("\uD83D\uDE00"); RegExp("\uD800"); RegExp("\uDC00");"#,
            "\nconst y = /abc\u{2028}xyz/;\n",
        ),
    );
    let report = dir.scan();
    assert!(report.has_findings());
    assert_eq!(report.occurrences.len(), 2, "{report:?}");
    assert_eq!(report.occurrences[0].line, 2);
    let o = &report.occurrences[1];
    assert_eq!(o.line, 3);
    assert_eq!(o.decoded_pattern, "😀");
    for offset in 0..4 {
        assert_eq!(o.position(offset), (3, 9));
    }
    assert_eq!(o.position(4), (3, 21));
    assert_eq!(report.diagnostics.len(), 3);
}

#[test]
fn bounded_unclosed_tokens_and_late_binary_data() {
    let dir = Tree::new();
    for (name, start) in [
        ("a.py", "re.compile('''"),
        ("b.java", "/*"),
        ("c.js", "const x = /["),
        ("d.rb", "x = /#{"),
        ("e.ts", "const t = `${"),
    ] {
        dir.put(name, format!("{start}{}\\", "λ".repeat(8000)));
    }
    dir.put("late.js", format!("{}\0/(a+)+$/;", " ".repeat(8193)));
    let report = dir.scan();
    assert_eq!(report.skipped["binary"], 1);
    assert!(!report.has_findings());
    assert!(report.occurrences.is_empty());
    for name in ["a.py", "b.java", "c.js", "d.rb", "e.ts"] {
        assert!(report.diagnostics.iter().any(|d| d.file.ends_with(name)));
    }
}

#[test]
fn candidates_do_not_count_as_scan_findings() {
    let dir = Tree::new();
    let file = dir.put("x.py", "re.compile('(a+)+$')");
    let report = scan_paths(
        &[file],
        &ScanOptions {
            max_steps: 1,
            ..Default::default()
        },
    );
    assert!(!report.occurrences[0].analysis.candidates.is_empty());
    assert!(!report.has_findings());
}

#[cfg(windows)]
#[test]
fn windows_directory_junction() {
    let dir = Tree::new();
    let external = Tree::new();
    external.put("x.js", "/(a+)+$/;");
    let link = dir.0.join("junction");
    assert!(std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&external.0)
        .status()
        .unwrap()
        .success());
    for root in [dir.0.clone(), link.clone()] {
        let report = scan_paths(&[root], &ScanOptions::default());
        assert!(report.occurrences.is_empty());
        assert_eq!(report.skipped["symlink"], 1);
    }
    std::fs::remove_dir(link).unwrap();
}
