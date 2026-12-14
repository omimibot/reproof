mod common;
use common::{cli, Tree};
use reproof::{
    check_pattern, Block, CheckOptions, Complexity, Confidence, DiagnosticKind, Flags, Language,
    Outcome, Severity, Witness, LIMITS,
};
use std::fs;
#[cfg(unix)]
use std::process::Command;

// Each case supplies a necessary condition for matching. Failing that condition
// independently establishes rejection of the actual text produced by expand.
fn verify(pattern: &str, complexity: Complexity, rejects: fn(&str) -> bool) {
    let report = check_pattern(
        pattern,
        CheckOptions {
            max_steps: 1_000_000,
            ..Default::default()
        },
    );
    assert!(report.has_findings(), "{pattern}: {report:?}");
    let f = &report.findings[0];
    let (rule, severity) = match complexity {
        Complexity::Exponential => ("REDO-001", Severity::Critical),
        Complexity::Polynomial { degree: 2 } => ("REDO-002", Severity::Medium),
        Complexity::Polynomial { .. } => ("REDO-002", Severity::High),
    };
    assert_eq!(
        (f.rule_id, f.severity, f.complexity),
        (rule, severity, complexity),
        "{pattern}"
    );
    assert!(f.verified && f.confidence == Confidence::Proven && f.reason.is_none());
    assert!(!f.certificate.is_empty() && f.samples.len() >= 4);
    assert!(f.samples.windows(2).all(|w| w[1].steps > w[0].steps));
    for sample in &f.samples {
        let input = f.witness.expand(sample.k).unwrap();
        assert_eq!(sample.length, input.chars().count());
        assert_eq!(sample.outcome, Outcome::Reject);
        assert!(rejects(&input), "{pattern} on {input:?}");
    }
}

// Account for the optional final LF allowed by $.
fn end(s: &str) -> &str {
    s.strip_suffix('\n').unwrap_or(s)
}
fn not_a(s: &str) -> bool {
    !end(s).is_empty() && !end(s).ends_with('a')
}

#[test]
fn exponential_families() {
    use Complexity::Exponential;
    for p in [
        "(a+)+$",
        "^(a|aa)+$",
        "^(a|a)+$",
        "^(a*)*$",
        "^(a+)*$",
        "^(a|a?)+$",
    ] {
        verify(p, Exponential, not_a);
    }
    verify("^(a|aa)*b$", Exponential, |s| !end(s).ends_with('b'));
    verify("^([a-zA-Z]+)*$", Exponential, |s| {
        end(s).contains(|c: char| !c.is_ascii_alphabetic())
    });
    verify(r"^(\w+\s?)*$", Exponential, |s| {
        end(s).contains(|c: char| {
            !(c.is_ascii_alphanumeric() || c == '_' || c.is_ascii_whitespace() || c == '\x0b')
        })
    });
    verify(r"^([a-zA-Z0-9]+[._]?)+@[a-z]+\.[a-z]+$", Exponential, |s| {
        !s.contains('@')
    });
    verify("^(.*)*x$", Exponential, |s| !end(s).ends_with('x'));
}

#[test]
fn polynomial_overlap_and_search_restarts() {
    let quadratic = Complexity::Polynomial { degree: 2 };
    let cubic = Complexity::Polynomial { degree: 3 };
    for p in ["^a*a*$", "^a+a+$", "a+$"] {
        verify(p, quadratic, not_a);
    }
    for p in ["^a*a*a*$", "^a+a+a+$"] {
        verify(p, cubic, not_a);
    }
    verify("^[a-z]+[A-Za-z0-9]*$", quadratic, |s| {
        end(s).contains(|c: char| !c.is_ascii_alphanumeric())
    });
    verify("^a*a*xb*b*$", cubic, |s| {
        end(s).contains(|c| !matches!(c, 'a' | 'b' | 'x'))
    });
    // Splitting comma-separated header fields and trimming whitespace.
    verify(r"\s*,\s*", quadratic, |s| !s.contains(','));
    // Whitespace trimming with an unanchored trailing branch.
    verify(r"^\s+|\s+$", quadratic, |s| {
        !s.starts_with(char::is_whitespace) && !end(s).ends_with(char::is_whitespace)
    });
    assert!(cli(&["check", "a+$"], 1).contains("search start positions"));
    assert!(cli(&["check", "^a*a*$"], 1).contains("overlap between repetitions"));
}

#[test]
fn safe_controls() {
    for p in [
        r"^\d{4}-\d{2}-\d{2}$",
        r"^\d{2}:\d{2}:\d{2}Z$",
        r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
        r"^v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$",
        r"^\d{1,3}(?:\.\d{1,3}){3}$",
        r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$",
        r"^https?://[\w.-]+(?:/[^\s]*)?$",
        r"(?i)^#(?:[a-f0-9]{3}|[a-f0-9]{6})$",
        r"^[a-z0-9]+(?:-[a-z0-9]+)*$",
        r"^[a-z][A-Za-z0-9]*$",
        r"^[A-Za-z_]\w*$",
        r"^\+?[0-9]{7,15}$",
        r"^[A-Z]{2}\d{6}$",
        r"^\d+(?:\.\d{2})?$",
        r"^(?:GET|PUT|POST|DELETE)$",
        r"^a+$",
        r"^.*$",
        r"^(a|b)+$",
        r"^(?:ab|cd)*$",
        r"^a{1,8}a{2,6}$",
        r"^a+?$",
        r"^.*?$",
        r"^<[^>]*?>$",
        r"(a|a)+",
        r"(a+)+",
        r"a+?",
        r"\bERROR\b",
        r"^/api/v\d+/items/\d+$",
    ] {
        let r = check_pattern(p, CheckOptions::default());
        assert!(!r.has_findings() && r.candidates.is_empty(), "{p}: {r:?}");
        assert!(
            r.diagnostics
                .iter()
                .all(|d| d.kind == DiagnosticKind::Inconclusive),
            "{p}: {r:?}"
        );
    }
}

#[test]
fn unsupported_and_malformed_patterns() {
    for (kind, patterns) in [
        (
            DiagnosticKind::UnsupportedFeature,
            &[r"(a)\1", r"(a+\1)+$", "(?=a)", "(?<=b)a", "(?>a+)+$", "a++"][..],
        ),
        (
            DiagnosticKind::ParseError,
            &["(", "[", "*a", "a{3,2}", "[z-a]", "\\"][..],
        ),
    ] {
        for &p in patterns {
            let r = check_pattern(p, CheckOptions::default());
            assert!(!r.has_findings() && r.candidates.is_empty());
            assert_eq!(r.diagnostics.len(), 1, "{p}: {r:?}");
            let d = &r.diagnostics[0];
            assert_eq!(d.kind, kind, "{p}");
            let span = d.span.unwrap();
            assert!(
                p.get(span.start..span.end).is_some() && !d.message.is_empty(),
                "{p}: {d:?}"
            );
        }
    }
}

#[test]
fn witness_bounds_and_escaping() {
    let mut w = Witness {
        prefix: String::new(),
        blocks: vec![Block {
            pump: "🦀".into(),
            connector: String::new(),
        }],
        suffix: String::new(),
    };
    assert_eq!(
        w.expand(LIMITS.input_scalars).unwrap().chars().count(),
        65536
    );
    assert!(w.expand(65537).is_none());
    w.prefix = "\n".into();
    w.blocks[0].connector = "\"".into();
    w.suffix = "\\".into();
    assert_eq!(w.expand(0).unwrap(), "\n\"\\");
    assert_eq!(w.formula(), r#""\n" + "🦀" * k + "\"" + "\\""#);
    assert!(w.expand(65534).is_none());
    assert!(w.expand(usize::MAX).is_none());
    w.blocks[0].pump.push('a');
    assert!(w.expand(usize::MAX).is_none());
    w.blocks[0].pump.clear();
    assert_eq!(w.expand(usize::MAX), w.expand(0));
}

#[test]
fn source_adapters_and_coordinates() {
    let dir = Tree::new();
    dir.put("a.py", "# π\r\nπ = re.compile(r'^(\\w+)+$', re.ASCII)\r\nre.search(r'(a+)+$', s, flags=re.A | re.I)");
    dir.put("b.js", "let q = x / y / z; const re = /(a+)+$/;");
    dir.put("c.java", r#"Pattern.compile("^(\\d+)+$");"#);
    dir.put("d.rb", "pattern = /(a+)+$/m");
    let report = dir.scan();
    assert!(report.diagnostics.is_empty(), "{report:?}");
    assert_eq!(report.occurrences.len(), 5);
    assert_eq!(report.findings().count(), 5, "{report:?}");
    let o = &report.occurrences;
    assert_eq!(o[0].position(0), (2, 18));
    assert_eq!(o[0].raw_flags, "re.ASCII");
    assert_eq!(o[0].flags, Flags::default());
    assert!(o[1].flags.ignore_case);
    assert_eq!(o[2].language, Language::JavaScript);
    assert_eq!(o[2].decoded_pattern, "(a+)+$");
    assert_eq!(o[3].decoded_pattern, r"^(\d+)+$");
    assert!(o[4].flags.dot_all && o[4].flags.multi_line);
}

#[test]
fn skipped_files() {
    let dir = Tree::new();
    for name in ["node_modules", "target", ".git", ".venv"] {
        dir.put(&format!("{name}/bad.js"), "let re = /(a+)+$/;");
    }
    dir.put("app.min.js", "let re = /(a+)+$/;");
    dir.put("binary.py", b"\0re.compile('(a+)+$')");
    let r = dir.scan();
    assert!(r.occurrences.is_empty() && r.diagnostics.is_empty());
    assert_eq!(r.skipped["ignored_directory"], 4);
    assert_eq!(r.skipped["minified"], 1);
    assert_eq!(r.skipped["binary"], 1);
}

#[test]
fn cli_help_options_and_exit_status() {
    for sub in ["check", "scan"] {
        for flag in ["--help", "-h"] {
            let help = cli(&[sub, flag], 0);
            assert!(help.contains(&format!("reproof {sub} ")) && help.contains("Examples:"));
        }
    }
    let options = [
        "--flags=ims",
        "--mode=full",
        "--format=json",
        "--max-steps=1000000",
        "--fail-on=critical",
        "--min-complexity=exp",
    ];
    let mut inline = vec!["check", "(a+)+", "--strict"];
    inline.extend(options);
    let mut separate = inline[..3].to_vec();
    separate.extend(options.iter().flat_map(|s| s.split('=')));
    let result = cli(&inline, 1);
    assert_eq!(result, cli(&separate, 1));
    assert!(result.contains(r#""flags":"ims""#) && result.contains(r#""mode":"full""#));
    cli(&["check", "a+$", "--mode=start"], 0);
    cli(&["check", "a+$", "--fail-on=high"], 0);
    cli(&["check", "a+$", "--min-complexity=exp"], 0);
    cli(&["check", "--format=json", "--format", "text", "a"], 2);
    for invalid in [
        "--strict=true",
        "--max-steps=0",
        "--output=",
        "--flags=ii",
        "--lang=py",
        "--format=",
    ] {
        cli(&["check", "x", invalid], 2);
    }
    cli(&["check", "--", "--help"], 0);
    let dir = Tree::new();
    let source = dir.put("input.txt", "re.compile('(a+)+$', re.A)");
    let output = dir.0.join("report = result.json");
    let dest = format!("--output={}", output.display());
    let args = [
        "scan",
        "--lang=py",
        "--format=json",
        source.to_str().unwrap(),
    ];
    let expected = cli(&args, 1);
    let mut to_file = args.to_vec();
    to_file.push(&dest);
    assert!(cli(&to_file, 1).is_empty());
    assert_eq!(fs::read_to_string(output).unwrap(), expected);
}

#[cfg(target_os = "linux")]
#[test]
fn non_unicode_output_path() {
    use std::{
        ffi::{OsStr, OsString},
        os::unix::ffi::OsStrExt,
    };
    let dir = Tree::new();
    let path = dir.0.join(OsStr::from_bytes(b"report-\xff"));
    let mut option = OsString::from("--output=");
    option.push(&path);
    let result = Command::new(env!("CARGO_BIN_EXE_reproof"))
        .args(["check", "abc"])
        .arg(option)
        .output()
        .unwrap();
    assert!(result.status.success() && result.stdout.is_empty());
    assert_eq!(fs::read_to_string(path).unwrap(), cli(&["check", "abc"], 0));
}

#[test]
fn deterministic_escaped_reports() {
    for (format, escape, marker) in [
        ("--format=text", r"\u{1b}", "Witness:"),
        ("--format=json", r"\u001b", r#""schema_version":"1.0""#),
        ("--format=sarif", r"\u001b", r#""version":"2.1.0""#),
    ] {
        let args = ["check", "^([a\x1b]+)+$", format];
        let result = cli(&args, 1);
        assert_eq!(result, cli(&args, 1));
        assert!(result.contains(marker) && result.contains(escape) && !result.contains('\x1b'));
        assert!(result.contains("REDO-001"));
    }
}
