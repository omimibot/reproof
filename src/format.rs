mod html;

use crate::cli::Options;
use reproof::{
    CheckReport, Complexity, DiagnosticKind, Finding, Flags, MatchMode, Occurrence, Outcome,
    OutputFormat, ScanReport, Severity, LIMITS, MODEL,
};
use std::{fmt::Write, path::Path};

const GAP: &str = concat!(
    "Coverage is limited to the reference VM. Host Unicode and newline behavior can differ. ",
    "Lexical scans can miss aliases and dynamic patterns. No findings does not guarantee safety."
);
const EXP: &str = "Make alternatives disjoint or simplify ambiguous nested repetitions.";
const POLY: &str =
    "Remove overlap between repetitions or constrain search restarts where semantics permit.";
fn advice(f: &Finding) -> String {
    let tip = match f.complexity {
        Complexity::Exponential => EXP,
        _ if f.search_restart => "Anchor the match or restrict search start positions to avoid repeated scans.",
        _ => "Remove overlap between repetitions by making their character sets disjoint or adding a delimiter.",
    };
    format!("{tip} Check captures and accepted language first. Bound input length or use a compatible linear-time engine.")
}
pub fn safe(s: &str) -> String {
    let mut result = String::new();
    for c in s.chars() {
        if c.is_control() || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
            result.extend(c.escape_default())
        } else {
            result.push(c)
        }
    }
    result
}
fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
// Keys are fixed literals. Values are already encoded JSON fragments.
macro_rules! obj {
    ( $(($key:literal, $value:expr)),+ $(,)? ) => {{
        let fields = [$(format!(concat!("\"",$key,"\":{}"), $value)),+];
        format!("{{{}}}", fields.join(","))
    }};
}
fn array(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}
fn flags(f: Flags) -> String {
    [
        (f.ignore_case, "i"),
        (f.multi_line, "m"),
        (f.dot_all, "s"),
        (f.verbose, "x"),
    ]
    .into_iter()
    .filter_map(|(b, s)| b.then_some(s))
    .collect()
}
fn mode(m: MatchMode) -> &'static str {
    match m {
        MatchMode::Search => "search",
        MatchMode::MatchAtStart => "start",
        MatchMode::FullMatch => "full",
    }
}
fn severity(f: &Finding) -> &'static str {
    match f.severity {
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}
fn complexity(f: &Finding) -> (&'static str, String) {
    match f.complexity {
        Complexity::Exponential => ("Exponential", "null".into()),
        Complexity::Polynomial { degree } => ("Polynomial", degree.to_string()),
    }
}
fn limits(max: usize) -> String {
    let l = LIMITS;
    obj!(
        ("max_steps", max),
        ("pattern_bytes", l.pattern_bytes),
        ("nesting", l.nesting),
        ("instructions", l.instructions),
        ("minterms", l.minterms),
        ("states", l.states),
        ("consuming_edges", l.consuming_edges),
        ("product_vertices", l.product_vertices),
        ("product_edges", l.product_edges),
        ("operations", l.operations),
        ("scratch_bytes", l.scratch_bytes),
        ("subsets", l.subsets),
        ("suffix_scalars", l.suffix_scalars),
        ("suffix_candidates", l.suffix_candidates),
        ("input_scalars", l.input_scalars),
        ("frames", l.frames),
        ("samples", l.samples)
    )
}
fn uri(path: &Path) -> String {
    encode_uri(
        path.as_os_str().as_encoded_bytes(),
        path.is_absolute(),
        cfg!(windows),
    )
}

fn encode_uri(bytes: &[u8], absolute: bool, windows: bool) -> String {
    let mut s = String::new();
    // Strip Win32 namespace prefixes before deciding whether a path has an
    // authority. Keep relative drive colons escaped to avoid a URI scheme.
    let mut bytes = bytes;
    if windows && absolute {
        let sep = |c: &u8| matches!(c, b'/' | b'\\');
        let unc = if let Some(rest) = bytes.strip_prefix(br"\\?\") {
            if rest
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(br"UNC\"))
            {
                bytes = &rest[4..];
                true
            } else {
                bytes = rest;
                false
            }
        } else if bytes.len() >= 2 && bytes[..2].iter().all(sep) {
            bytes = &bytes[2..];
            true
        } else {
            false
        };
        s.push_str(if unc { "file://" } else { "file:///" });
    } else if absolute {
        s.push_str("file://");
    }
    for (i, &b) in bytes.iter().enumerate() {
        let drive_colon =
            windows && absolute && i == 1 && bytes[0].is_ascii_alphabetic() && b == b':';
        if drive_colon || b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            s.push(b as char)
        } else if windows && b == b'\\' {
            s.push('/')
        } else {
            write!(s, "%{b:02X}").unwrap()
        }
    }
    s
}
#[derive(Clone, Copy)]
pub struct Pattern<'a> {
    source: Option<&'a Occurrence>,
    decoded: &'a str,
    raw_flags: &'a str,
    analysis: &'a CheckReport,
}
impl Pattern<'_> {
    fn origin(self) -> String {
        match self.source {
            Some(s) => {
                obj!(
                    ("file", q(&s.file.to_string_lossy())),
                    ("line", s.line),
                    ("column", s.column),
                    ("end_line", s.end_line),
                    ("end_column", s.end_column),
                    ("language", q(&format!("{:?}", s.language))),
                    ("api", q(&s.api)),
                    ("assumed_search", s.assumed_search)
                )
            }
            None => obj!(("api", q("check")), ("assumed_search", false)),
        }
    }
    fn properties(self, f: &Finding) -> String {
        let w = &f.witness;
        let witness = obj!(
            ("prefix", q(&w.prefix)),
            (
                "blocks",
                array(
                    w.blocks
                        .iter()
                        .map(|b| obj!(("pump", q(&b.pump)), ("connector", q(&b.connector))))
                )
            ),
            ("suffix", q(&w.suffix))
        );
        let samples = array(f.samples.iter().map(|s| {
            obj!(
                ("k", s.k),
                ("length", s.length),
                ("steps", s.steps),
                ("peak_stack", s.peak_stack),
                ("outcome", q(&format!("{:?}", s.outcome)))
            )
        }));
        let growth = array(
            f.samples
                .windows(2)
                .filter(|pair| {
                    pair.iter()
                        .all(|s| s.outcome == Outcome::Reject && s.steps > 0)
                })
                .map(|pair| {
                    let ratio = pair[1].steps as f64 / pair[0].steps as f64;
                    match f.complexity {
                        Complexity::Exponential => ratio,
                        _ => ratio.log2(),
                    }
                    .to_string()
                }),
        );
        let cert = array(f.certificate.iter().map(|r| {
            obj!(
                ("root", r.root),
                ("target", r.target),
                ("word", format!("{:?}", r.word)),
                ("paths", format!("{:?}", r.paths))
            )
        }));
        let (class, degree) = complexity(f);
        obj!(
            ("rule_id", q(f.rule_id)),
            ("severity", q(severity(f))),
            ("model", q(MODEL)),
            ("origin", self.origin()),
            (
                "raw_pattern",
                q(self.source.map_or(self.decoded, |s| &s.raw_pattern))
            ),
            ("decoded_pattern", q(self.decoded)),
            ("raw_flags", q(self.raw_flags)),
            ("flags", q(&flags(self.analysis.options.flags))),
            ("mode", q(mode(self.analysis.options.mode))),
            ("complexity", q(class)),
            ("degree", degree),
            ("certificate", cert),
            ("confidence", q(&format!("{:?}", f.confidence))),
            ("verified", f.verified),
            (
                "reason",
                f.reason.as_deref().map(q).unwrap_or_else(|| "null".into())
            ),
            ("witness", witness),
            ("samples", samples),
            ("observed_growth", growth),
            ("advice", q(&advice(f)))
        )
    }
}
struct Note<'a> {
    file: Option<&'a Path>,
    line: usize,
    column: usize,
    kind: String,
    message: String,
    fatal: bool,
}
fn location(file: Option<&Path>, line: usize, col: usize) -> String {
    file.map_or_else(String::new, |p| {
        format!("{}:{line}:{col}: ", safe(&p.to_string_lossy()))
    })
}
type Entry<'a> = (Pattern<'a>, &'a Finding);
pub struct Report<'a> {
    opt: &'a Options,
    scan: Option<&'a ScanReport>,
    patterns: usize,
    pub findings: Vec<Entry<'a>>,
    candidates: Vec<Entry<'a>>,
    notes: Vec<Note<'a>>,
}
impl<'a> Report<'a> {
    pub fn render(&self, format: OutputFormat) -> String {
        match format {
            OutputFormat::Text => self.text(),
            OutputFormat::Json => self.json(),
            OutputFormat::Sarif => self.sarif(),
            OutputFormat::Html => self.html(),
        }
    }

    pub fn direct(decoded: &'a str, analysis: &'a CheckReport, opt: &'a Options) -> Self {
        Self::build(
            opt,
            None,
            std::iter::once(Pattern {
                source: None,
                decoded,
                analysis,
                raw_flags: &opt.flags,
            }),
        )
    }
    pub fn scan(scan: &'a ScanReport, opt: &'a Options) -> Self {
        Self::build(
            opt,
            Some(scan),
            scan.occurrences.iter().map(|s| Pattern {
                source: Some(s),
                decoded: &s.decoded_pattern,
                raw_flags: &s.raw_flags,
                analysis: &s.analysis,
            }),
        )
    }
    fn build(
        opt: &'a Options,
        scan: Option<&'a ScanReport>,
        patterns: impl Iterator<Item = Pattern<'a>>,
    ) -> Self {
        let mut r = Self {
            opt,
            scan,
            patterns: 0,
            findings: vec![],
            candidates: vec![],
            notes: vec![],
        };
        if let Some(s) = scan {
            for d in &s.diagnostics {
                r.notes.push(Note {
                    file: Some(&d.file),
                    line: d.line,
                    column: d.column,
                    kind: if d.message.starts_with("scan_limit:") {
                        "LimitExceeded"
                    } else if d.fatal {
                        "IOError"
                    } else {
                        "ExtractionSkipped"
                    }
                    .into(),
                    message: d.message.clone(),
                    fatal: d.fatal,
                });
            }
        }
        for p in patterns {
            r.patterns += 1;
            for (items, dest) in [
                (&p.analysis.findings, &mut r.findings),
                (&p.analysis.candidates, &mut r.candidates),
            ] {
                dest.extend(
                    items
                        .iter()
                        .filter(|f| opt.include(f.complexity))
                        .map(|f| (p, f)),
                );
            }
            for d in &p.analysis.diagnostics {
                let (line, column) = p.source.map_or((1, 1), |s| {
                    d.span
                        .map_or((s.line, s.column), |span| s.position(span.start))
                });
                r.notes.push(Note {
                    file: p.source.map(|s| s.file.as_path()),
                    line,
                    column,
                    kind: format!("{:?}", d.kind),
                    message: d.message.clone(),
                    fatal: d.kind == DiagnosticKind::InternalError
                        || (scan.is_none() && d.kind == DiagnosticKind::ParseError),
                });
            }
        }
        for entries in [&mut r.findings, &mut r.candidates] {
            entries.sort_by_key(|(p, f)| (p.source.map(|s| (&s.file, s.line, s.column)), f.rule_id))
        }
        r.notes.sort_by_key(|n| (n.file, n.line, n.column));
        r
    }
    pub fn failed(&self) -> bool {
        self.notes.iter().any(|n| n.fatal)
    }
    fn mode(&self) -> &'static str {
        if self.scan.is_some() {
            "per occurrence"
        } else {
            mode(self.opt.check.mode)
        }
    }
    fn coverage(&self) -> String {
        let skipped = self.scan.map_or_else(
            || "{}".into(),
            |s| {
                format!(
                    "{{{}}}",
                    s.skipped
                        .iter()
                        .map(|(k, v)| format!("{}:{v}", q(k)))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            },
        );
        obj!(
            ("files_scanned", self.scan.map_or(0, |s| s.files_scanned)),
            ("patterns", self.patterns),
            ("mode", q(self.mode())),
            ("skipped", skipped),
            ("diagnostics", self.notes.len()),
            ("note", q(GAP))
        )
    }
    pub fn json(&self) -> String {
        let entries = |items: &[Entry]| array(items.iter().map(|(p, f)| p.properties(f)));
        let diagnostics = array(self.notes.iter().map(|n| {
            obj!(
                ("kind", q(&n.kind)),
                ("message", q(&n.message)),
                ("fatal", n.fatal),
                (
                    "file",
                    n.file
                        .map_or_else(|| "null".into(), |p| q(&p.to_string_lossy()))
                ),
                ("line", n.line),
                ("column", n.column)
            )
        }));
        let mut root = obj!(
            ("schema_version", q("1.0")),
            ("model", q(MODEL)),
            ("limits", limits(self.opt.check.max_steps)),
            ("coverage", self.coverage()),
            ("diagnostics", diagnostics),
            ("findings", entries(&self.findings))
        );
        if !self.opt.check.strict {
            root.pop();
            write!(root, ",\"candidates\":{}}}", entries(&self.candidates)).unwrap()
        }
        root
    }
    pub fn text(&self) -> String {
        let mut s = format!(
            "reproof  {MODEL}  mode {}  max steps per input {}\n",
            self.mode(),
            self.opt.check.max_steps
        );
        for (p, f) in self.findings.iter().chain(&self.candidates) {
            if let Some(o) = p.source {
                s.push_str(&location(Some(&o.file), o.line, o.column))
            }
            let (class, degree) = complexity(f);
            write!(
                s,
                "{} {} {}{} {class}",
                f.rule_id,
                severity(f),
                mode(p.analysis.options.mode),
                if p.source.is_some_and(|o| o.assumed_search) {
                    " (assumed)"
                } else {
                    ""
                }
            )
            .unwrap();
            if degree != "null" {
                write!(s, " O(n^{degree})").unwrap()
            }
            writeln!(s, " {:?}  {:?}", f.confidence, p.decoded).unwrap();
            write!(s, "  Witness: {}\n  VM steps:", f.witness.formula()).unwrap();
            for sample in &f.samples {
                write!(
                    s,
                    "  k={} {} ({:?})",
                    sample.k, sample.steps, sample.outcome
                )
                .unwrap()
            }
            writeln!(s, "\n  {}", advice(f)).unwrap();
        }
        for n in &self.notes {
            writeln!(
                s,
                "{}{}: {}",
                location(n.file, n.line, n.column),
                n.kind,
                safe(&n.message)
            )
            .unwrap()
        }
        if let Some(scan) = self.scan {
            writeln!(
                s,
                "Files scanned: {}  Skipped: {:?}",
                scan.files_scanned, scan.skipped
            )
            .unwrap();
            if scan.suppressed > 0 {
                writeln!(s, "Suppressed: {}", scan.suppressed).unwrap();
            }
        }
        write!(
            s,
            "Patterns: {}  Findings: {}  Candidates: {}  Diagnostics: {}\n{GAP}",
            self.patterns,
            self.findings.len(),
            self.candidates.len(),
            self.notes.len()
        )
        .unwrap();
        s
    }
    pub fn sarif(&self) -> String {
        let rules = array(
            [
                ("REDO-001", "ExponentialReDoS", "Exponential", EXP),
                ("REDO-002", "PolynomialReDoS", "Polynomial", POLY),
            ]
            .into_iter()
            .map(|(id, name, class, help)| {
                let description = format!(
                    "{class} backtracking on rejected inputs in the reference VM (CWE-1333)."
                );
                obj!(
                    ("id", q(id)),
                    ("name", q(name)),
                    (
                        "shortDescription",
                        obj!(("text", q(&format!("{class} ReDoS"))))
                    ),
                    ("fullDescription", obj!(("text", q(&description)))),
                    ("help", obj!(("text", q(help)))),
                    (
                        "properties",
                        obj!(("tags", r#"["security","external/cwe/cwe-1333"]"#))
                    )
                )
            }),
        );
        let driver = obj!(
            ("name", q("reproof")),
            ("version", q(env!("CARGO_PKG_VERSION"))),
            ("rules", rules)
        );
        let results = array(self.findings.iter().map(|(p, f)| {
            let level = if f.severity == Severity::Medium {
                "warning"
            } else {
                "error"
            };
            let mut result = obj!(
                ("ruleId", q(f.rule_id)),
                ("level", q(level)),
                (
                    "message",
                    obj!((
                        "text",
                        q(&format!("{} backtracking. {}", complexity(f).0, advice(f)))
                    ))
                ),
                ("properties", p.properties(f))
            );
            if let Some(o) = p.source {
                let region = obj!(
                    ("startLine", o.line),
                    ("startColumn", o.column),
                    ("endLine", o.end_line),
                    ("endColumn", o.end_column)
                );
                let physical = obj!(
                    ("artifactLocation", obj!(("uri", q(&uri(&o.file))))),
                    ("region", region)
                );
                result.pop();
                write!(
                    result,
                    ",\"locations\":[{}]}}",
                    obj!(("physicalLocation", physical))
                )
                .unwrap()
            }
            result
        }));
        let notes = array(self.notes.iter().map(|n| {
            let text = format!(
                "{}{}: {}",
                location(n.file, n.line, n.column),
                n.kind,
                n.message
            );
            obj!(
                ("level", q(if n.fatal { "error" } else { "warning" })),
                // SARIF interprets braces in message text as placeholders.
                (
                    "message",
                    obj!(("text", q(&text.replace('{', "{{").replace('}', "}}"))))
                )
            )
        }));
        let invocation = obj!(
            ("executionSuccessful", !self.failed()),
            ("toolExecutionNotifications", notes)
        );
        let run = obj!(
            ("columnKind", q("unicodeCodePoints")),
            ("tool", obj!(("driver", driver))),
            ("results", results),
            ("invocations", format!("[{invocation}]")),
            (
                "properties",
                obj!(
                    ("coverage", self.coverage()),
                    ("model", q(MODEL)),
                    ("limits", limits(self.opt.check.max_steps))
                )
            )
        );
        const SCHEMA: &str =
            "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json";
        obj!(
            ("version", q("2.1.0")),
            ("$schema", q(SCHEMA)),
            ("runs", format!("[{run}]"))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drive_uri() {
        assert_eq!(
            encode_uri(br"C:\a b\file.js", true, true),
            "file:///C:/a%20b/file.js"
        );
        assert_eq!(encode_uri(b"C:a:b", false, false), "C%3Aa%3Ab");
    }
    #[test]
    fn windows_and_native_uris() {
        for (path, absolute, expected) in [
            (
                r"\\server\share\a %?#.js",
                true,
                "file://server/share/a%20%25%3F%23.js",
            ),
            ("//server/share/x", true, "file://server/share/x"),
            (
                r"\\?\UNC\server\share\λ",
                true,
                "file://server/share/%CE%BB",
            ),
            (r"\\?\D:\a\b", true, "file:///D:/a/b"),
            (r"D:foo\bar", false, "D%3Afoo/bar"),
            (r".\a%20b", false, "./a%2520b"),
        ] {
            assert_eq!(encode_uri(path.as_bytes(), absolute, true), expected);
        }
        assert_eq!(
            encode_uri(b"/a\\b/\xff\x01", true, false),
            "file:///a%5Cb/%FF%01"
        );
    }
    #[test]
    fn escape_controls() {
        for c in ('\0'..='\x1f').chain('\u{7f}'..='\u{9f}') {
            let s = c.to_string();
            assert_eq!(q(&s), format!("\"\\u{:04x}\"", c as u32));
            assert!(!safe(&s).contains(c));
        }
        assert_eq!(q("\"\\λ"), "\"\\\"\\\\λ\"");
    }
}
