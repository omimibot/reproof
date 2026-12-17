#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! Detect excessive regex backtracking on rejected inputs and reproduce it locally.
//!
//! Use [`check_pattern`] for a decoded regex or [`scan_paths`] for source files.
//! Both return reports, including diagnostics for incomplete analysis. The crate
//! uses only the Rust standard library, has zero external dependencies, and
//! supports Rust 1.75 and later.
//!
//! Repeats accept an omitted lower bound, so `{,3}` means `{0,3}`. Verbose
//! mode (`(?x)` or [`Flags::verbose`]) ignores unescaped ASCII whitespace
//! and `#` comments outside character classes. The scanner recognizes
//! Python `re.VERBOSE`, ASCII bytes literals, and adjacent string literals.
//! It also joins literal strings separated by `+` in Python, Java, JavaScript,
//! TypeScript and C#, preserving source locations across the joins. PHP
//! `preg_*` calls use delimited patterns. Scans honor `reproof:ignore` comments
//! by default. Set [`ScanOptions::respect_ignores`] to false to bypass them.
//!
//! # Check a pattern
//!
//! ```
//! use reproof::{check_pattern, CheckOptions, Complexity, Outcome};
//!
//! let report = check_pattern("^(a+)+$", CheckOptions::default());
//! assert!(report.diagnostics.is_empty());
//! assert!(report.has_findings());
//! let finding = &report.findings[0];
//! assert_eq!(finding.complexity, Complexity::Exponential);
//! let sample = &finding.samples[0];
//! let input = finding.witness.expand(sample.k).unwrap();
//! assert_eq!(input.chars().count(), sample.length);
//! assert_eq!(sample.outcome, Outcome::Reject);
//! ```
//!
//! # Scan source files
//!
//! ```
//! use reproof::{scan_paths, ScanOptions};
//!
//! # fn main() -> std::io::Result<()> {
//! let file = std::env::temp_dir().join(format!("reproof-{}.py", std::process::id()));
//! let mut source = std::fs::OpenOptions::new().write(true).create_new(true).open(&file)?;
//! std::io::Write::write_all(&mut source, b"import re\nre.compile(r'^(a+)+$')\n")?;
//! drop(source);
//! let report = scan_paths(std::slice::from_ref(&file), &ScanOptions::default());
//! std::fs::remove_file(file)?;
//! assert!(report.diagnostics.is_empty());
//! assert!(report.has_findings());
//! let (location, finding) = report.findings().next().unwrap();
//! assert_eq!(location.line, 2);
//! assert_eq!(finding.rule_id, "REDO-001");
//! # Ok(()) }
//! ```
//!
//! # Model and limits
//!
//! The parser compiles a Thompson automaton. Paths consuming the same text
//! reveal exponential ambiguity or chains of polynomial ambiguity. A subset
//! simulation checks rejection, then a bounded backtracking VM measures work
//! as the repeated portions of a [`Witness`] grow. Only verified families
//! appear in [`CheckReport::findings`].
//!
//! The `scalar-ascii-v1` [`MODEL`] consumes Unicode scalars but uses ASCII for
//! shorthand classes, word boundaries and case folding. Dot excludes LF by
//! default. Search can restart at successive positions, unlike anchored modes.
//! Host engines can differ. The lexical scanner neither executes source code
//! nor resolves arbitrary expressions. Inspect both scan and pattern diagnostics
//! for missed coverage, unsupported features and [`LIMITS`]. An empty findings
//! list does not guarantee safety.

/// Report formats accepted by the `check` and `scan` commands.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable terminal output.
    #[default]
    Text,
    /// Structured JSON report.
    Json,
    /// SARIF 2.1.0 report.
    Sarif,
    /// Self-contained, interactive HTML report.
    Html,
}

mod analyzer;
mod ast;
mod charset;
mod nfa;
mod parser;
mod scanner;
mod vm;
mod witness;

pub use analyzer::{Relation, Word};
pub use ast::{Flags, Span};
pub use charset::MintermId;
pub use nfa::EdgeId;
pub use scanner::{scan_paths, Language, Occurrence, ScanDiagnostic, ScanOptions, ScanReport};
/// Fixed ceilings shared across candidates for one pattern. The VM step
/// budget is supplied separately in [`CheckOptions`] and applies per input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// UTF-8 bytes in the decoded pattern.
    pub pattern_bytes: usize,
    /// Parser nesting depth.
    pub nesting: usize,
    /// Instructions in the compiled program.
    pub instructions: usize,
    /// Distinct character classes in the partitioned alphabet.
    pub minterms: usize,
    /// Contextual automaton states.
    pub states: usize,
    /// Character-consuming transitions, including parallel edges.
    pub consuming_edges: usize,
    /// Vertices explored in ambiguity products.
    pub product_vertices: usize,
    /// Edges explored in ambiguity products.
    pub product_edges: usize,
    /// Charged static analysis operations per pattern.
    pub operations: usize,
    /// Estimated working memory in bytes.
    pub scratch_bytes: usize,
    /// State subsets explored during rejection checks.
    pub subsets: usize,
    /// Unicode scalars in a candidate rejecting suffix.
    pub suffix_scalars: usize,
    /// Suffixes tried during witness synthesis.
    pub suffix_candidates: usize,
    /// Unicode scalars in one expanded witness.
    pub input_scalars: usize,
    /// Simultaneous backtracking frames.
    pub frames: usize,
    /// Replay samples across all candidate families.
    pub samples: usize,
}
/// Resource ceilings used by the analyzer and [`Witness::expand`].
pub const LIMITS: Limits = Limits {
    pattern_bytes: 16_384,
    nesting: 128,
    instructions: 4_096,
    minterms: 4_096,
    states: 16_384,
    consuming_edges: 100_000,
    product_vertices: 100_000,
    product_edges: 500_000,
    operations: 2_000_000,
    scratch_bytes: 67_108_864,
    subsets: 4_096,
    suffix_scalars: 4,
    suffix_candidates: 256,
    input_scalars: 65_536,
    frames: 65_536,
    samples: 24,
};
/// Versioned name of the reference matching semantics.
pub const MODEL: &str = "scalar-ascii-v1";
/// Where the reference VM may start and finish matching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MatchMode {
    #[default]
    /// Try successive start positions until a match succeeds (default).
    Search,
    /// Require a match starting at the first scalar.
    MatchAtStart,
    /// Require a match covering the entire input.
    FullMatch,
}
/// Options for a single pattern. Defaults to search with 200,000 steps per input.
#[derive(Debug, Clone, Copy)]
pub struct CheckOptions {
    /// Required match extent.
    pub mode: MatchMode,
    /// Initial flags before any inline overrides.
    pub flags: Flags,
    /// Maximum charged steps per input, including every search restart.
    pub max_steps: usize,
    /// Omit unverified candidates while retaining diagnostics.
    pub strict: bool,
}
impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            mode: MatchMode::Search,
            flags: Flags::default(),
            max_steps: 200_000,
            strict: false,
        }
    }
}
/// Reason analysis could not complete normally.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum DiagnosticKind {
    /// Malformed pattern syntax.
    ParseError,
    /// A construct outside the model excludes the entire pattern.
    UnsupportedFeature,
    /// A static or replay budget ran out.
    LimitExceeded,
    /// Evidence was insufficient to verify a family.
    Inconclusive,
    /// Certificate validation or VM replay contradicted the analysis.
    InternalError,
}
/// A coverage gap or failure for one decoded pattern.
#[derive(Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Category of the problem.
    pub kind: DiagnosticKind,
    /// Affected pattern bytes, if localized.
    pub span: Option<Span>,
    /// Human-readable explanation.
    pub message: String,
}
impl Diagnostic {
    fn new(kind: DiagnosticKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            span: None,
            message: msg.into(),
        }
    }
    fn limit(phase: &str, n: usize) -> Self {
        Self::new(
            DiagnosticKind::LimitExceeded,
            format!("{phase} limit ({n})"),
        )
    }
    fn internal() -> Self {
        Self::new(
            DiagnosticKind::InternalError,
            "certificate or replay disagreement",
        )
    }
}
type Result<T> = std::result::Result<T, Diagnostic>;
/// Backtracking growth on a rejecting input family.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Complexity {
    /// Multiple paths can consume the same word on each repetition.
    Exponential,
    /// Ambiguous transfers yield polynomial growth.
    Polynomial {
        /// Exponent of the input length in the polynomial growth bound.
        degree: usize,
    },
}
/// Impact ranking derived from the growth class.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Severity {
    /// Quadratic growth.
    Medium,
    /// Polynomial growth of degree three or higher.
    High,
    /// Exponential growth.
    Critical,
}
/// Evidence supporting a reported family.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Confidence {
    /// Structural and rejection checks passed and replay confirmed growth.
    Proven,
    /// Replay evidence is incomplete. See [`Finding::reason`].
    StaticOnly,
}
/// One repeated segment of a [`Witness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Text repeated for each iteration.
    pub pump: String,
    /// Text appended once after all repetitions of this segment.
    pub connector: String,
}
/// Append each pump k times followed by its connector, then the suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    /// Fixed text before the first block.
    pub prefix: String,
    /// Segments in input order, all using the same repetition count.
    pub blocks: Vec<Block>,
    /// Fixed ending chosen to force rejection.
    pub suffix: String,
}
/// Result of a bounded VM execution.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Outcome {
    /// The input matched in the requested mode.
    Match,
    /// All matching paths failed.
    Reject,
    /// A resource limit interrupted matching.
    Exhausted,
}
/// Measurements from one reference VM execution.
#[derive(Debug, PartialEq, Eq)]
pub struct VmSample {
    /// Repetition count used in every block.
    pub k: usize,
    /// Input length in Unicode scalars.
    pub length: usize,
    /// Charged VM steps, including search restarts.
    pub steps: usize,
    /// Maximum live backtracking frames.
    pub peak_stack: usize,
    /// How execution ended.
    pub outcome: Outcome,
}
/// A backtracking family and its evidence. Check [`Self::verified`] for candidates.
#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    /// Stable identifier, REDO-001 for exponential or REDO-002 for polynomial.
    pub rule_id: &'static str,
    /// Impact corresponding to the growth rate.
    pub severity: Severity,
    /// Growth class established by the certificate.
    pub complexity: Complexity,
    /// Whether a certificate loop advances the search start position.
    pub search_restart: bool,
    /// Ordered automaton relations demonstrating ambiguity.
    pub certificate: Vec<Relation>,
    /// Strength of the available evidence.
    pub confidence: Confidence,
    /// Whether all checks including replay passed.
    pub verified: bool,
    /// Compact description of the rejecting inputs.
    pub witness: Witness,
    /// Replay measurements in execution order.
    pub samples: Vec<VmSample>,
    /// Explanation when replay could not confirm the family.
    pub reason: Option<String>,
}
/// Results for one decoded pattern. Empty findings alone do not establish safety.
#[derive(Debug)]
pub struct CheckReport {
    /// Resource ceilings in effect.
    pub limits: Limits,
    /// Reference dialect identifier.
    pub model: &'static str,
    /// Matching and verification settings used.
    pub options: CheckOptions,
    /// Families with structural, rejection and replay evidence.
    pub findings: Vec<Finding>,
    /// Incomplete replay evidence. Omitted in strict mode.
    pub candidates: Vec<Finding>,
    /// Coverage gaps, including unsupported syntax and exhausted budgets.
    pub diagnostics: Vec<Diagnostic>,
}

impl CheckReport {
    /// Returns true if at least one family passed verification.
    pub fn has_findings(&self) -> bool {
        !self.findings.is_empty()
    }
}

impl Witness {
    /// Materialize the prefix, each pump repeated `k` times followed by its
    /// connector, then the suffix. Returns `None` on arithmetic overflow or
    /// above [`LIMITS`]'s 65,536 Unicode scalars, before allocating the result.
    pub fn expand(&self, k: usize) -> Option<String> {
        let mut len = self
            .prefix
            .chars()
            .count()
            .checked_add(self.suffix.chars().count())?;
        for b in &self.blocks {
            len = len
                .checked_add(b.pump.chars().count().checked_mul(k)?)?
                .checked_add(b.connector.chars().count())?;
        }
        if len > LIMITS.input_scalars {
            return None;
        }
        let mut input = String::with_capacity(len);
        input.push_str(&self.prefix);
        for b in &self.blocks {
            if !b.pump.is_empty() {
                for _ in 0..k {
                    input.push_str(&b.pump);
                }
            }
            input.push_str(&b.connector);
        }
        input.push_str(&self.suffix);
        Some(input)
    }

    /// Format the family with quoted, escaped literals and a shared count `k`,
    /// for example `"a" + "aa" * k + "!"`. Empty literals are omitted.
    pub fn formula(&self) -> String {
        let mut terms = Vec::new();
        if !self.prefix.is_empty() {
            terms.push(format!("{:?}", self.prefix));
        }
        for b in &self.blocks {
            if !b.pump.is_empty() {
                terms.push(format!("{:?} * k", b.pump));
            }
            if !b.connector.is_empty() {
                terms.push(format!("{:?}", b.connector));
            }
        }
        if !self.suffix.is_empty() || terms.is_empty() {
            terms.push(format!("{:?}", self.suffix));
        }
        terms.join(" + ")
    }
}

#[derive(Default)]
struct Budget {
    phase: &'static str,
    ops: usize,
    bytes: usize,
    vertices: usize,
    edges: usize,
    samples: usize,
    replay_steps: usize,
}
impl Budget {
    fn charge(&mut self, n: usize) -> Result<()> {
        self.ops = self.ops.saturating_add(n);
        if self.ops > LIMITS.operations {
            return Err(Diagnostic::limit(
                &format!("{} shared operations", self.phase),
                LIMITS.operations,
            ));
        }
        Ok(())
    }
    // Conservative reservation, including capacity growth and hash table slack.
    fn reserve(&mut self, n: usize) -> Result<()> {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > LIMITS.scratch_bytes {
            return Err(Diagnostic::limit(
                &format!("{} scratch bytes", self.phase),
                LIMITS.scratch_bytes,
            ));
        }
        Ok(())
    }
}

/// Analyze a single decoded pattern. Only verified families appear in findings.
/// Inspect [`CheckReport::diagnostics`] for incomplete coverage even when
/// [`CheckReport::findings`] is empty. Pass the regex without source string
/// delimiters or host-language escaping. Unsupported constructs exclude the
/// entire pattern. See [`CheckOptions`] for mode, flags and replay limits.
pub fn check_pattern(
    pattern: &str,
    options: impl std::borrow::Borrow<CheckOptions>,
) -> CheckReport {
    check_metered(pattern, *options.borrow()).0
}

fn check_metered(pattern: &str, options: CheckOptions) -> (CheckReport, usize) {
    let mut budget = Budget::default();
    let mut report = CheckReport {
        limits: LIMITS,
        model: MODEL,
        options,
        findings: vec![],
        diagnostics: vec![],
        candidates: vec![],
    };
    if let Err(e) = check(pattern, &mut report, &mut budget) {
        report.diagnostics.push(e)
    }
    (report, budget.ops.saturating_add(budget.replay_steps))
}
fn check(pattern: &str, report: &mut CheckReport, b: &mut Budget) -> Result<()> {
    let o = report.options;
    b.phase = "parser";
    // Fixed workspace for the program, DFS stacks, and transient vectors.
    b.reserve(2 << 20)?;
    let ast = parser::parse(pattern, o.flags, b)?;
    let p = nfa::Program::compile(&ast)?;
    b.phase = "alphabet";
    let a = charset::Alphabet::build(&ast.predicates, b)?;
    drop(ast);
    b.phase = "consuming graph";
    let g = nfa::Graph::build(&p, &a, o.mode, b)?;
    let retained = b.bytes;
    b.phase = "ambiguity analysis";
    let certs = analyzer::analyze(&g, a.reps.len(), b)?;
    // The work graph and products have been dropped. Reserve the live
    // replay frames, input and guard slots before evaluating families.
    b.phase = "witness construction";
    b.bytes = retained;
    b.reserve(2 << 20)?;
    for cert in &certs {
        b.reserve(cert.bytes())?;
    }
    let mut skipped = false;
    for cert in certs {
        let retained = b.bytes;
        let family = witness::family(&g, &a, &cert, b)?;
        b.bytes = retained;
        let Some(witness) = family else {
            skipped = true;
            continue;
        };
        b.reserve(
            witness.prefix.capacity()
                + witness.suffix.capacity()
                + witness.blocks.capacity() * std::mem::size_of::<Block>()
                + witness
                    .blocks
                    .iter()
                    .map(|block| block.pump.capacity() + block.connector.capacity())
                    .sum::<usize>(),
        )?;
        let complexity = cert.complexity;
        let (samples, reason) = vm::verify(&p, &a, o, &witness, complexity, b)?;
        let verified = reason.is_none();
        let (rule_id, severity) = match complexity {
            Complexity::Exponential => ("REDO-001", Severity::Critical),
            Complexity::Polynomial { degree: 2 } => ("REDO-002", Severity::Medium),
            Complexity::Polynomial { .. } => ("REDO-002", Severity::High),
        };
        let finding = Finding {
            rule_id,
            severity,
            complexity,
            search_restart: cert.chain.iter().any(|r| g.search_states.contains(&r.root)),
            certificate: cert.chain,
            confidence: if verified {
                Confidence::Proven
            } else {
                Confidence::StaticOnly
            },
            verified,
            witness,
            samples,
            reason: reason.as_ref().map(|r| r.message.clone()),
        };
        if let Some(e) = reason {
            report.diagnostics.push(e);
            if !o.strict {
                report.candidates.push(finding)
            }
            if b.samples >= LIMITS.samples {
                break;
            }
        } else {
            report.findings.push(finding);
            break;
        }
    }
    if skipped && report.findings.is_empty() {
        report.diagnostics.push(Diagnostic::new(
            DiagnosticKind::Inconclusive,
            "no universally rejecting suffix found",
        ))
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn classifications() {
        for (pat, c) in [
            ("(a+)+$", Complexity::Exponential),
            ("(a|a)+$", Complexity::Exponential),
            ("(a|aa)+$", Complexity::Exponential),
            ("^[a-z]+[A-Za-z0-9]*$", Complexity::Polynomial { degree: 2 }),
            ("^a*a*a*$", Complexity::Polynomial { degree: 3 }),
        ] {
            let r = check_pattern(pat, CheckOptions::default());
            assert_eq!(r.findings.len(), 1, "{pat} {r:?}");
            let f = &r.findings[0];
            assert_eq!(f.complexity, c);
            assert_eq!(f.confidence, Confidence::Proven);
            assert!(f.verified);
            assert_eq!(
                f.rule_id,
                if c == Complexity::Exponential {
                    "REDO-001"
                } else {
                    "REDO-002"
                }
            );
        }
    }
    #[test]
    fn controls() {
        for pat in [
            "^[a-z][A-Za-z0-9]*$",
            r"^\d{4}-\d{2}-\d{2}$",
            "^a+$",
            "(a|a)+",
        ] {
            let r = check_pattern(pat, CheckOptions::default());
            assert!(r.findings.is_empty(), "{pat} {r:?}");
            assert!(
                r.diagnostics
                    .iter()
                    .all(|d| d.kind == DiagnosticKind::Inconclusive),
                "{r:?}"
            )
        }
    }
}

#[cfg(test)]
mod coverage {
    use super::*;
    #[test]
    fn exclusion_is_whole_pattern() {
        for pat in [
            r"\1",
            r"(a+\1)+$",
            r"\k<x>",
            r"\g{-2}",
            r"(?P=x)",
            r"(?=a)",
            r"(?!a)",
            r"(?<!b)",
            r"(?<=a)",
            r"(?>a+)+$",
            r"(?R)",
            r"(?1)",
            r"(?&name)",
            r"(?(1)a|b)",
            r"(?u)",
            r"(?q:a)",
            r"[a&&b]",
            r"[a--b]",
            r"[a~~b]",
            r"[a||b]",
            "a++",
            "a*+",
            "a?+",
            "a{1,3}+",
        ] {
            let r = check_pattern(&["(a|a)+$", pat].concat(), CheckOptions::default());
            assert!(
                r.findings.is_empty() && r.candidates.is_empty(),
                "{pat} {r:?}"
            );
            let d = &r.diagnostics[0];
            assert_eq!(d.kind, DiagnosticKind::UnsupportedFeature, "{pat} {d:?}");
            assert!(d.span.is_some() && !d.message.is_empty());
        }
    }
    #[test]
    fn truncation() {
        for strict in [false, true] {
            let r = check_pattern(
                "^(a|a)+$",
                CheckOptions {
                    max_steps: 5,
                    strict,
                    ..Default::default()
                },
            );
            assert!(r.findings.is_empty());
            assert_eq!(r.diagnostics[0].kind, DiagnosticKind::LimitExceeded);
            if strict {
                assert!(r.candidates.is_empty())
            } else {
                let f = &r.candidates[0];
                assert_eq!(f.confidence, Confidence::StaticOnly);
                assert!(!f.verified);
                assert_eq!(f.samples[0].steps, 5);
                assert_eq!(f.samples[0].outcome, Outcome::Exhausted);
            }
        }
    }
    #[test]
    fn modes_and_chains() {
        for (pat, mode, d) in [
            ("a+$", MatchMode::Search, 2),
            ("a+$", MatchMode::MatchAtStart, 0),
            ("(a|a)+", MatchMode::FullMatch, 1),
            ("^(a|aa)+$", MatchMode::Search, 1),
            (r"^(a|a)+?$", MatchMode::Search, 1),
            (r"^\Aa+\b\Ba+$", MatchMode::Search, 0),
            (r"^a*a*xb*b*$", MatchMode::MatchAtStart, 3),
        ] {
            let r = check_pattern(
                pat,
                CheckOptions {
                    mode,
                    max_steps: 1_000_000,
                    ..Default::default()
                },
            );
            let c = match d {
                0 => None,
                1 => Some(Complexity::Exponential),
                degree => Some(Complexity::Polynomial { degree }),
            };
            assert_eq!(r.findings.first().map(|f| f.complexity), c, "{pat} {r:?}");
            if d == 3 {
                assert_eq!(r.findings[0].witness.blocks.len(), 2);
                let capped = check_pattern(
                    pat,
                    CheckOptions {
                        mode,
                        ..Default::default()
                    },
                );
                assert!(capped.findings.is_empty());
                assert_eq!(capped.candidates[0].confidence, Confidence::StaticOnly);
            }
        }
    }
    #[test]
    fn resource_limits() {
        for pat in [
            "a{4096}",
            "(?:a{1000}){4294967295}",
            "(|){24}b",
            &"a|".repeat(900),
        ] {
            let r = check_pattern(pat, CheckOptions::default());
            assert!(r.findings.is_empty());
            assert_eq!(
                r.diagnostics[0].kind,
                DiagnosticKind::LimitExceeded,
                "{r:?}"
            )
        }
        assert!(Budget::default().reserve((64 << 20) + 1).is_err());
        assert!(Budget::default().charge(2_000_001).is_err());
    }
}
