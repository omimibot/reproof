//! Lexical extraction only. No host parser, evaluation or regex engine.
use crate::{check_metered, CheckOptions, CheckReport, Flags, MatchMode, Span};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_FILE: u64 = 4 << 20;
/// Source syntax used for lexical extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// Python regex calls and string literals.
    Python,
    /// JavaScript literals and RegExp constructors.
    JavaScript,
    /// TypeScript using JavaScript regex syntax.
    TypeScript,
    /// Java string patterns such as Pattern.compile arguments.
    Java,
    /// Ruby regex literals and Regexp constructors.
    Ruby,
    /// PHP preg functions with delimited PCRE patterns.
    Php,
    /// C# Regex constructors and static methods.
    CSharp,
}
use Language::*;
impl Language {
    fn detect(p: &Path) -> Option<Self> {
        Some(match p.extension()?.to_str()? {
            "py" => Python,
            "js" | "mjs" | "cjs" | "jsx" => JavaScript,
            "ts" | "tsx" => TypeScript,
            "java" => Java,
            "rb" => Ruby,
            "php" | "phtml" => Php,
            "cs" => CSharp,
            _ => return None,
        })
    }
    fn js(self) -> bool {
        matches!(self, JavaScript | TypeScript)
    }
}
/// Settings shared by every input to [`scan_paths`].
#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// None selects the adapter by file extension.
    pub language: Option<Language>,
    /// VM step budget per replay input.
    pub max_steps: usize,
    /// Suppress unverified candidates in each pattern report.
    pub strict: bool,
    /// Honor reproof:ignore comments on or immediately before a pattern line.
    pub respect_ignores: bool,
}
impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            language: None,
            max_steps: CheckOptions::default().max_steps,
            strict: false,
            respect_ignores: true,
        }
    }
}
/// A literal pattern with one-based source coordinates and its analysis.
#[derive(Debug)]
pub struct Occurrence {
    /// Source file containing the literal.
    pub file: PathBuf,
    /// First line of the literal payload.
    pub line: usize,
    /// First payload column, counted in Unicode scalars.
    pub column: usize,
    /// Line at the exclusive end of the payload.
    pub end_line: usize,
    /// Scalar column at the exclusive end of the payload.
    pub end_column: usize,
    /// Adapter that extracted this pattern.
    pub language: Language,
    /// Recognized call or literal syntax.
    pub api: String,
    /// Source from the first payload start to the last payload end, including joins.
    pub raw_pattern: String,
    /// Pattern after source-language escape decoding.
    pub decoded_pattern: String,
    /// One absolute source byte span per decoded byte.
    pub source_map: Vec<Span>,
    /// Absolute byte offset of the first payload character in the file.
    pub payload_start: usize,
    /// Flag spelling in the source.
    pub raw_flags: String,
    /// Flags translated into reference semantics.
    pub flags: Flags,
    /// Matching extent inferred from the API.
    pub mode: MatchMode,
    /// Whether search was assumed because the eventual use is unknown.
    pub assumed_search: bool,
    /// Analysis of the decoded pattern, including its diagnostics.
    pub analysis: CheckReport,
}
impl Occurrence {
    /// Translate a decoded byte offset to a one-based source (line, column).
    /// Offsets at or beyond the payload map to its exclusive end.
    /// Invalid manually edited source spans also map to the end.
    pub fn position(&self, offset: usize) -> (usize, usize) {
        let prefix = self
            .source_map
            .get(offset)
            .and_then(|span| span.start.checked_sub(self.payload_start))
            .and_then(|start| self.raw_pattern.get(..start));
        prefix.map_or((self.end_line, self.end_column), |s| {
            advance(self.line, self.column, s, self.language)
        })
    }
}
/// A traversal or extraction problem, separate from pattern diagnostics.
#[derive(Debug)]
pub struct ScanDiagnostic {
    /// Affected path.
    pub file: PathBuf,
    /// One-based source line, or one for file errors.
    pub line: usize,
    /// One-based scalar column, or one for file errors.
    pub column: usize,
    /// Description of the problem.
    pub message: String,
    /// Whether an input failed to scan.
    pub fatal: bool,
}
/// Aggregate results in deterministic source order.
#[derive(Debug, Default)]
pub struct ScanReport {
    /// Extracted literals with per-pattern results.
    pub occurrences: Vec<Occurrence>,
    /// File and extraction problems encountered during traversal.
    pub diagnostics: Vec<ScanDiagnostic>,
    /// Files processed by a language adapter.
    pub files_scanned: usize,
    /// Verified findings removed by inline comments.
    pub suppressed: usize,
    /// Counts grouped by reason for skipping an input.
    pub skipped: BTreeMap<&'static str, usize>,
    /// Includes skipped inputs for output collision checks.
    pub inputs: Vec<PathBuf>,
}
impl ScanReport {
    /// Returns true if at least one extracted pattern has a verified finding.
    pub fn has_findings(&self) -> bool {
        self.occurrences.iter().any(|o| o.analysis.has_findings())
    }

    /// Iterate over verified findings paired with their source occurrences.
    pub fn findings(&self) -> impl Iterator<Item = (&Occurrence, &crate::Finding)> {
        self.occurrences
            .iter()
            .flat_map(|o| o.analysis.findings.iter().map(move |f| (o, f)))
    }

    fn skip(&mut self, reason: &'static str) {
        *self.skipped.entry(reason).or_default() += 1;
    }
    fn error(&mut self, p: &Path, op: &'static str, e: io::Error) {
        self.skip(op);
        self.diagnostics.push(ScanDiagnostic {
            file: p.into(),
            line: 1,
            column: 1,
            message: format!("{op}: {e}"),
            fatal: true,
        });
    }
}
// Account across files, including skipped paths, warnings and strict-mode
// replays. Check work between patterns so each analysis keeps its own limits.
struct ScanBudget {
    bytes: usize,
    work: usize,
}
impl ScanBudget {
    fn charge(&mut self, bytes: usize, work: usize) -> bool {
        self.bytes = self.bytes.saturating_sub(bytes);
        self.work = self.work.saturating_sub(work);
        self.bytes != 0 && self.work != 0
    }
    fn path(&mut self, p: &Path) -> bool {
        self.charge(384 + 4 * p.as_os_str().len(), 0)
    }
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT includes junctions.
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

/// Scan files and directories once per canonical path, skipping symlinks.
/// Files over 4 MiB, binaries and common build directories are skipped.
/// A scan stops with a fatal diagnostic at 64 MiB of estimated path and
/// report storage or 100 million analysis operations and replay steps.
/// See [`ScanReport::skipped`] and [`ScanReport::diagnostics`] for coverage.
/// Pattern diagnostics are stored separately in [`Occurrence::analysis`].
pub fn scan_paths(paths: &[PathBuf], options: &ScanOptions) -> ScanReport {
    scan(
        paths,
        options,
        ScanBudget {
            bytes: 64 << 20,
            work: 100_000_000,
        },
    )
}

fn scan(paths: &[PathBuf], options: &ScanOptions, mut budget: ScanBudget) -> ScanReport {
    let mut out = ScanReport::default();
    let exhausted = |out: &mut ScanReport, path: &Path| {
        out.error(
            path,
            "scan_limit",
            io::Error::other("aggregate scan budget exhausted, coverage incomplete"),
        );
    };
    for path in paths {
        if !budget.path(path) {
            exhausted(&mut out, path);
            return out;
        }
    }
    let mut seen = HashSet::new();
    let mut pending = paths.to_vec();
    pending.sort_by(|a, b| b.cmp(a));
    while let Some(p) = pending.pop() {
        if let Err((op, e)) = visit(&p, options, &mut pending, &mut seen, &mut out, &mut budget) {
            out.error(&p, op, e)
        }
        if budget.bytes == 0 || budget.work == 0 {
            exhausted(&mut out, &p);
            break;
        }
    }
    out.occurrences
        .sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
    out.diagnostics
        .sort_by(|a, b| (&a.file, a.line, a.column).cmp(&(&b.file, b.line, b.column)));
    out
}
fn visit(
    p: &Path,
    options: &ScanOptions,
    pending: &mut Vec<PathBuf>,
    seen: &mut HashSet<PathBuf>,
    out: &mut ScanReport,
    budget: &mut ScanBudget,
) -> Result<(), (&'static str, io::Error)> {
    let meta = fs::symlink_metadata(p).map_err(|e| ("metadata", e))?;
    if is_link(&meta) {
        out.skip("symlink");
        return Ok(());
    }
    if !seen.insert(p.canonicalize().map_err(|e| ("canonicalize", e))?) {
        return Ok(());
    }
    if meta.is_dir() {
        if matches!(
            p.file_name().and_then(|x| x.to_str()),
            Some(".git" | "target" | "node_modules" | ".venv" | "dist" | "build")
        ) {
            out.skip("ignored_directory");
            return Ok(());
        }
        let base = pending.len();
        for entry in fs::read_dir(p).map_err(|e| ("read_dir", e))? {
            match entry {
                Ok(child) => {
                    let path = child.path();
                    if !budget.path(&path) {
                        return Ok(());
                    }
                    pending.push(path);
                }
                Err(e) => {
                    if !budget.path(p) {
                        return Ok(());
                    }
                    out.error(p, "directory entry", e);
                }
            }
        }
        pending[base..].sort_by(|a, b| b.cmp(a));
        return Ok(());
    }
    out.inputs.push(p.into());
    if !meta.is_file() {
        out.skip("special");
        return Ok(());
    }
    if [".min.js", ".min.mjs", ".min.cjs", ".min.css"]
        .iter()
        .any(|s| p.as_os_str().as_encoded_bytes().ends_with(s.as_bytes()))
    {
        out.skip("minified");
        return Ok(());
    }
    let Some(lang) = options.language.or_else(|| Language::detect(p)) else {
        out.skip("extension");
        return Ok(());
    };
    if meta.len() > MAX_FILE {
        out.skip("size");
        return Ok(());
    }
    let mut bytes = Vec::new();
    let file = fs::File::open(p).map_err(|e| ("open", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata().map_err(|e| ("metadata", e))?;
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
            return Err(("open", io::Error::other("file changed during scan")));
        }
    }
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ("read", e))?;
    if bytes.len() > MAX_FILE as usize {
        out.skip("size");
        return Ok(());
    }
    if bytes.contains(&0) {
        out.skip("binary");
        return Ok(());
    }
    if bytes
        .split(|b| matches!(b, b'\r' | b'\n'))
        .any(|line| line.len() > 32768)
    {
        out.skip("bundle");
        return Ok(());
    }
    let src = std::str::from_utf8(&bytes).map_err(|e| {
        (
            "decode UTF-8",
            io::Error::new(io::ErrorKind::InvalidData, e),
        )
    })?;
    out.files_scanned += 1;
    extract(src, p, lang, options, out, budget);
    Ok(())
}

#[derive(Default, Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    start: usize,
    line: usize,
    col: usize,
}
impl<'a> Token<'a> {
    fn payload(self, n: usize) -> Self {
        Self {
            text: &self.text[n..self.text.len() - n],
            start: self.start + n,
            col: self.col + n,
            ..self
        }
    }
}
fn line_break(c: char, lang: Language) -> bool {
    matches!(c, '\r' | '\n') || lang.js() && matches!(c, '\u{2028}' | '\u{2029}')
}
fn advance(mut line: usize, mut col: usize, s: &str, lang: Language) -> (usize, usize) {
    let mut cr = false;
    for c in s.chars() {
        if line_break(c, lang) {
            if !cr || c != '\n' {
                line += 1
            }
            col = 1
        } else {
            col += 1
        }
        cr = c == '\r';
    }
    (line, col)
}
struct Source<'a> {
    src: &'a str,
    path: &'a Path,
    lang: Language,
    options: &'a ScanOptions,
    out: &'a mut ScanReport,
    budget: &'a mut ScanBudget,
}
#[derive(Clone, Copy)]
enum Quoting {
    Raw,
    Normal,
    Single,
    Verbatim,
    BytesRaw,
    BytesNormal,
}
impl Quoting {
    fn bytes(self) -> bool {
        matches!(self, Self::BytesRaw | Self::BytesNormal)
    }
}

impl Source<'_> {
    fn warn(&mut self, t: Token, msg: &str) {
        if !self
            .budget
            .charge(512 + self.path.as_os_str().len() + msg.len(), 0)
        {
            return;
        }
        self.out.diagnostics.push(ScanDiagnostic {
            file: self.path.into(),
            line: t.line,
            column: t.col,
            message: msg.into(),
            fatal: false,
        })
    }
    fn record(
        &mut self,
        parts: &[(Token, Quoting)],
        api: &str,
        raw_flags: &str,
        mut flags: Flags,
        mode: MatchMode,
    ) {
        let mut decoded_pattern = String::new();
        let mut source_map = Vec::new();
        for &(part, quoting) in parts {
            if let Err(e) = decode(
                part,
                self.lang,
                quoting,
                &mut decoded_pattern,
                &mut source_map,
            ) {
                return self.warn(part, e);
            }
        }
        // Retain the joins so position() can count lines and columns across parts.
        let mut t = parts[0].0;
        let last = parts.last().unwrap().0;
        t.text = &self.src[t.start..last.start + last.text.len()];
        let raw_flags = if self.lang == Php {
            let (close, parsed) = match php_delimiters(&decoded_pattern) {
                Ok(pair) => pair,
                Err(msg) => return self.warn(t, msg),
            };
            flags = parsed;
            let start = source_map[0].end;
            let end = source_map[close].start;
            let php_flags = &self.src[source_map[close].end..t.start + t.text.len()];
            t.col += self.src[t.start..start].chars().count();
            t.start = start;
            t.text = &self.src[start..end];
            decoded_pattern.truncate(close);
            decoded_pattern.remove(0);
            source_map.truncate(close);
            source_map.remove(0);
            php_flags
        } else {
            raw_flags
        };
        let (end_line, end_column) = advance(t.line, t.col, t.text, self.lang);
        let storage = 2048
            + self.path.as_os_str().len()
            + raw_flags.len()
            + t.text.len()
            + decoded_pattern.capacity()
            + source_map.capacity() * std::mem::size_of::<Span>();
        if !self.budget.charge(storage, 0) {
            return;
        }
        let (analysis, work) = check_metered(
            &decoded_pattern,
            CheckOptions {
                flags,
                mode,
                max_steps: self.options.max_steps,
                strict: self.options.strict,
            },
        );
        self.budget.charge(0, work);
        for finding in analysis.findings.iter().chain(&analysis.candidates) {
            let evidence = 4096
                + finding.certificate.iter().map(|r| r.bytes()).sum::<usize>()
                + finding
                    .witness
                    .blocks
                    .iter()
                    .map(|b| 64 + b.pump.capacity() + b.connector.capacity())
                    .sum::<usize>()
                + finding.witness.prefix.capacity();
            self.budget.charge(evidence, 0);
        }
        self.out.occurrences.push(Occurrence {
            file: self.path.into(),
            line: t.line,
            column: t.col,
            end_line,
            end_column,
            language: self.lang,
            api: api.into(),
            raw_pattern: t.text.into(),
            decoded_pattern,
            source_map,
            payload_start: t.start,
            raw_flags: raw_flags.into(),
            flags,
            mode,
            assumed_search: matches!(api, "literal" | "new Regex" | "RegExp" | "Regexp.new")
                || api.ends_with(".compile"),
            analysis,
        });
    }
}

// Consume one host escape at a time. Unknown Python escapes retain their backslash.
fn decode(
    t: Token,
    lang: Language,
    quoting: Quoting,
    result: &mut String,
    spans: &mut Vec<Span>,
) -> Result<(), &'static str> {
    let non_ascii = "unsupported non-ASCII byte in bytes pattern";
    if quoting.bytes() && !t.text.is_ascii() {
        return Err(non_ascii);
    }
    let mut chars = t.text.char_indices().peekable();
    let bad = "unsupported or malformed host string escape";
    while let Some((mut i, mut c)) = chars.next() {
        if lang == Python && c == '\r' {
            chars.next_if(|(_, c)| *c == '\n');
            c = '\n';
        }
        if lang == Php
            && matches!(quoting, Quoting::Normal)
            && c == '$'
            && chars
                .peek()
                .is_some_and(|(_, next)| *next == '{' || *next == '_' || next.is_alphabetic())
        {
            return Err("unsupported PHP string interpolation");
        }
        if matches!(quoting, Quoting::Verbatim) {
            if c == '"' {
                chars.next_if(|(_, next)| *next == '"').ok_or(bad)?;
            }
        } else if !matches!(quoting, Quoting::Raw | Quoting::BytesRaw) && c == '\\' {
            let (escaped, e) = chars.next().ok_or(bad)?;
            let mut retain_escape = || {
                result.push('\\');
                spans.push(Span {
                    start: t.start + i,
                    end: t.start + escaped,
                });
                i = escaped;
                e
            };
            c = match e {
                'u' | 'U' | 'N' if quoting.bytes() => retain_escape(),
                '\\' | '\'' if matches!(quoting, Quoting::Single) => e,
                _ if matches!(quoting, Quoting::Single) => retain_escape(),
                '$' if lang == Php => e,
                'b' | '\'' | 'U' | '\r' | '\n' if lang == Php => retain_escape(),
                'u' if lang == Php && !chars.peek().is_some_and(|(_, c)| *c == '{') => {
                    retain_escape()
                }
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                'b' => '\x08',
                'f' => '\x0c',
                '\\' | '\'' | '"' => e,
                'a' if matches!(lang, Python | Ruby | CSharp) => '\x07',
                'v' if lang != Java => '\x0b',
                's' if lang == Java || lang == Ruby => ' ',
                'e' if matches!(lang, Ruby | Php) => '\x1b',
                '\r' | '\n' if !matches!(lang, Java | CSharp) => {
                    if e == '\r' {
                        chars.next_if(|(_, c)| *c == '\n');
                    }
                    continue;
                }
                'x' | 'u' | 'U'
                    if lang != Java && (e != 'U' || matches!(lang, Python | CSharp)) =>
                {
                    let braced = e == 'u'
                        && (lang.js() || lang == Php)
                        && chars.next_if(|(_, c)| *c == '{').is_some();
                    let count = if braced {
                        6
                    } else if e == 'x' && lang == CSharp {
                        4
                    } else if e == 'x' {
                        2
                    } else if e == 'u' {
                        4
                    } else {
                        8
                    };
                    let mut value = 0;
                    for j in 0..count {
                        if braced && j > 0 && chars.peek().is_some_and(|(_, c)| *c == '}') {
                            break;
                        }
                        if e == 'x'
                            && matches!(lang, CSharp | Php)
                            && j > 0
                            && !chars.peek().is_some_and(|(_, c)| c.is_ascii_hexdigit())
                        {
                            break;
                        }
                        value = value * 16
                            + chars.next().and_then(|(_, c)| c.to_digit(16)).ok_or(bad)?;
                    }
                    if braced && chars.next().map(|(_, c)| c) != Some('}') {
                        return Err(bad);
                    }
                    // JS non-braced Unicode escapes encode UTF-16 units.
                    if (lang.js() || lang == CSharp)
                        && !braced
                        && (0xd800..=0xdbff).contains(&value)
                    {
                        for expected in ['\\', 'u'] {
                            if chars.next().map(|(_, c)| c) != Some(expected) {
                                return Err(bad);
                            }
                        }
                        let mut low = 0;
                        for _ in 0..4 {
                            low = low * 16
                                + chars.next().and_then(|(_, c)| c.to_digit(16)).ok_or(bad)?;
                        }
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return Err(bad);
                        }
                        value = 0x10000 + (value - 0xd800) * 1024 + low - 0xdc00;
                    }
                    char::from_u32(value).ok_or(bad)?
                }
                '0' if lang == CSharp => '\0',
                '0'..='7' if !lang.js() && lang != CSharp => {
                    let mut n = e.to_digit(8).unwrap();
                    for _ in 0..if lang == Java && n > 3 { 1 } else { 2 } {
                        if let Some((_, c)) = chars.next_if(|(_, c)| c.is_digit(8)) {
                            n = n * 8 + c.to_digit(8).unwrap()
                        } else {
                            break;
                        }
                    }
                    char::from_u32(n).ok_or(bad)?
                }
                '0' if lang.js() && !chars.peek().is_some_and(|(_, c)| c.is_ascii_digit()) => '\0',
                '\u{2028}' | '\u{2029}' if lang.js() => continue,
                'N' if lang == Python => return Err(bad),
                _ if matches!(lang, Python | Php) => retain_escape(),
                _ if matches!(lang, Java | CSharp) || e.is_ascii_digit() => return Err(bad),
                _ => e,
            }
        }
        if quoting.bytes() && !c.is_ascii() {
            return Err(non_ascii);
        }
        result.push(c);
        if result.len() > crate::LIMITS.pattern_bytes {
            return Err("decoded pattern or flags exceed the pattern byte limit");
        }
        let end = chars.peek().map_or(t.text.len(), |(i, _)| *i);
        spans.resize(
            result.len(),
            Span {
                start: t.start + i,
                end: t.start + end,
            },
        );
    }
    Ok(())
}

fn api(lang: Language, [owner, dot, name]: [&str; 3]) -> Option<String> {
    match lang {
        Python
            if dot == "."
                && ((owner == "re"
                    && matches!(
                        name,
                        "compile"
                            | "match"
                            | "fullmatch"
                            | "search"
                            | "sub"
                            | "subn"
                            | "split"
                            | "findall"
                            | "finditer"
                    ))
                    || (owner == "regex" && name == "compile")) =>
        {
            Some(format!("{owner}.{name}"))
        }
        Java if dot == "." && owner == "Pattern" && name == "compile" => {
            Some("Pattern.compile".into())
        }
        Java if dot == "." && matches!(name, "matches" | "replaceAll" | "split") => {
            Some(format!(".{name}"))
        }
        Php if matches!(
            name,
            "preg_match"
                | "preg_match_all"
                | "preg_replace"
                | "preg_replace_callback"
                | "preg_split"
                | "preg_grep"
        ) =>
        {
            Some(name.into())
        }
        CSharp if dot == "new" && name == "Regex" => Some("new Regex".into()),
        CSharp
            if owner == "Regex"
                && dot == "."
                && matches!(name, "IsMatch" | "Match" | "Matches" | "Replace" | "Split") =>
        {
            Some(format!("Regex.{name}"))
        }
        Ruby if [owner, dot, name] == ["Regexp", ".", "new"] => Some("Regexp.new".into()),
        JavaScript | TypeScript if name == "RegExp" && dot != "." => Some("RegExp".into()),
        _ => None,
    }
}
fn literal(s: Token<'_>, lang: Language) -> Option<Token<'_>> {
    let q = s.text.chars().next()?;
    if q != '"' && (q != '\'' || matches!(lang, Java | CSharp)) {
        return None;
    }
    let n = if lang == Python && (s.text.starts_with("\"\"\"") || s.text.starts_with("'''")) {
        3
    } else {
        1
    };
    if s.text.len() < 2 * n || !s.text.ends_with(q) {
        return None;
    }
    Some(s.payload(n))
}

fn python_prefix(prefix: Token, s: Token) -> Option<Quoting> {
    if prefix.start + prefix.text.len() != s.start {
        return None;
    }
    let p = prefix.text;
    if p.eq_ignore_ascii_case("r") {
        Some(Quoting::Raw)
    } else if p.eq_ignore_ascii_case("u") {
        Some(Quoting::Normal)
    } else if p.eq_ignore_ascii_case("b") {
        Some(Quoting::BytesNormal)
    } else if p.eq_ignore_ascii_case("rb") || p.eq_ignore_ascii_case("br") {
        Some(Quoting::BytesRaw)
    } else {
        None
    }
}

// Only Python permits adjacency, and only between literals (never calls).
fn literal_parts<'a>(mut arg: &[Token<'a>], lang: Language) -> Option<Vec<(Token<'a>, Quoting)>> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut bytes = None;
    loop {
        while lang == Python && arg.first()?.text == "(" {
            depth += 1;
            arg = &arg[1..];
        }
        loop {
            let (&token, tail) = arg.split_first()?;
            arg = tail;
            let (payload, quoting) = if let Some(payload) = literal(token, lang) {
                let quoting = if matches!(lang, Ruby | Php) && token.text.starts_with('\'') {
                    Quoting::Single
                } else {
                    Quoting::Normal
                };
                (payload, quoting)
            } else if lang == CSharp && token.text == "@" {
                let (&s, rest) = arg.split_first()?;
                if token.start + 1 != s.start {
                    return None;
                }
                arg = rest;
                (literal(s, lang)?, Quoting::Verbatim)
            } else if lang == Python {
                let (&s, rest) = arg.split_first()?;
                arg = rest;
                (literal(s, lang)?, python_prefix(token, s)?)
            } else {
                return None;
            };
            if *bytes.get_or_insert(quoting.bytes()) != quoting.bytes() {
                return None;
            }
            parts.push((payload, quoting));
            if lang != Python || arg.is_empty() || matches!(arg[0].text, ")" | "+") {
                break;
            }
        }
        while arg.first().is_some_and(|t| t.text == ")") {
            depth = depth.checked_sub(1)?;
            arg = &arg[1..];
        }
        if arg.is_empty() {
            return (depth == 0).then_some(parts);
        }
        if matches!(lang, Ruby | Php) || arg[0].text != "+" {
            return None;
        }
        arg = &arg[1..];
    }
}
fn php_delimiters(pattern: &str) -> Result<(usize, Flags), &'static str> {
    let mut chars = pattern.char_indices();
    let Some((_, delim @ ('/' | '#' | '~' | '@' | '!' | '%'))) = chars.next() else {
        return Err("invalid or missing PHP regex delimiter");
    };
    while let Some((i, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == delim {
            let flags =
                letter_flags(&pattern[i + 1..], Php).ok_or("unsupported PHP regex modifiers")?;
            return Ok((i, flags));
        }
    }
    Err("missing closing PHP regex delimiter")
}

fn letter_flags(s: &str, lang: Language) -> Option<Flags> {
    let mut f = Flags {
        multi_line: lang == Ruby,
        ..Flags::default()
    };
    let mut seen = String::new();
    for c in s.chars() {
        if seen.contains(c) {
            return None;
        }
        seen.push(c);
        match c {
            'i' => f.ignore_case = true,
            'x' if matches!(lang, Ruby | Php) => f.verbose = true,
            'm' if lang == Ruby => f.dot_all = true,
            'm' => f.multi_line = true,
            's' if lang.js() || lang == Php => f.dot_all = true,
            'g' if lang.js() => {}
            _ => return None,
        }
    }
    Some(f)
}
fn constant_flags(tokens: &[Token], lang: Language) -> Option<Flags> {
    let mut f = Flags {
        multi_line: lang == Ruby,
        ..Flags::default()
    };
    let mut rest = tokens;
    let mut groups = 0usize;
    loop {
        while rest.first().is_some_and(|t| t.text == "(") {
            groups += 1;
            rest = &rest[1..];
        }
        match rest {
            [zero, tail @ ..] if zero.text == "0" => rest = tail,
            [owner, sep, name, tail @ ..]
                if lang == Ruby
                    && owner.text == "Regexp"
                    && sep.text == "::"
                    && name.text == "EXTENDED" =>
            {
                f.verbose = true;
                rest = tail;
            }
            [owner, dot, name, tail @ ..] if dot.text == "." => {
                match (lang, owner.text, name.text) {
                    (CSharp, "RegexOptions", "None") => {}
                    (CSharp, "RegexOptions", "IgnoreCase") => f.ignore_case = true,
                    (CSharp, "RegexOptions", "Multiline") => f.multi_line = true,
                    (CSharp, "RegexOptions", "Singleline") => f.dot_all = true,
                    (CSharp, "RegexOptions", "IgnorePatternWhitespace") => f.verbose = true,
                    // Shorthand classes and case folding are already ASCII.
                    (Python, "re", "ASCII" | "A") => {}
                    (Python, "re", "VERBOSE" | "X") | (Java, "Pattern", "COMMENTS") => {
                        f.verbose = true
                    }
                    (Python, "re", "IGNORECASE" | "I") | (Java, "Pattern", "CASE_INSENSITIVE") => {
                        f.ignore_case = true
                    }
                    (Python, "re", "MULTILINE" | "M") | (Java, "Pattern", "MULTILINE") => {
                        f.multi_line = true
                    }
                    (Python, "re", "DOTALL" | "S") | (Java, "Pattern", "DOTALL") => {
                        f.dot_all = true
                    }
                    _ => return None,
                }
                rest = tail;
            }
            _ => return None,
        }
        while rest.first().is_some_and(|t| t.text == ")") {
            groups = groups.checked_sub(1)?;
            rest = &rest[1..];
        }
        if rest.is_empty() {
            return (groups == 0).then_some(f);
        }
        if rest[0].text != "|" {
            return None;
        }
        rest = &rest[1..];
    }
}
struct Call<'a> {
    name: String,
    open: Token<'a>,
    tokens: Vec<Token<'a>>,
}
impl Source<'_> {
    fn call(&mut self, call: Call) {
        let api = call.name.as_str();
        let mut args: Vec<_> = call.tokens.split(|t| t.text == ",").collect();
        if args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        let pattern_index = usize::from(self.lang == CSharp && api != "new Regex");
        let mut first = args.get(pattern_index).copied().unwrap_or_default();
        if self.lang == Python {
            if let Some(named) = args.iter().find(|arg| starts_keyword(arg, "pattern")) {
                first = &named[2..];
            }
        }
        let Some(parts) = literal_parts(first, self.lang) else {
            return self.warn(call.open, "computed or unsupported pattern argument");
        };
        let slot = match api {
            "Regex.Replace" => 3,
            _ if self.lang == CSharp => pattern_index + 1,
            "re.sub" | "re.subn" => 4,
            "re.split" => 3,
            "re.compile" | "regex.compile" | "Pattern.compile" | "RegExp" | "Regexp.new" => 1,
            _ if self.lang == Python => 2,
            _ => usize::MAX,
        };
        let mut flags_arg = args.get(slot).copied();
        if self.lang == Python {
            if let Some(named) = args.iter().find(|arg| starts_keyword(arg, "flags")) {
                flags_arg = Some(&named[2..])
            } else if flags_arg.is_some_and(|a| a.get(1).is_some_and(|t| t.text == "=")) {
                flags_arg = None
            }
        }
        let (raw_flags, flags) = if let Some(arg) = flags_arg {
            let parsed = if self.lang.js() {
                arg.first().filter(|_| arg.len() == 1).and_then(|&token| {
                    let s = literal(token, self.lang)?;
                    let mut decoded = String::new();
                    decode(s, self.lang, Quoting::Normal, &mut decoded, &mut Vec::new()).ok()?;
                    Some((s.text, letter_flags(&decoded, self.lang)?))
                })
            } else {
                constant_flags(arg, self.lang).map(|f| {
                    let last = arg.last().unwrap();
                    (&self.src[arg[0].start..last.start + last.text.len()], f)
                })
            };
            let Some(pair) = parsed else {
                let spelling = arg.iter().map(|token| token.text).collect::<String>();
                return self.warn(
                    parts[0].0,
                    &format!("unsupported or computed flags {spelling}"),
                );
            };
            pair
        } else {
            (
                "",
                Flags {
                    multi_line: self.lang == Ruby,
                    ..Flags::default()
                },
            )
        };
        let mode = match api {
            "re.match" => MatchMode::MatchAtStart,
            "re.fullmatch" | ".matches" => MatchMode::FullMatch,
            _ => MatchMode::Search,
        };
        self.record(&parts, api, raw_flags, flags, mode);
    }
}
fn starts_keyword(tokens: &[Token], name: &str) -> bool {
    tokens.len() >= 2 && tokens[0].text == name && tokens[1].text == "="
}

// Only group parentheses may forward tokens to an enclosing call (for
// parenthesized flags). Nested commas never separate outer arguments.
struct Frame<'a> {
    close: &'static str,
    control: bool,
    call: Option<Call<'a>>,
    group_owner: Option<usize>,
}
fn quoted(s: &str, delim: &str, lang: Language) -> (usize, bool, bool) {
    string_end(s, delim, lang, 0)
}

// Embedded expressions are opaque, including any nested quoted strings.
// Cap recursion and discard the uncertain tail if its boundary cannot be found.
fn interpolation(s: &str, lang: Language, depth: usize) -> Option<usize> {
    let mut braces = 1;
    let mut i = 0;
    while i < s.len() {
        let tail = &s[i..];
        let c = tail.chars().next()?;
        if matches!(c, '\'' | '"' | '`') {
            let (len, closed, _) = string_end(tail, &tail[..1], lang, depth);
            if !closed {
                return None;
            }
            i += len;
        } else if lang.js() && tail.starts_with("/*") {
            i += tail[2..].find("*/")? + 4;
        } else if (lang.js() && tail.starts_with("//")) || (lang == Ruby && c == '#') {
            i += tail.find(|c| line_break(c, lang))?;
        } else {
            i += c.len_utf8();
            if c == '{' {
                braces += 1
            }
            if c == '}' {
                braces -= 1;
                if braces == 0 {
                    return Some(i);
                }
            }
        }
    }
    None
}
fn string_end(s: &str, delim: &str, lang: Language, depth: usize) -> (usize, bool, bool) {
    if depth >= 32 {
        return (s.len(), false, true);
    }

    let mut i = delim.len();
    let mut class = false;
    let mut uncertain = false;
    let slash = delim == "/";
    while i < s.len() {
        let tail = &s[i..];
        if !class && tail.starts_with(delim) {
            return (i + delim.len(), true, uncertain);
        }
        let c = tail.chars().next().unwrap();
        if (matches!(c, '\r' | '\n') || slash && line_break(c, lang))
            && delim.len() == 1
            && delim != "`"
            && !matches!(lang, Ruby | Php)
        {
            return (i, false, true);
        }
        i += c.len_utf8();
        if c == '\\' {
            if let Some(next) = s[i..].chars().next() {
                if slash && lang.js() && line_break(next, lang) {
                    return (i, false, true);
                }
                if lang == Java && next == 'u' {
                    uncertain = true
                }
                i += next.len_utf8();
                if next == '\r' && s[i..].starts_with('\n') {
                    i += 1
                }
            }
        } else if slash && matches!(c, '[' | ']') {
            class = c == '['
        } else if (lang == Ruby && delim != "'" && tail.starts_with("#{"))
            || (lang.js() && delim == "`" && tail.starts_with("${"))
        {
            uncertain = true;
            let Some(len) = interpolation(&s[i + 1..], lang, depth + 1) else {
                return (s.len(), false, true);
            };
            i += 1 + len;
        }
    }
    (i, false, true)
}

// Skip a JSX tree as one opaque value, including quoted attributes.
fn jsx_len(s: &str) -> usize {
    let mut depth = 0usize;
    let mut i = 0;
    while let Some(offset) = s[i..].find('<') {
        i += offset;
        let closing = s[i..].starts_with("</");
        while i < s.len() && !s[i..].starts_with('>') {
            let c = s[i..].chars().next().unwrap();
            i += if matches!(c, '\'' | '"') {
                quoted(&s[i..], &s[i..i + 1], JavaScript).0
            } else {
                c.len_utf8()
            };
        }
        if i == s.len() {
            break;
        }
        if closing {
            depth = depth.saturating_sub(1)
        } else if !s[..i].ends_with('/') {
            depth += 1
        }
        i += 1;
        if depth == 0 {
            return i;
        }
    }
    s.len()
}
#[derive(Default)]
struct Ignore {
    all: bool,
    exponential: bool,
    polynomial: bool,
}

impl Ignore {
    fn parse(comment: &str) -> Option<Self> {
        let body = if let Some(block) = comment.strip_prefix("/*") {
            block.strip_suffix("*/")?
        } else {
            comment
                .strip_prefix("//")
                .or_else(|| comment.strip_prefix('#'))?
        };
        let tail = body.trim().strip_prefix("reproof:ignore")?;
        let Some(list) = tail.strip_prefix('[') else {
            return (tail.is_empty()
                || tail.starts_with(char::is_whitespace) && !tail.trim_start().starts_with('['))
            .then_some(Self {
                all: true,
                ..Self::default()
            });
        };
        let (rules, rest) = list.split_once(']')?;
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let mut ignore = Self::default();
        for id in rules.split(',') {
            match id.trim() {
                "REDO-001" => ignore.exponential = true,
                "REDO-002" => ignore.polynomial = true,
                _ => return None,
            }
        }
        Some(ignore)
    }

    fn matches(&self, id: &str) -> bool {
        self.all || self.exponential && id == "REDO-001" || self.polynomial && id == "REDO-002"
    }
}

fn extract(
    src: &str,
    path: &Path,
    lang: Language,
    options: &ScanOptions,
    out: &mut ScanReport,
    budget: &mut ScanBudget,
) {
    let mut ignores = BTreeMap::new();
    let first = out.occurrences.len();
    let mut last_code = 0;
    let slash_comments = lang.js() || matches!(lang, Java | Php | CSharp);
    let mut source = Source {
        src,
        path,
        lang,
        options,
        out,
        budget,
    };
    let mut stack: Vec<Frame> = vec![];
    let mut history = [""; 3];
    let (mut i, mut line, mut col) = (0, 1, 1);
    let mut expression = true;
    let slash_lang = lang.js() || lang == Ruby;
    while i < src.len() {
        if source.budget.bytes == 0 || source.budget.work == 0 {
            break;
        }
        let s = &src[i..];
        let c = s.chars().next().unwrap();
        let mut t = Token {
            text: "",
            start: i,
            line,
            col,
        };
        let mut trivia = false;
        let mut opaque = false;
        let len = if c.is_whitespace() {
            trivia = true;
            if lang == Ruby && matches!(c, '\r' | '\n') {
                expression = true
            }
            if s.starts_with("\r\n") {
                2
            } else {
                c.len_utf8()
            }
        } else if (matches!(lang, Python | Ruby | Php) && c == '#')
            || (slash_comments && s.starts_with("//"))
        {
            trivia = true;
            s.find(|c| line_break(c, lang)).unwrap_or(s.len())
        } else if slash_comments && s.starts_with("/*") {
            trivia = true;
            s[2..].find("*/").map_or_else(
                || {
                    source.warn(t, "unterminated comment");
                    s.len()
                },
                |n| n + 4,
            )
        } else if lang == CSharp && c == '"' && src[..i].ends_with('@') {
            let mut n = 1;
            loop {
                let Some(offset) = s[n..].find('"') else {
                    source.warn(t, "unterminated verbatim string");
                    opaque = true;
                    break s.len();
                };
                n += offset + 1;
                if !s[n..].starts_with('"') {
                    break n;
                }
                n += 1;
            }
        } else if matches!(c, '\'' | '"') || (c == '`' && slash_lang) {
            let triple =
                matches!(lang, Python | Java) && (s.starts_with("\"\"\"") || s.starts_with("'''"));
            let (n, closed, uncertain) = quoted(s, &s[..if triple { 3 } else { 1 }], lang);
            opaque = uncertain || c == '`' || (triple && lang == Java);
            if opaque {
                source.warn(
                    t,
                    if !closed {
                        "unterminated string"
                    } else if c == '`' {
                        "unsupported template"
                    } else if lang == Ruby {
                        "unsupported interpolation"
                    } else {
                        "unsupported text block or Unicode escape"
                    },
                )
            }
            n
        } else if lang.js()
            && expression
            && c == '<'
            && s[1..].starts_with(|c: char| c.is_alphabetic() || c == '>')
        {
            opaque = true;
            source.warn(t, "ambiguous JSX or type syntax");
            jsx_len(s)
        } else if slash_lang && c == '/' && expression {
            opaque = true;
            let (n, closed, uncertain) = quoted(s, "/", lang);
            let flags = &s[n..];
            let count = flags.find(|c: char| !identifier(c)).unwrap_or(flags.len());
            let flags = &flags[..count];
            if !closed || uncertain {
                source.warn(t, "ambiguous, interpolated or unterminated regex literal")
            } else if let Some(f) = letter_flags(flags, lang) {
                t.text = &s[..n];
                source.record(
                    &[(t.payload(1), Quoting::Raw)],
                    "literal",
                    flags,
                    f,
                    MatchMode::Search,
                )
            } else {
                source.warn(t, &format!("unsupported regex flags {flags}"))
            }
            n + count
        } else if identifier(c) {
            s.find(|c: char| !identifier(c)).unwrap_or(s.len())
        } else if (lang == Ruby && s.starts_with("::"))
            || s.starts_with("++")
            || s.starts_with("--")
            || s.starts_with("=>")
            || s.starts_with("=~")
            || s.starts_with("!=")
        {
            2
        } else {
            c.len_utf8()
        };
        let piece = &s[..len];
        (line, col) = advance(line, col, piece, lang);
        i += len;
        if trivia {
            if options.respect_ignores && !c.is_whitespace() {
                if let Some(ignore) = Ignore::parse(piece) {
                    // Only a standalone comment also applies to the next line.
                    let standalone = last_code != t.line
                        && src[i..]
                            .trim_start_matches(|c: char| c.is_whitespace() && !line_break(c, lang))
                            .starts_with(|c| line_break(c, lang));
                    let end = line + usize::from(standalone);
                    for target in line..=end {
                        let entry = ignores.entry(target).or_insert_with(Ignore::default);
                        entry.all |= ignore.all;
                        entry.exponential |= ignore.exponential;
                        entry.polynomial |= ignore.polynomial;
                    }
                }
            }
            continue;
        }
        last_code = line;
        t.text = if opaque { "<opaque>" } else { piece };
        let word = t.text;
        let mut control = false;
        let closing = matches!(word, ")" | "]" | "}");
        let owner = stack.last().and_then(|frame| {
            if frame.call.is_some() && !closing {
                Some(stack.len() - 1)
            } else {
                frame.group_owner
            }
        });
        if let Some(index) = owner {
            let nested = index + 1 < stack.len();
            let frame = &mut stack[index];
            if let Some(call) = &mut frame.call {
                if call.tokens.len() == 128 {
                    source.warn(call.open, "call argument token limit");
                    frame.call = None
                } else {
                    if nested && word == "," {
                        t.text = "<nested comma>"
                    }
                    call.tokens.push(t)
                }
            }
        }
        if closing {
            if let Some(frame) = stack.pop() {
                if frame.close != word {
                    source.warn(t, "unbalanced delimiters");
                    stack.clear()
                } else {
                    control = frame.control;
                    if let Some(call) = frame.call {
                        source.call(call)
                    }
                }
            }
        } else if matches!(word, "(" | "[" | "{") {
            if stack.len() >= 1024 {
                source.warn(t, "delimiter nesting limit");
                break;
            }
            let call = if word == "(" {
                api(lang, history).map(|name| Call {
                    name,
                    open: t,
                    tokens: vec![],
                })
            } else {
                None
            };
            stack.push(Frame {
                close: match word {
                    "(" => ")",
                    "[" => "]",
                    _ => "}",
                },
                control: lang.js()
                    && word == "("
                    && history[1] != "."
                    && matches!(
                        history[2],
                        "if" | "while" | "for" | "with" | "switch" | "catch"
                    ),
                group_owner: if word == "("
                    && call.is_none()
                    && matches!(history[2], "," | "=" | "|" | "(" | "+")
                {
                    owner
                } else {
                    None
                },
                call,
            });
        }
        expression = control
            || match word {
                "++" | "--" => expression,
                "!" if lang == TypeScript => expression,
                "return" | "throw" | "case" | "yield" | "await" | "typeof" | "void" | "delete"
                | "in" | "of" | "instanceof" | "else" | "do" => history[2] != ".",
                "if" | "unless" | "when" | "then" | "while" | "until" | "and" | "or" | "not" => {
                    lang == Ruby
                }
                "(" | "[" | "{" | "," | ";" | ":" | "?" | "=" | "=>" | "=~" | "!=" | "!" | "~"
                | "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<" | ">" => true,
                _ => false,
            };
        history.rotate_left(1);
        history[2] = word;
    }
    // Trailing comments are only available after the call has been recorded.
    for occurrence in &mut source.out.occurrences[first..] {
        for (_, ignore) in ignores.range(occurrence.line..=occurrence.end_line) {
            let report = &mut occurrence.analysis;
            let before = report.findings.len();
            report.findings.retain(|f| !ignore.matches(f.rule_id));
            source.out.suppressed += before - report.findings.len();
            report.candidates.retain(|f| !ignore.matches(f.rule_id));
        }
    }
    for call in stack.into_iter().filter_map(|f| f.call) {
        source.warn(call.open, "unterminated regex call")
    }
}
fn identifier(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$') || (!c.is_ascii() && !c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn php_escaped_delimiters() {
        assert_eq!(php_delimiters(r"/a\/b/i").unwrap().0, 5);
        assert_eq!(php_delimiters(r"#a\\#m").unwrap().0, 4);
        for invalid in ["", "a", "/", r"/a\/", "#a/", "/x/z"] {
            assert!(php_delimiters(invalid).is_err());
        }
    }

    #[test]
    fn csharp_verbatim_source_spans() {
        let token = Token {
            text: r#"\d""α"#,
            start: 10,
            line: 1,
            col: 11,
        };
        let mut spans = vec![];
        let mut decoded = String::new();
        decode(token, CSharp, Quoting::Verbatim, &mut decoded, &mut spans).unwrap();
        assert_eq!(decoded, "\\d\"α");
        assert_eq!((spans[2].start, spans[2].end), (12, 14));
        assert_eq!(spans.len(), decoded.len());
    }

    #[test]
    fn ignore_requires_complete_directive() {
        for suffix in [
            "d",
            "[]",
            "[REDO-001",
            "[REDO-003]",
            "[REDO-001,]",
            " [REDO-002]",
        ] {
            assert!(Ignore::parse(&format!("# reproof:ignore{suffix}")).is_none());
        }
        let ignore = Ignore::parse("// reproof:ignore[REDO-002] bounded input").unwrap();
        assert!(ignore.matches("REDO-002"));
        assert!(!ignore.matches("REDO-001"));
    }

    #[test]
    fn aggregate_limits_report_partial_coverage() {
        let path = std::env::temp_dir().join(format!("reproof-budget-{}.js", std::process::id()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        io::Write::write_all(&mut file, b"/a/; /b/; /c/; /d/;").unwrap();
        drop(file);
        for budget in [
            ScanBudget {
                bytes: 65536,
                work: 1,
            },
            ScanBudget {
                bytes: 5000,
                work: usize::MAX,
            },
        ] {
            let report = scan(std::slice::from_ref(&path), &ScanOptions::default(), budget);
            assert!(report.occurrences.len() < 4);
            assert_eq!(report.skipped["scan_limit"], 1);
            assert!(report.diagnostics[0].fatal);
        }
        fs::remove_file(path).unwrap();
    }
}
