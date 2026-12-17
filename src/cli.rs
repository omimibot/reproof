use crate::format::Report;
use reproof::{
    check_pattern, scan_paths, CheckOptions, Complexity, Language, MatchMode, OutputFormat,
    ScanOptions, Severity,
};
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const CHECK: &str = "reproof check <PATTERN> [--flags imsx] [--mode search|start|full]";
const SCAN: &str = "reproof scan <PATHS...> [--lang auto|py|js|ts|java|rb|php|cs] [--no-ignore]";
const COMMON: &str = "Options: [--format text|json|sarif|html] [--max-steps N] [--strict]
  [--fail-on low|medium|high|critical] [--min-complexity poly|exp] [--output FILE]
Use --key=value or --key value. Use -- before operands that begin with a dash. Step range is 1..=10000000.";

fn help(scan: Option<bool>) -> String {
    match scan {
        Some(true) => format!("Scan source files for regex literals.\n{SCAN}\n{COMMON}\nExamples:\n  reproof scan src --format=sarif\n  reproof scan --lang py script.py"),
        Some(false) => format!("Analyze one regular expression for excessive backtracking.\n{CHECK}\n{COMMON}\nExamples:\n  reproof check '(a+)+$'\n  reproof check --mode=full --flags i 'ab+'"),
        None => format!("reproof --version | -V | --help | -h\n{CHECK}\n{SCAN}\n{COMMON}"),
    }
}

// Split the path in the platform encoding so non-Unicode names survive.
fn output_path(arg: &std::ffi::OsStr) -> OsString {
    let prefix = "--output=".len();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(&arg.as_bytes()[prefix..]).to_owned()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        OsString::from_wide(&arg.encode_wide().skip(prefix).collect::<Vec<_>>())
    }
    #[cfg(not(any(unix, windows)))]
    arg.to_str()
        .unwrap_or_default()
        .get(prefix..)
        .unwrap_or_default()
        .into()
}

#[derive(Default)]
pub struct Options {
    pub check: CheckOptions,
    pub flags: String,
    pub exp: bool,
    language: Option<Language>,
    format: OutputFormat,
    output: Option<PathBuf>,
    threshold: u8,
}
impl Options {
    pub fn include(&self, c: Complexity) -> bool {
        !self.exp || c == Complexity::Exponential
    }
}
pub fn run(mut args: impl Iterator<Item = OsString>) -> Result<u8, String> {
    let scan = match args.next().as_deref().and_then(|a| a.to_str()) {
        Some("scan") => true,
        Some("check") => false,
        Some(arg @ ("--help" | "-h" | "-V" | "--version")) if args.next().is_none() => {
            let s = if matches!(arg, "-V" | "--version") {
                concat!("reproof ", env!("CARGO_PKG_VERSION")).to_owned()
            } else {
                help(None)
            };
            write_report(None, None, &s)?;
            return Ok(0);
        }
        _ => return Err(help(None)),
    };
    let mut opt = Options::default();
    let mut respect_ignores = true;
    let mut operands = vec![];
    let mut used = std::collections::HashSet::new();
    while let Some(a) = args.next() {
        if a == "--" {
            operands.extend(args);
            break;
        }

        if !a.as_encoded_bytes().starts_with(b"-") {
            operands.push(a);
            continue;
        }
        if a == "--help" || a == "-h" {
            write_report(None, None, &help(Some(scan)))?;
            return Ok(0);
        }
        let (key, inline) = if a.as_encoded_bytes().starts_with(b"--output=") {
            ("--output", Some(output_path(&a)))
        } else {
            let arg = a.to_str().ok_or("invalid option encoding")?;
            match arg.split_once('=') {
                Some((key, value)) => (key, Some(OsString::from(value))),
                None => (arg, None),
            }
        };
        if !used.insert(key.to_owned()) {
            return Err(format!("duplicate option {key}"));
        }
        if scan && key == "--no-ignore" && inline.is_none() {
            respect_ignores = false;
            continue;
        }
        if key == "--strict" && inline.is_none() {
            opt.check.strict = true;
            continue;
        }
        let value = inline
            .or_else(|| {
                args.next()
                    .filter(|v| !v.as_encoded_bytes().starts_with(b"--"))
            })
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("missing value for {key}"))?;
        if key == "--output" {
            opt.output = Some(value.into());
            continue;
        }
        let v = value.to_str().ok_or("invalid option encoding")?;
        let invalid = || format!("invalid option or value {key} {v}");
        match key {
            "--flags" if !scan => {
                let f = &mut opt.check.flags;
                for c in v.chars() {
                    match c {
                        'i' if !f.ignore_case => f.ignore_case = true,
                        'm' if !f.multi_line => f.multi_line = true,
                        's' if !f.dot_all => f.dot_all = true,
                        'x' if !f.verbose => f.verbose = true,
                        _ => return Err(invalid()),
                    }
                }
                opt.flags = v.into()
            }
            "--mode" if !scan => {
                opt.check.mode = match v {
                    "search" => MatchMode::Search,
                    "start" => MatchMode::MatchAtStart,
                    "full" => MatchMode::FullMatch,
                    _ => return Err(invalid()),
                }
            }
            "--lang" if scan => {
                opt.language = match v {
                    "auto" => None,
                    "py" => Some(Language::Python),
                    "js" => Some(Language::JavaScript),
                    "ts" => Some(Language::TypeScript),
                    "java" => Some(Language::Java),
                    "rb" => Some(Language::Ruby),
                    "php" => Some(Language::Php),
                    "cs" | "csharp" => Some(Language::CSharp),
                    _ => return Err(invalid()),
                }
            }
            "--format" => {
                opt.format = match v {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    "html" => OutputFormat::Html,
                    _ => return Err(invalid()),
                }
            }
            "--fail-on" => {
                opt.threshold = match v {
                    "low" => 0,
                    "medium" => 1,
                    "high" => 2,
                    "critical" => 3,
                    _ => return Err(invalid()),
                }
            }
            "--min-complexity" if matches!(v, "exp" | "poly") => opt.exp = v == "exp",
            "--max-steps" => {
                opt.check.max_steps = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=10_000_000).contains(n))
                    .ok_or_else(invalid)?
            }
            _ => return Err(invalid()),
        }
    }
    if operands.is_empty()
        || (scan && operands.iter().any(|p| p.is_empty()))
        || (!scan && operands.len() != 1)
    {
        return Err(help(None));
    }
    let result;
    let direct;
    let mut existing = None;
    let report = if scan {
        let paths: Vec<_> = operands.iter().map(PathBuf::from).collect();
        result = scan_paths(
            &paths,
            &ScanOptions {
                language: opt.language,
                max_steps: opt.check.max_steps,
                strict: opt.check.strict,
                respect_ignores,
            },
        );
        for diagnostic in result.diagnostics.iter().filter(|d| d.fatal) {
            eprintln!(
                "reproof: {}: {}",
                crate::format::safe(&diagnostic.file.to_string_lossy()),
                crate::format::safe(&diagnostic.message)
            );
        }
        if let Some(output) = &opt.output {
            existing = collision(output, paths.iter().chain(&result.inputs))?;
            if existing.is_some() && result.skipped.contains_key("scan_limit") {
                return Err("cannot rule out output collision after scan limit".into());
            }
        }
        Report::scan(&result, &opt)
    } else {
        let pattern = operands[0].to_str().ok_or("pattern must be UTF-8")?;
        if let Some(output) = &opt.output {
            existing = collision(output, std::iter::empty())?;
        }
        direct = check_pattern(pattern, opt.check);
        Report::direct(pattern, &direct, &opt)
    };
    let code = if report.failed() {
        2
    } else if report.findings.iter().any(|(_, f)| {
        let rank = match f.severity {
            Severity::Critical => 3,
            Severity::High => 2,
            Severity::Medium => 1,
        };
        rank >= opt.threshold
    }) {
        1
    } else {
        0
    };
    let body = report.render(opt.format);
    write_report(opt.output.as_deref(), existing.as_ref(), &body)?;
    Ok(code)
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

fn collision<'a>(
    out: &Path,
    inputs: impl Iterator<Item = &'a PathBuf>,
) -> Result<Option<fs::Metadata>, String> {
    let existing = match fs::symlink_metadata(out) {
        Ok(meta) if is_link(&meta) => {
            return Err(format!("refusing symlink output {}", out.display()))
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!("refusing non-regular output {}", out.display()))
        }
        Ok(meta) => Some(meta),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("metadata {}: {e}", out.display())),
    };
    for input in inputs {
        if input == out
            || existing
                .as_ref()
                .is_some_and(|meta| same_file(input, out, meta))
        {
            return Err(format!("output collides with input {}", input.display()));
        }
    }
    Ok(existing)
}
#[cfg(unix)]
fn same_file(input: &Path, _out: &Path, output: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(input).is_ok_and(|m| m.dev() == output.dev() && m.ino() == output.ino())
}
#[cfg(not(unix))]
fn same_file(input: &Path, out: &Path, _output: &fs::Metadata) -> bool {
    input
        .canonicalize()
        .is_ok_and(|p| out.canonicalize().as_ref().ok() == Some(&p))
}

fn write_report(
    path: Option<&Path>,
    existing: Option<&fs::Metadata>,
    s: &str,
) -> Result<(), String> {
    fn write(mut w: impl Write, s: &str) -> io::Result<()> {
        w.write_all(s.as_bytes())?;
        w.write_all(b"\n")?;
        w.flush()
    }
    let Some(p) = path else {
        return write(io::stdout().lock(), s).map_err(|e| format!("write stdout: {e}"));
    };
    let create = |path: &Path| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("create {}: {e}", path.display()))
    };
    let error = |e| format!("write {}: {e}", p.display());
    let Some(expected) = existing else {
        return write(create(p)?, s).map_err(error);
    };
    #[cfg(unix)]
    {
        // Verify the already-open handle before truncating the checked output.
        use std::os::unix::fs::MetadataExt;
        let file = fs::OpenOptions::new().write(true).open(p).map_err(error)?;
        let actual = file.metadata().map_err(error)?;
        if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
            return Err(format!("output changed during analysis: {}", p.display()));
        }
        file.set_len(0).map_err(error)?;
        write(file, s).map_err(error)
    }
    #[cfg(not(unix))]
    {
        // Canonical paths cannot identify hard links. Replace just this
        // directory entry so aliases of an input never get truncated.
        if expected.permissions().readonly() {
            return Err(format!("read-only output {}", p.display()));
        }
        let tmp = p.with_file_name(format!(".reproof-{}.tmp", std::process::id()));
        let file = create(&tmp)?;
        write(file, s)
            .and_then(|_| fs::rename(&tmp, p))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                error(e)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn output_replacement_cannot_truncate_another_file() {
        let base = std::env::temp_dir().join(format!("reproof-output-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let path = base.join("report");
        let other = base.join("original");
        fs::write(&other, "untouched").unwrap();
        let absent = collision(&path, std::iter::empty()).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(write_report(Some(&path), absent.as_ref(), "new").is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, "old").unwrap();
        let expected = collision(&path, std::iter::empty()).unwrap();
        fs::rename(&path, base.join("previous")).unwrap();
        fs::hard_link(&other, &path).unwrap();
        let result = write_report(Some(&path), expected.as_ref(), "changed");
        #[cfg(unix)]
        assert!(result.is_err());
        #[cfg(not(unix))]
        result.unwrap();
        assert_eq!(fs::read_to_string(&other).unwrap(), "untouched");
        fs::remove_dir_all(base).unwrap();
    }
}

#[test]
fn html_escapes_scan_diagnostics_and_paths() {
    let opt = Options::default();
    let attack = "</script><script>&\"'";
    let mut scan = reproof::ScanReport::default();
    scan.diagnostics.push(reproof::ScanDiagnostic {
        file: attack.into(),
        line: 2,
        column: 3,
        message: attack.into(),
        fatal: true,
    });
    let html = Report::scan(&scan, &opt).render(OutputFormat::Html);
    assert_eq!(
        html.matches("&lt;/script&gt;&lt;script&gt;&amp;&quot;&#39;")
            .count(),
        2
    );
    assert!(!html.contains(attack));
    assert!(html.contains(":2:3<br>"));
}
