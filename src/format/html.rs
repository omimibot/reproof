use super::{advice, complexity, flags, mode, safe, severity, Entry, Report, GAP, MODEL};
use reproof::Complexity;
use std::fmt::Write;

// Only interpolate untrusted values in HTML text nodes. Attributes and scripts
// use fixed tokens, booleans and numbers exclusively.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in safe(value).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

impl Report<'_> {
    pub(super) fn html(&self) -> String {
        let mut out = include_str!("header.html").replace('\r', "");
        write!(
            out,
            "<p>{MODEL} · Mode {} · Step limit {}",
            self.mode(),
            self.opt.check.max_steps
        )
        .unwrap();
        if let Some(scan) = self.scan {
            write!(
                out,
                " · Files scanned {} · Suppressed {}",
                scan.files_scanned, scan.suppressed
            )
            .unwrap();
            for (kind, count) in &scan.skipped {
                write!(out, " · Skipped {} ({count})", escape(kind)).unwrap();
            }
        }
        out.push_str("</p><dl>");
        for (label, count) in [
            ("Patterns", self.patterns),
            ("Verified", self.findings.len()),
            ("Candidates", self.candidates.len()),
            ("Diagnostics", self.notes.len()),
        ] {
            write!(out, "<div><dt>{label}</dt><dd>{count}</dd></div>").unwrap();
        }
        out.push_str("</dl><h2>Findings</h2>");
        if self.findings.is_empty() && self.candidates.is_empty() {
            out.push_str("<p>No findings or candidates.</p>");
        } else {
            out.push_str(r#"<div role="group" aria-label="Filter findings" hidden>"#);
            for name in ["All", "Exponential", "Polynomial", "Verified"] {
                write!(
                    out,
                    r#"<button data-filter="{}" aria-pressed="{}">{name}</button>"#,
                    name.to_ascii_lowercase(),
                    name == "All"
                )
                .unwrap();
            }
            out.push_str(
                r#"</div><p id="empty" role="status" hidden>No results match this filter.</p>"#,
            );
            for entry in self.findings.iter().chain(&self.candidates) {
                card(&mut out, entry);
            }
        }
        if !self.notes.is_empty() {
            out.push_str("<h2>Diagnostics</h2><ul>");
            for n in &self.notes {
                let file = n
                    .file
                    .map_or_else(|| "Pattern".into(), |p| escape(&p.to_string_lossy()));
                write!(
                    out,
                    "<li><strong>{}</strong> · {file}:{}:{}<br>{}</li>",
                    escape(&n.kind),
                    n.line,
                    n.column,
                    escape(&n.message)
                )
                .unwrap();
            }
            out.push_str("</ul>");
        }
        write!(
            out,
            "<footer>{GAP}</footer></main><script>{}</script></body></html>",
            include_str!("report.js").replace('\r', "")
        )
        .unwrap();
        out
    }
}

fn card(out: &mut String, (p, f): &Entry<'_>) {
    let (class, _) = complexity(f);
    let status = if f.verified { "Verified" } else { "Candidate" };
    write!(out, r#"<details data-complexity="{}" data-verified="{}"><summary><span class="badge">{}</span> <strong>{class}</strong>"#,
        class.to_ascii_lowercase(), f.verified, severity(f)).unwrap();
    if let Complexity::Polynomial { degree } = f.complexity {
        write!(out, " O(n<sup>{degree}</sup>)").unwrap();
    }
    write!(
        out,
        " · {status} · {}<code>{}</code>",
        escape(f.rule_id),
        escape(p.decoded)
    )
    .unwrap();
    if let Some(o) = p.source {
        write!(
            out,
            "<small>{}:{}:{}</small>",
            escape(&o.file.to_string_lossy()),
            o.line,
            o.column
        )
        .unwrap();
    }
    let options = p.analysis.options;
    let assumed = if p.source.is_some_and(|o| o.assumed_search) {
        " (assumed)"
    } else {
        ""
    };
    let flags = flags(options.flags);
    write!(out, "</summary><section><h3>Proof summary</h3><p>Mode {}{assumed} · Flags <code>{}</code> · Certificate relations {}</p>",
        mode(options.mode), if flags.is_empty() { "none" } else { &flags }, f.certificate.len()).unwrap();
    if f.search_restart {
        out.push_str("<p>Repeated search starts contribute to the growth.</p>");
    }
    if f.verified {
        out.push_str("<p>The automaton admits ambiguous paths. Rejection was proven and VM replay confirmed the growth.</p>");
    } else if let Some(reason) = &f.reason {
        write!(out, "<p>Replay incomplete. {}</p>", escape(reason)).unwrap();
    }
    write!(
        out,
        "<h3>Attack witness</h3><pre>{}</pre>",
        escape(&f.witness.formula())
    )
    .unwrap();
    let k = f.samples.first().map_or(1, |s| s.k);
    if let Some(input) = f.witness.expand(k) {
        write!(out, "Example input (k={k})<pre>{}</pre>", escape(&input)).unwrap();
    }
    out.push_str("<h3>VM steps</h3>");
    if f.samples.is_empty() {
        out.push_str("<p>No samples recorded.</p>");
    }
    for s in &f.samples {
        write!(
            out,
            "<div>k={} · {} steps · {:?}</div>",
            s.k, s.steps, s.outcome
        )
        .unwrap();
    }
    write!(out, "<p>{}</p></section></details>", escape(&advice(f))).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_entities_and_invisible_controls() {
        assert_eq!(escape("<script>&\"'"), "&lt;script&gt;&amp;&quot;&#39;");
        assert_eq!(escape("&lt;\n\u{202e}雪"), "&amp;lt;\\n\\u{202e}雪");
    }
}
