use crate::LIMITS;
use crate::{ast::*, charset::Set, Budget, Diagnostic, DiagnosticKind, Result};
use std::collections::HashMap;
use AssertionKind::*;

enum Item {
    Scalar(char),
    Class(Set),
}
impl Item {
    fn set(self) -> Set {
        match self {
            Self::Scalar(c) => Set::one(c),
            Self::Class(s) => s,
        }
    }
}

pub fn parse(pattern: &str, flags: Flags, b: &mut Budget) -> Result<Ast> {
    if pattern.len() > LIMITS.pattern_bytes {
        return Err(Diagnostic::limit("pattern bytes", LIMITS.pattern_bytes));
    }
    b.reserve(pattern.len() * 512)?;
    b.charge(pattern.len())?;
    let mut p = Parser {
        pattern,
        pos: 0,
        flags,
        ast: Ast::default(),
        ids: HashMap::new(),
    };
    p.ast.root = p.expr()?;
    if p.peek().is_some() {
        return Err(p.error(p.pos, "unexpected closing parenthesis"));
    }
    Ok(p.ast)
}
struct Parser<'a> {
    pattern: &'a str,
    pos: usize,
    flags: Flags,
    ast: Ast,
    ids: HashMap<Set, usize>,
}
impl Parser<'_> {
    fn rest(&self) -> &str {
        &self.pattern[self.pos..]
    }
    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }
    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.next();
            true
        } else {
            false
        }
    }
    fn error(&self, start: usize, message: &str) -> Diagnostic {
        let end = if start == self.pos {
            start + self.peek().map_or(0, char::len_utf8)
        } else {
            self.pos
        };
        Diagnostic {
            kind: DiagnosticKind::ParseError,
            span: Some(Span { start, end }),
            message: message.into(),
        }
    }
    fn unsupported(&self, start: usize, feature: &str) -> Diagnostic {
        Diagnostic {
            kind: DiagnosticKind::UnsupportedFeature,
            ..self.error(start, feature)
        }
    }
    fn node(&mut self, start: usize, kind: Kind) -> Id {
        let id = self.ast.nodes.len();
        self.ast.nodes.push(Node {
            span: Span {
                start,
                end: self.pos,
            },
            kind,
            flags: self.flags,
        });
        id
    }
    fn consume(&mut self, start: usize, set: Set) -> Id {
        let id = *self.ids.entry(set.clone()).or_insert_with(|| {
            self.ast.predicates.push(set);
            self.ast.predicates.len() - 1
        });
        self.node(start, Kind::Consume(id))
    }
    // Only skip between regex tokens. Headers, classes and escapes read verbatim.
    fn skip_verbose(&mut self) {
        if !self.flags.verbose {
            return;
        }
        loop {
            match self.peek() {
                Some(' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') => self.pos += 1,
                Some('#') => self.pos += self.rest().find('\n').unwrap_or(self.rest().len()),
                _ => break,
            }
        }
    }
    fn composite(&mut self, children: Vec<Id>, kind: fn(Vec<Id>) -> Kind) -> Id {
        let start = self.ast.nodes[children[0]].span.start;
        let end = self.ast.nodes[*children.last().unwrap()].span.end;
        let id = self.node(start, kind(children));
        self.ast.nodes[id].span.end = end;
        id
    }
    fn expr(&mut self) -> Result<Id> {
        struct Group {
            open: usize,
            flags: Flags,
            branches: Vec<Id>,
            seq: Vec<Id>,
        }
        let group = |open, flags| Group {
            open,
            flags,
            branches: vec![],
            seq: vec![],
        };
        let mut parents = Vec::new();
        let mut current = group(0, self.flags);
        loop {
            self.skip_verbose();
            let at = self.pos;
            if self.eat('(') {
                let saved = self.flags;
                if self.group_header(at)? {
                    if parents.len() >= LIMITS.nesting {
                        return Err(Diagnostic::limit("group nesting", LIMITS.nesting));
                    }
                    parents.push(current);
                    current = group(at, saved);
                }
                continue;
            }
            if !matches!(self.peek(), None | Some(')' | '|')) {
                let id = self.atom()?;
                current.seq.push(self.quantify(at, id)?);
                continue;
            }
            let seq = std::mem::take(&mut current.seq);
            current.branches.push(match seq.len() {
                0 => self.node(at, Kind::Empty),
                1 => seq[0],
                _ => self.composite(seq, Kind::Concat),
            });
            if self.eat('|') {
                continue;
            }
            let inner = if current.branches.len() == 1 {
                current.branches[0]
            } else {
                self.composite(current.branches, Kind::Alt)
            };
            let Some(parent) = parents.pop() else {
                return Ok(inner);
            };
            if !self.eat(')') {
                return Err(self.error(current.open, "unclosed group"));
            }
            self.flags = current.flags;
            let id = self.node(current.open, Kind::Group(inner));
            let id = self.quantify(current.open, id)?;
            current = parent;
            current.seq.push(id);
        }
    }
    fn number(&mut self) -> Result<u32> {
        let at = self.pos;
        let mut n = 0u32;
        while let Some(d) = self.peek().and_then(|c| c.to_digit(10)) {
            self.next();
            n = n
                .checked_mul(10)
                .and_then(|x| x.checked_add(d))
                .ok_or_else(|| self.error(at, "repeat overflow"))?;
        }
        if at == self.pos {
            return Err(self.error(at, "missing repeat bound"));
        }
        Ok(n)
    }
    fn quantify(&mut self, start: usize, id: Id) -> Result<Id> {
        self.skip_verbose();
        let at = self.pos;
        let (min, max) = match self.peek() {
            Some('*') => {
                self.next();
                (0, None)
            }
            Some('+') => {
                self.next();
                (1, None)
            }
            Some('?') => {
                self.next();
                (0, Some(1))
            }
            Some('{') => {
                self.next();
                let (m, n) = if self.eat(',') {
                    (0, Some(self.number()?))
                } else {
                    let m = self.number()?;
                    let n = if !self.eat(',') {
                        Some(m)
                    } else if self.peek() == Some('}') {
                        None
                    } else {
                        Some(self.number()?)
                    };
                    (m, n)
                };
                if !self.eat('}') || n.is_some_and(|x| x < m) {
                    return Err(self.error(at, "invalid repeat bounds"));
                }
                (m, n)
            }
            _ => return Ok(id),
        };
        if self.eat('+') {
            return Err(self.unsupported(at, "possessive quantifier"));
        }
        let greedy = !self.eat('?');
        if matches!(self.peek(), Some('+' | '?' | '*' | '{')) {
            return Err(self.error(at, "stacked quantifiers"));
        }
        Ok(self.node(start, Kind::Repeat(id, RepeatBounds { min, max, greedy })))
    }
    fn atom(&mut self) -> Result<Id> {
        let at = self.pos;
        let c = self.next().unwrap();
        let set = match c {
            '[' => self.class(at)?,
            '.' => {
                if self.flags.dot_all {
                    Set::range('\0', char::MAX)
                } else {
                    Set::one('\n').complement()
                }
            }
            '^' | '$' => {
                return Ok(self.node(at, Kind::Assert(if c == '^' { StartLine } else { EndLine })))
            }
            '\\' => {
                let assertion = match self.peek() {
                    Some('A') => Some(StartText),
                    Some('Z') => Some(EndTextOptLf),
                    Some('z') => Some(EndText),
                    Some('b') => Some(WordBoundary),
                    Some('B') => Some(NotWordBoundary),
                    _ => None,
                };
                if let Some(a) = assertion {
                    self.next();
                    return Ok(self.node(at, Kind::Assert(a)));
                }
                self.escape(at)?.set().fold(self.flags.ignore_case)
            }
            '*' | '+' | '?' | '{' => return Err(self.error(at, "missing repeat operand")),
            _ => Set::one(c).fold(self.flags.ignore_case),
        };
        Ok(self.consume(at, set))
    }
    // A bare inline flag change has no group body.
    fn group_header(&mut self, at: usize) -> Result<bool> {
        if self.eat('*') {
            return Err(self.unsupported(at, "backtracking verb"));
        }
        if self.eat('?') {
            match self.peek() {
                Some(':') => {
                    self.next();
                }
                Some('=' | '!') => {
                    self.next();
                    return Err(self.unsupported(at, "lookahead"));
                }
                Some('>') => {
                    self.next();
                    return Err(self.unsupported(at, "atomic group"));
                }
                Some('(') => {
                    self.next();
                    return Err(self.unsupported(at, "conditional"));
                }
                Some('R' | '0'..='9' | '&' | '+') => {
                    self.next();
                    return Err(self.unsupported(at, "recursion"));
                }
                Some('P' | '<') => {
                    if self.eat('P') {
                        if self.eat('=') {
                            return Err(self.unsupported(at, "named backreference"));
                        }
                        if self.eat('>') {
                            return Err(self.unsupported(at, "recursion"));
                        }
                    }
                    if !self.eat('<') {
                        return Err(self.error(at, "expected capture name"));
                    }
                    if self.eat('=') || self.eat('!') {
                        return Err(self.unsupported(at, "lookbehind"));
                    }
                    let name = self.pos;
                    while let Some(c) = self.peek() {
                        if c == '_'
                            || c.is_ascii_alphabetic()
                            || (name != self.pos && c.is_ascii_digit())
                        {
                            self.next();
                        } else {
                            break;
                        }
                    }
                    if self.pos == name || !self.eat('>') {
                        return Err(self.error(at, "invalid capture name"));
                    }
                }
                _ => {
                    let mut enable = true;
                    let mut count = 0;
                    loop {
                        match self.next() {
                            Some('-') if enable => {
                                if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                                    return Err(self.unsupported(at, "relative recursion"));
                                }
                                enable = false;
                                count = 0;
                                continue;
                            }
                            Some('i') => self.flags.ignore_case = enable,
                            Some('m') => self.flags.multi_line = enable,
                            Some('s') => self.flags.dot_all = enable,
                            Some('x') => self.flags.verbose = enable,
                            Some(')') if count > 0 => return Ok(false),
                            Some(':') if count > 0 => break,
                            None | Some(':' | ')' | '-') => {
                                return Err(self.error(at, "malformed inline flags"))
                            }
                            _ => return Err(self.unsupported(at, "unsupported flag or group")),
                        }
                        count += 1
                    }
                }
            }
        }
        Ok(true)
    }
    fn hex(&mut self, at: usize, n: usize, braces: bool) -> Result<char> {
        let mut value = 0;
        for i in 0..n {
            if braces && i > 0 && self.peek() == Some('}') {
                break;
            }
            let d = self
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| self.error(at, "expected hexadecimal digit"))?;
            value = value * 16 + d;
        }
        if braces && !self.eat('}') {
            return Err(self.error(at, "invalid Unicode escape"));
        }
        char::from_u32(value).ok_or_else(|| self.error(at, "invalid scalar"))
    }
    fn escape(&mut self, at: usize) -> Result<Item> {
        let c = self
            .next()
            .ok_or_else(|| self.error(at, "trailing escape"))?;
        Ok(Item::Scalar(match c {
            'd' | 'D' | 'w' | 'W' | 's' | 'S' => {
                let s = Set::ascii(match c.to_ascii_lowercase() {
                    'd' => "digit",
                    'w' => "word",
                    _ => "space",
                })
                .unwrap();
                return Ok(Item::Class(if c.is_ascii_uppercase() {
                    s.complement()
                } else {
                    s
                }));
            }
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => '\x08',
            'x' => self.hex(at, 2, false)?,
            'u' => {
                let braces = self.eat('{');
                self.hex(at, if braces { 6 } else { 4 }, braces)?
            }
            '1'..='9' | 'k' | 'g' => return Err(self.unsupported(at, "backreference")),
            ' ' if self.flags.verbose => ' ',
            c if c.is_ascii_punctuation() => c,
            _ => return Err(self.error(at, "unknown escape")),
        }))
    }
    fn item(&mut self) -> Result<Item> {
        let at = self.pos;
        if ["&&", "--", "~~", "||"]
            .iter()
            .any(|op| self.rest().starts_with(op))
        {
            self.pos += 2;
            return Err(self.unsupported(at, "class set operation"));
        }
        match self.next() {
            Some('\\') => self.escape(at),
            Some('[') if self.eat(':') => {
                let start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
                    self.next();
                }
                let name = &self.pattern[start..self.pos];
                if !self.eat(':') || !self.eat(']') {
                    return Err(self.error(at, "malformed POSIX item"));
                }
                Ok(Item::Class(
                    Set::ascii(name).ok_or_else(|| self.error(at, "unknown POSIX item"))?,
                ))
            }
            Some('[') => Err(self.unsupported(at, "nested class")),
            Some(c) => Ok(Item::Scalar(c)),
            None => Err(self.error(at, "missing class item")),
        }
    }
    fn class(&mut self, at: usize) -> Result<Set> {
        let neg = self.eat('^');
        let start = self.pos;
        let mut s = Set::default();
        while self.peek() != Some(']') {
            if self.peek().is_none() {
                return Err(self.error(at, "unclosed class"));
            }
            let left = self.item()?;
            if self.peek() == Some('-')
                && !self.rest().starts_with("-]")
                && !self.rest().starts_with("--")
            {
                self.next();
                match (left, self.item()?) {
                    (Item::Scalar(a), Item::Scalar(b)) if a <= b => s.append(Set::range(a, b)),
                    _ => return Err(self.error(at, "invalid range")),
                }
            } else {
                s.append(left.set())
            }
        }
        if self.pos == start {
            return Err(self.error(at, "empty class"));
        }
        self.next();
        s.normalize();
        let s = s.fold(self.flags.ignore_case);
        Ok(if neg { s.complement() } else { s })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn error(s: &str) -> Diagnostic {
        parse(s, Flags::default(), &mut Budget::default())
            .err()
            .unwrap_or_else(|| panic!("accepted {s}"))
    }
    #[test]
    fn malformed() {
        for pat in [
            r"\q",
            r"\x0",
            r"\uD800",
            r"\u{110000}",
            r"\u{}",
            r"\u{abcdef1}",
            r"\u12az",
            "[z-a]",
            r"[\w-a]",
            "[a-\\d]",
            "[]",
            "[^]",
            "[a",
            "(?<123>a)",
            "(?P<>a)",
            "(",
            "a)",
            "*a",
            "a?*",
            "a{3,1}",
            "a{2",
            "a{4294967296}",
            "a{}",
            "a{,}",
            "a{,3",
            "a{,4294967296}",
            "(?x)( ?x)",
            "a???",
            "[[:nope:]]",
            "(?-)",
        ] {
            assert_eq!(error(pat).kind, DiagnosticKind::ParseError, "{pat}");
        }
        let d = error("é\\q");
        assert_eq!(d.span, Some(Span { start: 2, end: 4 }));
    }
    #[test]
    fn verbose_spans_and_bounds() {
        let pattern = "(?x) # π\n  a # comment\n {,3}? b | c # trailing";
        let ast = parse(pattern, Flags::default(), &mut Budget::default()).unwrap();
        let spans: Vec<_> = ast
            .nodes
            .iter()
            .map(|n| &pattern[n.span.start..n.span.end])
            .collect();
        assert_eq!(
            spans,
            [
                "a",
                "a # comment\n {,3}?",
                "b",
                "a # comment\n {,3}? b",
                "c",
                "a # comment\n {,3}? b | c"
            ]
        );
        assert!(matches!(
            ast.nodes[1].kind,
            Kind::Repeat(
                _,
                RepeatBounds {
                    min: 0,
                    max: Some(3),
                    greedy: false
                }
            )
        ));
        let invalid = "(?x) # π\n  *";
        assert_eq!(
            error(invalid).span.unwrap().start,
            invalid.find('*').unwrap()
        );
        let d = error("a{,3}+");
        assert_eq!(d.kind, DiagnosticKind::UnsupportedFeature);
        assert_eq!(d.message, "possessive quantifier");
        assert_eq!(d.span, Some(Span { start: 1, end: 6 }));
    }
    #[test]
    fn limits() {
        assert_eq!(error(&"é".repeat(8193)).kind, DiagnosticKind::LimitExceeded);
        for depth in [128, 129] {
            let pat = format!("{}a{}", "(".repeat(depth), ")".repeat(depth));
            let r = crate::check_pattern(&pat, crate::CheckOptions::default());
            if depth == 128 {
                assert!(r.diagnostics.is_empty(), "{r:?}")
            } else {
                assert_eq!(r.diagnostics[0].kind, DiagnosticKind::LimitExceeded)
            }
        }
    }
}

#[test]
fn nested_compilation_on_small_stack() {
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            let pattern = format!(
                "{}a{}",
                "(a|b".repeat(LIMITS.nesting),
                "){1}".repeat(LIMITS.nesting)
            );
            let ast = parse(&pattern, Flags::default(), &mut Budget::default()).unwrap();
            let p = crate::nfa::Program::compile(&ast).unwrap();
            assert_eq!(p.code.len(), 2 + 3 * LIMITS.nesting);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn hostile_counts_and_utf8_spans() {
    use crate::{check_pattern, CheckOptions};
    let check = |pat: &str| check_pattern(pat, CheckOptions::default());
    for pat in [
        "a{999999999}",
        "(é?){4294967295,}",
        "a{0,4294967295}",
        &"(".repeat(16384),
    ] {
        assert_eq!(
            check(pat).diagnostics[0].kind,
            DiagnosticKind::LimitExceeded
        );
    }
    for pat in [
        "é{4294967296}",
        "💡\\",
        r"\u{DFFF}",
        r"\u{💡}",
        r"\xλ",
        "é)",
    ] {
        let report = check(pat);
        let d = &report.diagnostics[0];
        assert_eq!(d.kind, DiagnosticKind::ParseError);
        let span = d.span.unwrap();
        assert!(pat.get(span.start..span.end).is_some());
    }
    assert!(check("").diagnostics.is_empty());
}
