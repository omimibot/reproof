use crate::charset::Set;

/// Half-open byte offsets in the original UTF-8 pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Inclusive byte offset.
    pub start: usize,
    /// Exclusive byte offset.
    pub end: usize,
}

/// Initial or effective matching flags. All are off by default.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    /// Fold ASCII letters without regard to case (i).
    pub ignore_case: bool,
    /// Allow line anchors at LF boundaries (m).
    pub multi_line: bool,
    /// Allow dot to match LF (s).
    pub dot_all: bool,
    /// Ignore unescaped whitespace and # comments outside character classes (x).
    pub verbose: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum AssertionKind {
    StartText,
    EndText,
    EndTextOptLf,
    StartLine,
    EndLine,
    WordBoundary,
    NotWordBoundary,
}
#[derive(Clone, Copy, Debug)]
pub struct RepeatBounds {
    pub min: u32,
    pub max: Option<u32>,
    pub greedy: bool,
}
pub type Id = usize;
pub enum Kind {
    Empty,
    Consume(usize),
    Assert(AssertionKind),
    Group(Id),
    Concat(Vec<Id>),
    Alt(Vec<Id>),
    Repeat(Id, RepeatBounds),
}
pub struct Node {
    pub span: Span,
    pub kind: Kind,
    pub flags: Flags,
}
#[derive(Default)]
pub struct Ast {
    pub nodes: Vec<Node>,
    pub predicates: Vec<Set>,
    pub root: Id,
}
