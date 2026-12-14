use crate::LIMITS;
use crate::{
    ast::*,
    charset::{Alphabet, MintermId},
    Budget, Diagnostic, MatchMode, Result,
};
use AssertionKind::*;

#[derive(Clone, Copy, Debug)]
pub enum Inst {
    Consume(usize, usize),
    Split(usize, usize),
    Jump(usize),
    Assert(AssertionKind, bool, usize),
    LoopEnter(usize, usize),
    LoopCheck(usize, usize, usize),
    Accept,
}
use Inst::*;
pub struct Program {
    pub code: Vec<Inst>,
    pub entry: usize,
    pub loops: usize,
}
impl Program {
    pub fn compile(ast: &Ast) -> Result<Self> {
        let mut p = Self {
            code: vec![Accept],
            entry: 0,
            loops: 0,
        };
        p.entry = p.emit(ast, ast.root, 0)?;
        Ok(p)
    }
    fn add(&mut self, i: Inst) -> Result<usize> {
        let pc = self.code.len();
        if pc >= LIMITS.instructions {
            return Err(Diagnostic::limit(
                "program instructions",
                LIMITS.instructions,
            ));
        }
        self.code.push(i);
        Ok(pc)
    }
    // Compile backwards with a known exit. (split pc, arm index) identifies a choice.
    fn emit(&mut self, a: &Ast, id: Id, out: usize) -> Result<usize> {
        // A single group can add several AST levels. Keep continuations on
        // the heap, including a single counter per repeat regardless of size.
        enum Task<'a> {
            Emit(Id),
            Alt(&'a [Id], usize),
            Join(usize),
            Copies(Id, u32, u32, usize, bool),
            Optional(usize, bool),
            Loop(usize, usize, usize, bool, bool),
        }
        use Task::*;
        let mut next = out;
        let mut tasks = vec![Emit(id)];
        let split = |body, exit, greedy| {
            if greedy {
                Split(body, exit)
            } else {
                Split(exit, body)
            }
        };
        while let Some(task) = tasks.pop() {
            match task {
                Emit(id) => {
                    let node = &a.nodes[id];
                    match &node.kind {
                        Kind::Empty => next = self.add(Jump(next))?,
                        Kind::Consume(p) => next = self.add(Consume(*p, next))?,
                        Kind::Assert(k) => {
                            next = self.add(Assert(*k, node.flags.multi_line, next))?
                        }
                        Kind::Group(child) => tasks.push(Emit(*child)),
                        Kind::Concat(ids) => tasks.extend(ids.iter().copied().map(Emit)),
                        Kind::Alt(ids) => {
                            let (last, rest) = ids.split_last().ok_or_else(Diagnostic::internal)?;
                            tasks.push(Alt(rest, next));
                            tasks.push(Emit(*last));
                        }
                        Kind::Repeat(child, bounds) => {
                            let RepeatBounds { min, max, greedy } = *bounds;
                            if max.unwrap_or(min) as usize > LIMITS.instructions - self.code.len() {
                                let mut err =
                                    Diagnostic::limit("program instructions", LIMITS.instructions);
                                err.span = Some(node.span);
                                return Err(err);
                            }
                            let exit = next;
                            if let Some(max) = max {
                                if max == 0 {
                                    next = self.add(Jump(exit))?;
                                } else {
                                    tasks.push(Copies(*child, min, max - min, exit, greedy));
                                }
                            } else {
                                // Share the last mandatory copy with the loop.
                                tasks.push(Copies(*child, min.saturating_sub(1), 0, exit, greedy));
                                let branch = self.add(Jump(exit))?;
                                if let Kind::Consume(pred) = a.nodes[*child].kind {
                                    let body = self.add(Consume(pred, branch))?;
                                    self.code[branch] = split(body, exit, greedy);
                                    next = if min > 0 { body } else { branch };
                                } else {
                                    let slot = self.loops;
                                    self.loops += 1;
                                    next = self.add(LoopCheck(slot, branch, exit))?;
                                    tasks.push(Loop(slot, branch, exit, greedy, min > 0));
                                    tasks.push(Emit(*child));
                                }
                            }
                        }
                    }
                }
                Alt(ids, exit) => {
                    if let Some((&child, rest)) = ids.split_last() {
                        tasks.push(Alt(rest, exit));
                        tasks.push(Join(next));
                        tasks.push(Emit(child));
                        next = exit;
                    }
                }
                Join(other) => next = self.add(Split(next, other))?,
                Copies(child, required, optional, exit, greedy) => {
                    if optional > 0 {
                        tasks.push(Copies(child, required, optional - 1, exit, greedy));
                        tasks.push(Optional(exit, greedy));
                    } else if required > 0 {
                        tasks.push(Copies(child, required - 1, 0, exit, greedy));
                    } else {
                        continue;
                    }
                    tasks.push(Emit(child));
                }
                Optional(exit, greedy) => next = self.add(split(next, exit, greedy))?,
                Loop(slot, branch, exit, greedy, mandatory) => {
                    let enter = self.add(LoopEnter(slot, next))?;
                    self.code[branch] = split(enter, exit, greedy);
                    next = if mandatory { enter } else { branch };
                }
            }
        }
        Ok(next)
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub enum Boundary {
    Start,
    Lf,
    Word,
    Other,
}
impl Boundary {
    pub fn of(c: char) -> Self {
        match c {
            '\n' => Self::Lf,
            '_' | 'a'..='z' | 'A'..='Z' | '0'..='9' => Self::Word,
            _ => Self::Other,
        }
    }
}
/// None fails. Some(true) requires EOF after the next LF.
pub fn assertion(
    kind: AssertionKind,
    multi: bool,
    prev: Boundary,
    next: Option<Boundary>,
) -> Option<bool> {
    use Boundary::*;
    let boundary = (prev == Word) != (next == Some(Word));
    let ok = match kind {
        StartText => prev == Start,
        StartLine => prev == Start || multi && prev == Lf,
        EndText => next.is_none(),
        EndTextOptLf | EndLine => {
            if next == Some(Lf) {
                return Some(!(matches!(kind, EndLine) && multi));
            }
            next.is_none()
        }
        WordBoundary => boundary,
        NotWordBoundary => !boundary,
    };
    ok.then_some(false)
}

/// Identifier for a consuming transition in one pattern graph.
pub type EdgeId = usize;
#[derive(Clone, Copy, Debug)]
pub struct Edge {
    pub id: EdgeId,
    pub label: MintermId,
    pub to: usize,
}
#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct Context {
    pc: usize,
    prev: Boundary,
    pending_end: bool,
}
pub struct Graph {
    pub search_states: Vec<usize>,
    pub adj: Vec<Vec<Edge>>,
    // Last two columns denote EOF and conditional final LF. Preserve terminal path multiplicities.
    pub terminals: Vec<Vec<u32>>,
    pub edge_count: usize,
}
const SEARCH: usize = usize::MAX;
impl Graph {
    pub fn build(p: &Program, a: &Alphabet, mode: MatchMode, b: &mut Budget) -> Result<Self> {
        let mut g = Self {
            search_states: vec![],
            adj: vec![],
            terminals: vec![],
            edge_count: 0,
        };
        let mut states = vec![Context {
            pc: if mode == MatchMode::Search {
                SEARCH
            } else {
                p.entry
            },
            prev: Boundary::Start,
            pending_end: false,
        }];
        let mut ids = std::collections::HashMap::from([(states[0], 0)]);
        let n = a.reps.len();
        while g.adj.len() < states.len() {
            let from = g.adj.len();
            let ctx = states[from];
            if ctx.pc == SEARCH {
                g.search_states.push(from);
            }
            b.reserve(384 + 4 * (n + 2))?;
            let mut final_lf = 0;
            let mut terminals = Vec::with_capacity(n + 2);
            terminals.resize(n + 1, 0);
            let mut edges = vec![];
            for (i, count) in terminals.iter_mut().enumerate() {
                let look = a.reps.get(i).copied().map(Boundary::of);
                if ctx.pending_end && look.is_some() {
                    b.charge(1)?;
                    continue;
                }
                let mut consume = |pc, pending_end, b: &mut Budget| -> Result<()> {
                    if g.edge_count >= LIMITS.consuming_edges {
                        return Err(Diagnostic::limit("consuming edges", LIMITS.consuming_edges));
                    }
                    let dest = Context {
                        pc,
                        prev: look.unwrap(),
                        pending_end,
                    };
                    let to = if let Some(&to) = ids.get(&dest) {
                        to
                    } else {
                        if states.len() >= LIMITS.states {
                            return Err(Diagnostic::limit("contextual states", LIMITS.states));
                        }
                        let to = states.len();
                        states.push(dest);
                        ids.insert(dest, to);
                        to
                    };
                    b.reserve(96)?;
                    edges.push(Edge {
                        id: g.edge_count,
                        label: i as MintermId,
                        to,
                    });
                    g.edge_count += 1;
                    Ok(())
                };
                let entry = if ctx.pc == SEARCH {
                    if look.is_some() {
                        consume(SEARCH, false, b)?
                    }
                    p.entry
                } else {
                    ctx.pc
                };
                // Guards are persistent lists of entries since the preceding consume.
                // A LoopCheck always closes the innermost still active entry.
                let mut todo = vec![(entry, false, None::<usize>)];
                let mut guards: Vec<(usize, Option<usize>)> = vec![];
                let mut guard_bytes = 0;
                while let Some((pc, pending, head)) = todo.pop() {
                    b.charge(1)?;
                    match p.code[pc] {
                        Accept => {
                            if look.is_none() || mode != MatchMode::FullMatch {
                                if pending {
                                    final_lf += 1
                                } else {
                                    *count += 1
                                }
                            }
                        }
                        Consume(pred, to) => {
                            if look.is_some() && a.matches(pred, i as MintermId) {
                                consume(to, pending, b)?
                            }
                        }
                        Jump(to) => todo.push((to, pending, head)),
                        Split(l, r) => {
                            todo.push((r, pending, head));
                            todo.push((l, pending, head))
                        }
                        Assert(k, m, to) => {
                            if let Some(end) = assertion(k, m, ctx.prev, look) {
                                todo.push((to, pending || end, head))
                            }
                        }
                        LoopEnter(slot, to) => {
                            if guards.len() == guards.capacity() {
                                let extra = guards.capacity().max(4)
                                    * std::mem::size_of::<(usize, Option<usize>)>();
                                b.reserve(extra)?;
                                guard_bytes += extra;
                            }
                            guards.push((slot, head));
                            todo.push((to, pending, Some(guards.len() - 1)))
                        }
                        LoopCheck(slot, again, exit) => match head {
                            Some(h) if guards[h].0 == slot => {
                                todo.push((exit, pending, guards[h].1))
                            }
                            _ => todo.push((again, pending, head)),
                        },
                    }
                }
                b.bytes -= guard_bytes;
            }
            terminals.push(final_lf);
            g.adj.push(edges);
            g.terminals.push(terminals)
        }
        Ok(g)
    }
}
