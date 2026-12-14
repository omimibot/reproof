use crate::LIMITS;
use crate::{
    analyzer::{Certificate, Word},
    charset::{Alphabet, MintermId},
    nfa::Graph,
    Block, Budget, Diagnostic, Result, Witness,
};
use std::collections::HashSet;

fn shortest(g: &Graph, start: usize, end: usize, b: &mut Budget) -> Result<Word> {
    if start == end {
        return Ok(vec![]);
    }
    b.charge(g.adj.len())?;
    let mut queue = vec![start];
    let mut pred = vec![None; g.adj.len()];
    let mut pos = 0;
    while pos < queue.len() {
        let u = queue[pos];
        pos += 1;
        for (index, e) in g.adj[u].iter().enumerate() {
            b.charge(1)?;
            if e.to == start || pred[e.to].is_some() {
                continue;
            }
            pred[e.to] = Some((u, index));
            queue.push(e.to);
            if e.to == end {
                let mut cur = end;
                let mut word = vec![];
                while cur != start {
                    let (v, index) = pred[cur].ok_or_else(Diagnostic::internal)?;
                    let edge = g.adj[v][index];
                    if edge.to != cur {
                        return Err(Diagnostic::internal());
                    }
                    word.push(edge.label);
                    cur = v
                }
                word.reverse();
                return Ok(word);
            }
        }
    }
    Err(Diagnostic::internal())
}

#[derive(Clone, Hash, PartialEq, Eq)]
pub(crate) struct Subset {
    states: Vec<usize>,
    final_lf: bool,
}
impl Subset {
    pub fn start() -> Self {
        Self {
            states: vec![0],
            final_lf: false,
        }
    }
    pub fn accepts(&self, g: &Graph, n: usize) -> bool {
        self.final_lf || self.states.iter().any(|&q| g.terminals[q][n] > 0)
    }
    // None is absorbing success. A terminal before a possible final LF
    // survives only until the next boundary and only accepts at EOF.
    pub fn advance(
        &self,
        g: &Graph,
        word: &[MintermId],
        a: &Alphabet,
        b: &mut Budget,
    ) -> Result<Option<Self>> {
        b.charge(self.states.len() + word.len())?;
        let mut cur = self.clone();
        for &label in word {
            let mut states = vec![];
            let mut final_lf = false;
            for q in cur.states {
                b.charge(1 + g.adj[q].len())?;
                if g.terminals[q][label as usize] > 0 {
                    return Ok(None);
                }
                if a.reps[label as usize] == '\n' && g.terminals[q][a.reps.len() + 1] > 0 {
                    final_lf = true
                }
                for e in &g.adj[q] {
                    if e.label == label {
                        states.push(e.to)
                    }
                }
            }
            states.sort_unstable();
            states.dedup();
            cur = Self { states, final_lf }
        }
        Ok(Some(cur))
    }
}

fn closure(g: &Graph, a: &Alphabet, w: &Witness, b: &mut Budget) -> Result<Vec<Subset>> {
    let ids = |s: &str| s.chars().map(|c| a.id(c)).collect::<Word>();
    let Some(first) = Subset::start().advance(g, &ids(&w.prefix), a, b)? else {
        return Ok(vec![]);
    };
    let mut incoming = vec![first];
    let mut total = 0;
    for block in &w.blocks {
        let pump = ids(&block.pump);
        let connector = ids(&block.connector);
        let mut seen = HashSet::new();
        let mut next = vec![];
        for mut state in incoming {
            loop {
                let Some(s) = state.advance(g, &pump, a, b)? else {
                    return Ok(vec![]);
                };
                if seen.contains(&s) {
                    break;
                }
                if total >= LIMITS.subsets {
                    return Err(Diagnostic::limit("rejection subsets", LIMITS.subsets));
                }
                total += 1;
                let Some(t) = s.advance(g, &connector, a, b)? else {
                    return Ok(vec![]);
                };
                b.reserve(256 + 32 * (s.states.len() + t.states.capacity()))?;
                seen.insert(s.clone());
                next.push(t);
                state = s;
            }
        }
        incoming = next
    }
    Ok(incoming)
}

pub fn family(
    g: &Graph,
    a: &Alphabet,
    cert: &Certificate,
    b: &mut Budget,
) -> Result<Option<Witness>> {
    let string = |word: &[MintermId]| {
        word.iter()
            .map(|&id| a.reps[id as usize])
            .collect::<String>()
    };
    let prefix = string(&shortest(g, 0, cert.chain[0].root, b)?);
    let mut blocks: Vec<Block> = vec![];
    for (i, r) in cert.chain.iter().enumerate() {
        let connector = if let Some(next) = cert.chain.get(i + 1) {
            string(&shortest(g, r.target, next.root, b)?)
        } else {
            String::new()
        };
        let pump = string(&r.word);
        // Identical adjacent periods share k copies. Dividing these among
        // a fixed number of transfers preserves the asymptotic degree.
        if let Some(last) = blocks.last_mut() {
            if last.pump == pump && last.connector.is_empty() {
                last.connector = connector;
                continue;
            }
        }
        blocks.push(Block { pump, connector })
    }
    let w = Witness {
        prefix,
        blocks,
        suffix: String::new(),
    };
    // If the first period reaches the root, count that period in k.
    // This changes k to k-1 at the root, preserving polynomial degree.
    // Check the extra small cases as well, falling back to the BFS prefix.
    if matches!(cert.complexity, crate::Complexity::Polynomial { .. })
        && w.prefix == w.blocks[0].pump
    {
        let mut compact = w.clone();
        compact.prefix.clear();
        if let Some(candidate) = rejecting(g, a, compact, b)? {
            return Ok(Some(candidate));
        }
    }
    rejecting(g, a, w, b)
}
fn rejecting(g: &Graph, a: &Alphabet, mut w: Witness, b: &mut Budget) -> Result<Option<Witness>> {
    let endings = closure(g, a, &w, b)?;
    if endings.is_empty() {
        return Ok(None);
    }
    let n = a.reps.len();
    let mut follows = vec![false; n];
    for s in &endings {
        for &q in &s.states {
            b.charge(g.adj[q].len())?;
            for e in &g.adj[q] {
                follows[e.label as usize] = true
            }
        }
    }
    let mut symbols = vec!['_', '!', '\n'];
    let mut rest = a.reps.clone();
    rest.sort_by_key(|&c| (follows[a.id(c) as usize], c));
    for c in rest {
        if !matches!(c, '_' | '!' | '\n') {
            symbols.push(c)
        }
    }
    let mut suffixes = vec![String::new()];
    let mut i = 0;
    while i < suffixes.len() {
        let suffix = suffixes[i].clone();
        i += 1;
        let ids: Word = suffix.chars().map(|c| a.id(c)).collect();
        let mut fails = true;
        for s in &endings {
            let Some(t) = s.advance(g, &ids, a, b)? else {
                fails = false;
                break;
            };
            if t.accepts(g, n) {
                fails = false;
                break;
            }
        }
        if fails {
            w.suffix = suffix;
            return Ok(Some(w));
        }
        if ids.len() < LIMITS.suffix_scalars {
            for &c in &symbols {
                if suffixes.len() == LIMITS.suffix_candidates {
                    break;
                }
                let mut longer = suffix.clone();
                longer.push(c);
                suffixes.push(longer)
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check_pattern, nfa::Program, parser, CheckOptions, Complexity, Flags, MatchMode};
    #[test]
    fn universal_check_must_cover_later_counts() {
        // All suffixes would accept once the second repetition has matched.
        let mut b = Budget::default();
        let ast = parser::parse("aa", Flags::default(), &mut b).unwrap();
        let a = Alphabet::build(&ast.predicates, &mut b).unwrap();
        let g = Graph::build(
            &Program::compile(&ast).unwrap(),
            &a,
            MatchMode::MatchAtStart,
            &mut b,
        )
        .unwrap();
        let w = Witness {
            prefix: String::new(),
            blocks: vec![Block {
                pump: "a".into(),
                connector: String::new(),
            }],
            suffix: String::new(),
        };
        assert!(rejecting(&g, &a, w, &mut b).unwrap().is_none());
    }
    #[test]
    fn deterministic_single_period_and_shortest_cycles() {
        for (pat, pump) in [
            ("^(a|a)+$", "a"),
            ("^(a|aa)+$", "aa"),
            ("^[a-z]+[A-Za-z0-9]*$", "a"),
        ] {
            let r = check_pattern(pat, CheckOptions::default());
            assert_eq!(
                r.findings,
                check_pattern(pat, CheckOptions::default()).findings
            );
            let f = &r.findings[0];
            let w = &f.witness;
            assert_eq!(w.blocks.len(), 1);
            assert_eq!(w.blocks[0].pump, pump);
            assert_eq!(w.suffix, "_");
            assert_eq!(f.samples[0].k, 2);
            assert!(f.samples.len() >= 4);
            for pair in f.samples.windows(2) {
                assert_eq!(
                    pair[1].k,
                    match f.complexity {
                        Complexity::Exponential => pair[0].k + 2,
                        _ => pair[0].k * 2,
                    }
                )
            }
            for r in &f.certificate {
                assert_ne!(r.paths[0], r.paths[1]);
                assert_eq!(r.word.len(), pump.len())
            }
        }
    }
}
