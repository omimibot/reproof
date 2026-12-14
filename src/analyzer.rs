use crate::LIMITS;
use crate::{
    charset::MintermId,
    nfa::{Edge, EdgeId, Graph},
    Budget, Complexity, Diagnostic, Result,
};
use std::collections::HashMap;

/// Sequence of alphabet class identifiers.
pub type Word = Vec<MintermId>;
/// Stable state and edge numbers in the counting automaton. EDA has
/// two return paths. IDA has a return, a transfer and a second return.
#[derive(Debug, PartialEq, Eq)]
pub struct Relation {
    /// State where the first loop begins.
    pub root: usize,
    /// State reached by transfer, equal to the root for exponential ambiguity.
    pub target: usize,
    /// Sequence of alphabet classes consumed by each path.
    pub word: Word,
    /// Ordered edge IDs for each distinct traversal.
    pub paths: Vec<Vec<EdgeId>>,
}
pub struct Certificate {
    pub complexity: Complexity,
    pub chain: Vec<Relation>,
}
impl Relation {
    pub(crate) fn bytes(&self) -> usize {
        256 + 2 * self.word.capacity() + self.paths.iter().map(|v| 8 * v.capacity()).sum::<usize>()
    }
}
impl Certificate {
    pub fn bytes(&self) -> usize {
        self.chain.iter().map(Relation::bytes).sum()
    }
    fn validate(&self, w: &Work, b: &mut Budget) -> Result<()> {
        let exponential = self.complexity == Complexity::Exponential;
        for r in &self.chain {
            if r.word.is_empty()
                || (r.root == r.target) != exponential
                || r.paths.len() != if exponential { 2 } else { 3 }
                || r.paths[0] == r.paths[1]
            {
                return Err(Diagnostic::internal());
            }
            for (i, path) in r.paths.iter().enumerate() {
                let mut q = if i == 2 { r.target } else { r.root };
                if path.len() != r.word.len() {
                    return Err(Diagnostic::internal());
                }
                for (&id, &label) in path.iter().zip(&r.word) {
                    b.charge(w[q].len())?;
                    q = w[q]
                        .iter()
                        .find(|e| e.id == id && e.label == label)
                        .ok_or_else(Diagnostic::internal)?
                        .to;
                }
                if q != if i == 0 { r.root } else { r.target } {
                    return Err(Diagnostic::internal());
                }
            }
        }
        Ok(())
    }
}
type Work = Vec<Vec<Edge>>;
fn counting(g: &Graph, n: usize, b: &mut Budget) -> Result<Work> {
    let sink = g.adj.len();
    let added = (sink + 1) * n;
    b.charge(added)?;
    b.reserve(32 * (added + g.edge_count + sink + 1))?;
    let mut id = g.edge_count;
    let mut work = Vec::with_capacity(sink + 1);
    for q in 0..=sink {
        let original = g.adj.get(q).map_or(&[][..], Vec::as_slice);
        let mut row = Vec::with_capacity(n + original.len());
        let mut iter = original.iter().peekable();
        for label in 0..n as u16 {
            while iter.peek().is_some_and(|e| e.label == label) {
                row.push(*iter.next().unwrap())
            }
            row.push(Edge {
                id,
                label,
                to: sink,
            });
            id += 1;
        }
        work.push(row)
    }
    Ok(work)
}

impl Budget {
    fn vertex(&mut self) -> Result<()> {
        self.vertices += 1;
        if self.vertices > LIMITS.product_vertices {
            return Err(Diagnostic::limit(
                "product vertices",
                LIMITS.product_vertices,
            ));
        }
        self.reserve(288)
    }
    fn edge(&mut self) -> Result<()> {
        self.edges += 1;
        if self.edges > LIMITS.product_edges {
            return Err(Diagnostic::limit("product edges", LIMITS.product_edges));
        }
        Ok(())
    }
}
trait Target {
    fn to(&self) -> usize;
}
impl Target for Edge {
    fn to(&self) -> usize {
        self.to
    }
}
#[derive(Clone, Copy)]
struct Link {
    to: usize,
    left: u32,
    right: u32,
}
impl Target for Link {
    fn to(&self) -> usize {
        self.to
    }
}

// Iterative Kosaraju. Component numbers are in topological order.
fn components<T: Target>(adj: &[Vec<T>], b: &mut Budget) -> Result<Vec<usize>> {
    let n = adj.len();
    b.reserve(128 * n)?;
    let mut rev = vec![vec![]; n];
    let mut seen = vec![false; n];
    let mut order = vec![];
    for root in 0..n {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut stack = vec![(root, 0)];
        while let Some((u, i)) = stack.pop() {
            if let Some(e) = adj[u].get(i) {
                b.charge(1)?;
                b.reserve(32)?;
                let v = e.to();
                rev[v].push(u);
                stack.push((u, i + 1));
                if !seen[v] {
                    seen[v] = true;
                    stack.push((v, 0))
                }
            } else {
                order.push(u)
            }
        }
    }
    let mut ids = vec![usize::MAX; n];
    let mut id = 0;
    for root in order.into_iter().rev() {
        if ids[root] != usize::MAX {
            continue;
        }
        let mut stack = vec![root];
        ids[root] = id;
        while let Some(u) = stack.pop() {
            b.charge(rev[u].len())?;
            for &v in &rev[u] {
                if ids[v] == usize::MAX {
                    ids[v] = id;
                    stack.push(v)
                }
            }
        }
        id += 1;
    }
    Ok(ids)
}

// Rows are sorted by label, including the synthetic stopping edges.
fn matching(row: &[Edge], label: MintermId, b: &mut Budget) -> Result<std::ops::Range<usize>> {
    let start = row.partition_point(|e| e.label < label);
    let end = row.partition_point(|e| e.label <= label);
    b.charge(2 * (row.len().ilog2() as usize + 1))?;
    Ok(start..end)
}

fn square(w: &Work, b: &mut Budget) -> Result<Vec<Certificate>> {
    let mut states = vec![];
    let mut ids = HashMap::new();
    let mut adj = vec![];
    for q in 0..w.len() {
        b.vertex()?;
        ids.insert((q, q), q);
        states.push((q, q))
    }
    while adj.len() < states.len() {
        let (x, y) = states[adj.len()];
        let mut row = vec![];
        for (i, l) in w[x].iter().enumerate() {
            for j in matching(&w[y], l.label, b)? {
                b.charge(1)?;
                let r = w[y][j];
                b.edge()?;
                b.reserve(64)?;
                let key = (l.to, r.to);
                let to = if let Some(&v) = ids.get(&key) {
                    v
                } else {
                    b.vertex()?;
                    let v = states.len();
                    states.push(key);
                    ids.insert(key, v);
                    v
                };
                row.push(Link {
                    to,
                    left: i as u32,
                    right: j as u32,
                });
            }
        }
        adj.push(row)
    }
    let comp = components(&adj, b)?;
    let mut divergent = vec![false; adj.len()];
    for (v, &(x, y)) in states.iter().enumerate() {
        if x != y
            || adj[v]
                .iter()
                .any(|e| comp[e.to] == comp[v] && e.left != e.right)
        {
            divergent[comp[v]] = true
        }
    }
    let mut out = vec![];
    for q in 0..w.len() {
        if !divergent[comp[q]] {
            continue;
        }
        // BFS with a sticky divergence bit. Keep both arm indices for validation.
        let mut queue = vec![(q, false)];
        let mut pred = HashMap::new();
        b.vertex()?;
        let mut pos = 0;
        while !pred.contains_key(&(q, true)) {
            let &(u, d) = queue.get(pos).ok_or_else(Diagnostic::internal)?;
            pos += 1;
            let (x, y) = states[u];
            for &e in &adj[u] {
                b.charge(1)?;
                if comp[e.to] != comp[q] {
                    continue;
                }
                b.edge()?;
                let diff = w[x][e.left as usize].id != w[y][e.right as usize].id;
                let key = (e.to, d || diff);
                if key != (q, false) && !pred.contains_key(&key) {
                    b.vertex()?;
                    pred.insert(key, ((u, d), e));
                    queue.push(key)
                }
            }
        }
        let mut key = (q, true);
        let mut word = vec![];
        let mut paths = vec![vec![], vec![]];
        while key != (q, false) {
            let (prev, e) = pred[&key];
            let (x, y) = states[prev.0];
            let l = w[x][e.left as usize];
            let r = w[y][e.right as usize];
            if states[key.0] != (l.to, r.to)
                || l.label != r.label
                || key.1 != (prev.1 || l.id != r.id)
            {
                return Err(Diagnostic::internal());
            }
            paths[0].push(l.id);
            paths[1].push(r.id);
            word.push(l.label);
            key = prev;
        }
        word.reverse();
        for path in &mut paths {
            path.reverse()
        }
        out.push(Certificate {
            complexity: Complexity::Exponential,
            chain: vec![Relation {
                root: q,
                target: q,
                word,
                paths,
            }],
        })
    }
    // Contexts are interned in BFS order; the counting sink is last.
    let mut distance = vec![usize::MAX; w.len()];
    distance[0] = 0;
    for (u, row) in w.iter().enumerate() {
        b.charge(row.len())?;
        for e in row {
            distance[e.to] = distance[e.to].min(distance[u] + 1)
        }
    }
    out.sort_by_key(|c| {
        let r = &c.chain[0];
        (distance[r.root], r.word.len(), r.root)
    });
    Ok(out)
}

fn cube(w: &Work, p: usize, q: usize, b: &mut Budget) -> Result<Option<Relation>> {
    let start = [p, p, q];
    let goal = [p, q, q];
    let mut queue = vec![start];
    let mut pred = HashMap::new();
    b.vertex()?;
    let mut pos = 0;
    while pos < queue.len() {
        let state = queue[pos];
        pos += 1;
        let [x, y, z] = state;
        for &a in &w[x] {
            let last = matching(&w[z], a.label, b)?;
            for &mid in &w[y][matching(&w[y], a.label, b)?] {
                b.charge(1)?;
                for &c in &w[z][last.clone()] {
                    b.charge(1)?;
                    b.edge()?;
                    let next = [a.to, mid.to, c.to];
                    if next == start || pred.contains_key(&next) {
                        continue;
                    }
                    b.vertex()?;
                    pred.insert(next, (state, [a, mid, c]));
                    if next == goal {
                        let mut word = vec![];
                        let mut paths = vec![vec![], vec![], vec![]];
                        let mut cur = goal;
                        while cur != start {
                            let (prev, edges) = pred[&cur];
                            for (path, e) in paths.iter_mut().zip(edges) {
                                path.push(e.id)
                            }
                            word.push(edges[0].label);
                            cur = prev;
                        }
                        word.reverse();
                        for path in &mut paths {
                            path.reverse()
                        }
                        return Ok(Some(Relation {
                            root: p,
                            target: q,
                            word,
                            paths,
                        }));
                    }
                    queue.push(next)
                }
            }
        }
    }
    Ok(None)
}

// A fixed word lets us test the three paths independently. Track one
// predecessor per (position, state), never copying partial paths.
fn path_for_word(
    w: &Work,
    start: usize,
    end: usize,
    word: &Word,
    b: &mut Budget,
) -> Result<Option<Vec<EdgeId>>> {
    let mut nodes = vec![(start, 0, 0)];
    let mut layer = 0;
    b.charge(w.len())?;
    let mut visited = vec![0; w.len()];
    for (i, &label) in word.iter().enumerate() {
        let next = nodes.len();
        for parent in layer..next {
            let row = &w[nodes[parent].0];
            for e in &row[matching(row, label, b)?] {
                b.charge(1)?;
                if visited[e.to] != i + 1 {
                    b.reserve(96)?;
                    visited[e.to] = i + 1;
                    nodes.push((e.to, parent, e.id));
                }
            }
        }
        if nodes.len() == next {
            return Ok(None);
        }
        layer = next;
    }
    let Some(mut cur) = (layer..nodes.len()).find(|&i| nodes[i].0 == end) else {
        return Ok(None);
    };
    let mut path = vec![];
    while cur != 0 {
        path.push(nodes[cur].2);
        cur = nodes[cur].1
    }
    path.reverse();
    Ok(Some(path))
}

// Prefer a single period if an existing shortest word certifies every
// transfer. Keep the original chain available if rejection fails.
fn common_period(w: &Work, chain: &[Relation], b: &mut Budget) -> Result<Option<Vec<Relation>>> {
    if chain.windows(2).any(|p| p[0].target != p[1].root)
        || chain.iter().all(|r| r.word == chain[0].word)
    {
        return Ok(None);
    }
    let mut tried = std::collections::HashSet::new();
    'period: for candidate in chain {
        let word = &candidate.word;
        if !tried.insert(word) {
            continue;
        }
        let mut result = vec![];
        for r in chain {
            let (p, q) = (r.root, r.target);
            let mut paths = vec![];
            for (u, v) in [(p, p), (p, q), (q, q)] {
                let retained = b.bytes;
                let Some(path) = path_for_word(w, u, v, word, b)? else {
                    b.bytes = retained;
                    continue 'period;
                };
                b.bytes = retained;
                b.reserve(128 + 8 * path.capacity())?;
                paths.push(path);
            }
            result.push(Relation {
                root: p,
                target: q,
                word: word.clone(),
                paths,
            })
        }
        return Ok(Some(result));
    }
    Ok(None)
}

fn polynomial(w: &Work, b: &mut Budget) -> Result<Vec<Certificate>> {
    let comp = components(w, b)?;
    let n = comp.iter().max().unwrap() + 1;
    let mut members = vec![vec![]; n];
    for (q, &c) in comp.iter().enumerate() {
        members[c].push(q)
    }
    let cyclic: Vec<_> = members
        .iter()
        .map(|v| v.len() > 1 || w[v[0]].iter().any(|e| e.to == v[0]))
        .collect();
    // Every original state is reachable. Without EDA the two cycles
    // of an IDA transfer must be in distinct components. Relax ordinary
    // arcs with weight zero and transfers with weight one in DAG order.
    let mut degree = vec![0; n];
    let mut prev: Vec<Option<(usize, Option<Relation>)>> = (0..n).map(|_| None).collect();
    for i in 0..n {
        for &p in &members[i] {
            for e in &w[p] {
                let j = comp[e.to];
                if degree[i] > degree[j] {
                    degree[j] = degree[i];
                    prev[j] = Some((i, None))
                }
            }
            if !cyclic[i] {
                continue;
            }
            for j in i + 1..n {
                b.charge(1)?;
                if !cyclic[j] {
                    continue;
                }
                for &q in &members[j] {
                    let retained = b.bytes;
                    let relation = cube(w, p, q, b)?;
                    b.bytes = retained;
                    if let Some(r) = relation {
                        if degree[i] + 1 > degree[j] {
                            b.reserve(256 + 64 * r.word.len())?;
                            degree[j] = degree[i] + 1;
                            prev[j] = Some((i, Some(r)));
                        }
                    }
                }
            }
        }
    }
    // Every component reaches the counting sink, so it attains the maximum.
    let mut end = comp[w.len() - 1];
    let d = degree[end];
    if d < 2 {
        return Ok(vec![]);
    }
    let mut chain = vec![];
    while let Some((from, relation)) = prev[end].take() {
        if let Some(r) = relation {
            chain.push(r)
        }
        end = from;
    }
    chain.reverse();
    let complexity = Complexity::Polynomial { degree: d };
    let mut candidates = vec![];
    if let Some(shared) = common_period(w, &chain, b)? {
        candidates.push(Certificate {
            complexity,
            chain: shared,
        })
    }
    candidates.push(Certificate { complexity, chain });
    Ok(candidates)
}
pub fn analyze(g: &Graph, n: usize, b: &mut Budget) -> Result<Vec<Certificate>> {
    let w = counting(g, n, b)?;
    let retained = b.bytes;
    b.phase = "square product";
    let eda = square(&w, b)?;
    let certificates = if eda.is_empty() {
        b.bytes = retained;
        b.phase = "cube product";
        polynomial(&w, b)?
    } else {
        eda
    };
    for cert in &certificates {
        cert.validate(&w, b)?
    }
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{charset::Alphabet, nfa::Program, parser, Flags, MatchMode};
    fn count(adj: &Work, word: &[MintermId]) -> usize {
        let mut paths = vec![0];
        for &label in word {
            paths = paths
                .into_iter()
                .flat_map(|q| adj[q].iter().filter(|e| e.label == label).map(|e| e.to))
                .collect();
        }
        paths.len()
    }
    #[test]
    fn prefix_paths_equal_counting_runs() {
        for pattern in ["^a*a*$", "(a|a)+$", "(a|aa)*b", r"\ba\Z", "(?:a?)*a"] {
            for mode in [
                MatchMode::Search,
                MatchMode::MatchAtStart,
                MatchMode::FullMatch,
            ] {
                let mut b = Budget::default();
                let ast = parser::parse(pattern, Flags::default(), &mut b).unwrap();
                let a = Alphabet::build(&ast.predicates, &mut b).unwrap();
                let g = Graph::build(&Program::compile(&ast).unwrap(), &a, mode, &mut b).unwrap();
                let work = counting(&g, a.reps.len(), &mut b).unwrap();
                for len in 0..=4 {
                    for mut index in 0..3usize.pow(len) {
                        let word: Word = (0..len)
                            .map(|_| {
                                let c = ['a', 'b', '\n'][index % 3];
                                index /= 3;
                                a.id(c)
                            })
                            .collect();
                        let sum: usize = (0..=word.len()).map(|i| count(&g.adj, &word[..i])).sum();
                        assert_eq!(count(&work, &word), sum, "{pattern} {word:?} {mode:?}")
                    }
                }
            }
        }
    }
    #[test]
    fn product_caps() {
        let mut b = Budget {
            vertices: LIMITS.product_vertices - 1,
            edges: LIMITS.product_edges - 1,
            ..Default::default()
        };
        b.vertex().unwrap();
        b.edge().unwrap();
        assert!(b.vertex().is_err());
        assert!(b.edge().is_err())
    }
    #[test]
    fn incompatible_words_do_not_form_ida() {
        let w = vec![
            vec![
                Edge {
                    id: 0,
                    label: 0,
                    to: 0,
                },
                Edge {
                    id: 1,
                    label: 1,
                    to: 1,
                },
            ],
            vec![Edge {
                id: 2,
                label: 0,
                to: 1,
            }],
        ];
        assert!(cube(&w, 0, 1, &mut Budget::default()).unwrap().is_none());
    }
}
