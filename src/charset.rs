use crate::LIMITS;
use crate::{Budget, Diagnostic, Result};
use std::collections::HashMap;

#[derive(Clone, Debug, Hash, PartialEq, Eq, Default)]
pub struct Set(Vec<(u32, u32)>);
impl Set {
    pub fn range(a: char, b: char) -> Self {
        let mut s = Self::default();
        for (lo, hi) in [(0, 0xd7ff), (0xe000, 0x10ffff)] {
            let l = lo.max(a as u32);
            let r = hi.min(b as u32);
            if l <= r {
                s.0.push((l, r))
            }
        }
        s
    }
    pub fn one(c: char) -> Self {
        Self::range(c, c)
    }
    pub fn append(&mut self, other: Self) {
        self.0.extend(other.0)
    }
    pub fn normalize(&mut self) {
        self.0.sort_unstable();
        self.0.dedup_by(|next, prev| {
            if prev.1 + 1 >= next.0 {
                prev.1 = prev.1.max(next.1);
                true
            } else {
                false
            }
        });
    }
    pub fn contains(&self, c: u32) -> bool {
        self.0
            .get(self.0.partition_point(|&(_, r)| r < c))
            .is_some_and(|&(l, _)| l <= c)
    }
    pub fn complement(&self) -> Self {
        let mut s = Self::default();
        let mut start = 0;
        for &(lo, hi) in &self.0 {
            if start < lo {
                s.append(Self::range(
                    char::from_u32(start).unwrap_or('\u{e000}'),
                    char::from_u32(lo - 1).unwrap_or('\u{d7ff}'),
                ))
            }
            start = hi + 1
        }
        if start <= 0x10ffff {
            s.append(Self::range(
                char::from_u32(start).unwrap_or('\u{e000}'),
                char::MAX,
            ))
        }
        s
    }
    pub fn fold(mut self, ic: bool) -> Self {
        if ic {
            let mut extra = Self::default();
            for c in 'a'..='z' {
                let u = c.to_ascii_uppercase();
                if self.contains(c as u32) {
                    extra.append(Self::one(u))
                }
                if self.contains(u as u32) {
                    extra.append(Self::one(c))
                }
            }
            self.append(extra);
            self.normalize();
        }
        self
    }
    pub fn ascii(name: &str) -> Option<Self> {
        let test: fn(&u8) -> bool = match name {
            "alpha" => u8::is_ascii_alphabetic,
            "alnum" => u8::is_ascii_alphanumeric,
            "digit" => u8::is_ascii_digit,
            "xdigit" => u8::is_ascii_hexdigit,
            "lower" => u8::is_ascii_lowercase,
            "upper" => u8::is_ascii_uppercase,
            "word" => |c| c.is_ascii_alphanumeric() || *c == b'_',
            "space" => |c| matches!(c, 9..=13 | 32),
            "blank" => |c| matches!(c, 9 | 32),
            "punct" => u8::is_ascii_punctuation,
            "graph" => u8::is_ascii_graphic,
            "print" => |c| matches!(c, 32..=126),
            "cntrl" => u8::is_ascii_control,
            _ => return None,
        };
        let mut s = Self(
            (0..128u8)
                .filter(test)
                .map(|i| (i as u32, i as u32))
                .collect(),
        );
        s.normalize();
        Some(s)
    }
}
/// Identifier for a set of scalars indistinguishable to this pattern.
pub type MintermId = u16;
pub struct Alphabet {
    table: Vec<(u32, MintermId)>,
    bits: Vec<Vec<u64>>,
    pub reps: Vec<char>,
}
fn rank(c: char) -> (usize, char) {
    let n = ['a', 'A', '0', '_', '!']
        .iter()
        .position(|&x| x == c)
        .unwrap_or(if (' '..='~').contains(&c) {
            5
        } else if !c.is_control() {
            6
        } else {
            7
        });
    (n, c)
}
fn representative(lo: u32, hi: u32) -> char {
    [
        'a',
        'A',
        '0',
        '_',
        '!',
        ' ',
        '\u{a0}',
        char::from_u32(lo).unwrap(),
    ]
    .into_iter()
    .filter(|&c| (lo..=hi).contains(&(c as u32)))
    .min_by_key(|&c| rank(c))
    .unwrap()
}
impl Alphabet {
    pub fn build(sets: &[Set], b: &mut Budget) -> Result<Self> {
        let extra = [Set::ascii("word").unwrap(), Set::one('\n')];
        let mut cuts = vec![0, 0xd800, 0xe000, 0x110000];
        for s in sets.iter().chain(&extra) {
            b.charge(s.0.len())?;
            for &(l, r) in &s.0 {
                cuts.extend([l, r + 1])
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        let mut ids = HashMap::new();
        let mut reps: Vec<char> = vec![];
        let mut table = vec![];
        let mut bits = vec![Vec::new(); sets.len()];
        for pair in cuts.windows(2) {
            let lo = pair[0];
            if lo == 0xd800 {
                continue;
            }
            b.charge(sets.len() + 2)?;
            let key: Vec<bool> = sets.iter().chain(&extra).map(|s| s.contains(lo)).collect();
            let c = representative(lo, pair[1] - 1);
            let id = if let Some(&id) = ids.get(&key) {
                let old = &mut reps[id as usize];
                if rank(c) < rank(*old) {
                    *old = c
                }
                id
            } else {
                if reps.len() >= LIMITS.minterms {
                    return Err(Diagnostic::limit("minterms", LIMITS.minterms));
                }
                let id = MintermId::try_from(reps.len()).map_err(|_| Diagnostic::internal())?;
                b.reserve(key.len() + 128)?;
                for (row, &yes) in bits.iter_mut().zip(&key) {
                    if id % 64 == 0 {
                        row.push(0)
                    }
                    if yes {
                        *row.last_mut().unwrap() |= 1u64 << (id % 64)
                    }
                }
                ids.insert(key, id);
                reps.push(c);
                id
            };
            table.push((lo, id))
        }
        Ok(Self { table, reps, bits })
    }
    pub fn id(&self, c: char) -> MintermId {
        self.table[self.table.partition_point(|&(l, _)| l <= c as u32) - 1].1
    }
    pub fn matches(&self, p: usize, id: MintermId) -> bool {
        self.bits[p][id as usize / 64] & (1 << (id % 64)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gap_and_complements() {
        let all = Set::range('\0', char::MAX);
        assert_eq!(all.0, [(0, 0xd7ff), (0xe000, 0x10ffff)]);
        for c in ['\0', '\u{d7ff}', '\u{e000}', char::MAX] {
            let s = Set::one(c);
            assert_eq!(s.complement().complement(), s);
            assert!(!s.complement().contains(c as u32));
            assert!(!s.complement().contains(0xdfff));
        }
        assert_eq!(all.complement(), Set::default());
    }
    #[test]
    fn exact_partition() {
        let sets = [
            Set::range('a', 'c'),
            Set::range('c', 'z'),
            Set::range('\u{80}', '\u{ff}'),
            Set::one('\0'),
        ];
        let a = Alphabet::build(&sets, &mut Budget::default()).unwrap();
        for c in (0..=0x10ffff)
            .filter_map(char::from_u32)
            .step_by(101)
            .chain((0..=256).filter_map(char::from_u32))
            .chain([char::MAX, '\u{d7ff}', '\u{e000}'])
        {
            let id = a.id(c);
            for (i, s) in sets.iter().enumerate() {
                assert_eq!(a.matches(i, id), s.contains(c as u32))
            }
            assert_eq!(
                crate::nfa::Boundary::of(c),
                crate::nfa::Boundary::of(a.reps[id as usize])
            );
        }
        assert_eq!(a.reps[a.id('b') as usize], 'a');
        assert_eq!(a.reps[a.id('\u{81}') as usize], '\u{a0}');
        assert_eq!(a.reps[a.id(' ') as usize], '!');
        assert_eq!(a.id('0'), a.id('A'));
    }
}

#[cfg(test)]
#[test]
fn minterm_limit() {
    // Twelve binary predicates distinguish 4096 points. LF adds a class.
    let sets: Vec<_> = (0..12)
        .map(|bit| {
            let mut set = Set::default();
            for value in 0..4096 {
                if value & (1 << bit) != 0 {
                    set.append(Set::one(char::from_u32(value + 0x1000).unwrap()))
                }
            }
            set.normalize();
            set
        })
        .collect();
    let err = Alphabet::build(&sets, &mut Budget::default())
        .err()
        .unwrap();
    assert!(err.message.contains("minterms"));
}
