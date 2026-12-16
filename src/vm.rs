use crate::LIMITS;
use crate::{
    charset::Alphabet,
    nfa::{assertion, Boundary, Inst::*, Program},
    Budget, CheckOptions, Complexity, Diagnostic, MatchMode, Outcome, Result, VmSample, Witness,
};

fn holds(kind: crate::ast::AssertionKind, multi: bool, pos: usize, input: &[char]) -> bool {
    let prev = if pos == 0 {
        Boundary::Start
    } else {
        Boundary::of(input[pos - 1])
    };
    let next = input.get(pos).copied().map(Boundary::of);
    assertion(kind, multi, prev, next).is_some_and(|end| !end || pos + 1 == input.len())
}
struct Frame {
    pc: usize,
    pos: usize,
    checkpoint: usize,
}
#[cfg(test)]
fn run(p: &Program, a: &Alphabet, input: &[char], o: CheckOptions, k: usize) -> VmSample {
    replay(p, a, input, o, k, LIMITS.scratch_bytes)
}

fn replay(
    p: &Program,
    a: &Alphabet,
    input: &[char],
    o: CheckOptions,
    k: usize,
    undo_bytes: usize,
) -> VmSample {
    let mut sample = VmSample {
        k,
        length: input.len(),
        steps: 0,
        peak_stack: 0,
        outcome: Outcome::Exhausted,
    };
    if input.len() > LIMITS.input_scalars {
        return sample;
    }
    let mut stack = vec![];
    let mut guards = vec![None; p.loops];
    let mut undo: Vec<(usize, Option<usize>)> = vec![];
    let last = if o.mode == MatchMode::Search {
        input.len()
    } else {
        0
    };
    for start in 0..=last {
        undo.clear();
        if sample.steps == o.max_steps {
            return sample;
        }
        sample.steps += 1;
        let mut pc = p.entry;
        let mut pos = start;
        loop {
            if sample.steps == o.max_steps {
                return sample;
            }
            sample.steps += 1;
            let matches_scalar = |pred| input.get(pos).is_some_and(|&c| a.matches(pred, a.id(c)));
            match p.code[pc] {
                Accept if o.mode != MatchMode::FullMatch || pos == input.len() => {
                    sample.outcome = Outcome::Match;
                    return sample;
                }
                Consume(pred, to) if matches_scalar(pred) => {
                    pc = to;
                    pos += 1;
                    continue;
                }
                // A guarded split can rule out a dead scalar arm with one
                // lookahead. No consuming path or viable choice is merged.
                Split(first, second) if matches!(p.code[first], Consume(pred, _) if !matches_scalar(pred)) => {
                    if !matches!(p.code[second], Assert(k, m, _) if !holds(k, m, pos, input)) {
                        pc = second;
                        continue;
                    }
                }
                Split(first, second) => {
                    if stack.len() >= LIMITS.frames {
                        return sample;
                    }
                    stack.push(Frame {
                        pc: second,
                        pos,
                        checkpoint: undo.len(),
                    });
                    sample.peak_stack = sample.peak_stack.max(stack.len());
                    pc = first;
                    continue;
                }
                Jump(to) => {
                    pc = to;
                    continue;
                }
                LoopEnter(slot, to) => {
                    if undo.len() == undo.capacity() {
                        let capacity = undo.capacity().max(2) * 2;
                        if capacity * std::mem::size_of::<(usize, Option<usize>)>() > undo_bytes {
                            return sample;
                        }
                        undo.reserve_exact(capacity - undo.len());
                    }
                    undo.push((slot, guards[slot]));
                    guards[slot] = Some(pos);
                    pc = to;
                    continue;
                }
                LoopCheck(slot, again, exit) => {
                    pc = if guards[slot] == Some(pos) {
                        exit
                    } else {
                        again
                    };
                    continue;
                }
                Assert(kind, multi, to) if holds(kind, multi, pos, input) => {
                    pc = to;
                    continue;
                }
                _ => (),
            }
            let Some(frame) = stack.pop() else { break };
            if sample.steps == o.max_steps {
                return sample;
            }
            sample.steps += 1;
            while undo.len() > frame.checkpoint {
                let (slot, old) = undo.pop().unwrap();
                guards[slot] = old
            }
            pc = frame.pc;
            pos = frame.pos;
        }
    }
    sample.outcome = Outcome::Reject;
    sample
}

fn growth(x: usize, y: usize, c: Complexity) -> bool {
    if y <= x {
        return false;
    }
    let (x, y) = (x as u128, y as u128);
    match c {
        Complexity::Exponential => y >= 2 * x,
        Complexity::Polynomial { degree: d } => {
            let Some(scale) = 1u128.checked_shl((2 * d - 1) as u32) else {
                return false;
            };
            let Some(low) = (x * x).checked_mul(scale) else {
                return false;
            };
            y * y >= low && low.checked_mul(4).map_or(true, |high| y * y <= high)
        }
    }
}
pub fn verify(
    p: &Program,
    a: &Alphabet,
    o: CheckOptions,
    w: &Witness,
    c: Complexity,
    b: &mut Budget,
) -> Result<(Vec<VmSample>, Option<Diagnostic>)> {
    let mut samples = vec![];
    let mut k = 2;
    while b.samples < LIMITS.samples {
        let Some(input) = w.expand(k) else {
            return Ok((
                samples,
                Some(Diagnostic::limit("input scalars", LIMITS.input_scalars)),
            ));
        };
        let input: Vec<_> = input.chars().collect();
        let s = replay(p, a, &input, o, k, LIMITS.scratch_bytes - b.bytes);
        b.samples += 1;
        b.replay_steps = b.replay_steps.saturating_add(s.steps);
        let outcome = s.outcome;
        samples.push(s);
        match outcome {
            Outcome::Match => return Err(Diagnostic::internal()),
            Outcome::Exhausted => {
                let last = samples.last().unwrap();
                let limit = if last.steps == o.max_steps {
                    Diagnostic::limit("VM steps", o.max_steps)
                } else if last.peak_stack == LIMITS.frames {
                    Diagnostic::limit("VM live frames", LIMITS.frames)
                } else {
                    Diagnostic::limit("VM scratch bytes", LIMITS.scratch_bytes)
                };
                return Ok((samples, Some(limit)));
            }
            Outcome::Reject => (),
        }
        let n = samples.len();
        if n >= 4
            && samples[n - 4..]
                .windows(2)
                .all(|pair| growth(pair[0].steps, pair[1].steps, c))
        {
            return Ok((samples, None));
        }
        k = match c {
            Complexity::Exponential => k + 2,
            Complexity::Polynomial { .. } => k * 2,
        };
    }
    Ok((
        samples,
        Some(Diagnostic::limit("VM samples", LIMITS.samples)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{nfa::Graph, parser, witness::Subset, Flags};
    fn compare(pattern: &str, mode: MatchMode, inputs: &[String]) -> Vec<bool> {
        let mut b = Budget::default();
        let ast = parser::parse(pattern, Flags::default(), &mut b).unwrap();
        let a = Alphabet::build(&ast.predicates, &mut b).unwrap();
        let p = Program::compile(&ast).unwrap();
        let g = Graph::build(&p, &a, mode, &mut b).unwrap();
        inputs
            .iter()
            .map(|s| {
                let v = run(
                    &p,
                    &a,
                    &s.chars().collect::<Vec<_>>(),
                    CheckOptions {
                        mode,
                        ..Default::default()
                    },
                    1,
                );
                assert_ne!(v.outcome, Outcome::Exhausted, "{pattern} {s:?}");
                let ids: Vec<_> = s.chars().map(|c| a.id(c)).collect();
                let accepted = Subset::start()
                    .advance(&g, &ids, &a, &mut b)
                    .unwrap()
                    .map_or(true, |q| q.accepts(&g, a.reps.len()));
                assert_eq!(
                    accepted,
                    v.outcome == Outcome::Match,
                    "{pattern} {s:?} {mode:?}"
                );
                accepted
            })
            .collect()
    }
    #[test]
    fn exhaustive_agreement() {
        let mut words = vec![String::new()];
        for _ in 0..3 {
            words = words
                .into_iter()
                .flat_map(|s| ["", "a", "b", "!", "\n", "é"].map(|c| s.clone() + c))
                .collect();
            words.sort();
            words.dedup()
        }
        let mut pats = vec![];
        for atom in [
            "a", ".", r"\b", r"\B", r"\Z", "a?", "a|a", "a|", "^|$", "[^a]", "(?m:$)",
        ] {
            for quant in ["", "*", "*?", "+", "{0,2}", "{2,}", "{2,3}?"] {
                pats.push(format!("(?:{atom}){quant}b?"))
            }
        }
        for p in [
            r"(?m)^a$",
            r"$(?:\n|a)",
            r"\Z\n\z",
            r"\A(?:a?)*$",
            r"((a?|b)*)*a",
            r"((a?)*)+?b",
            r"(?s:.)\b\B",
            r"a$|b\z",
            r"\b\b",
            r"(?m:^)a\Z",
            r"(?s)(.)*?a",
            r"(?:|a)*a",
            r"^a*a*a*$",
            r"(?m)^(?:(?:a?|b)*?)*?$",
            r"(?m)(?:^|\b)(?:a?)*?\Z\n",
            r"(?:\Z|b)\n?a",
            r"(?:a|\Z\n)*?b",
            r"\A(?:(?:a?|)*?){2,}?b\z",
            r"(?m:^a*?$)|\Z\n\z",
        ] {
            pats.push(p.into())
        }
        for pat in pats {
            for mode in [
                MatchMode::Search,
                MatchMode::MatchAtStart,
                MatchMode::FullMatch,
            ] {
                compare(&pat, mode, &words);
            }
        }
    }
    #[test]
    fn semantics() {
        for (pattern, yes, no) in [
            (r"[\u{D7FF}-\u{E000}]+", "\u{D7FF}\u{E000}", "\u{E001}"),
            (r"[^\u{D7FF}-\u{E000}]+", "\u{10FFFF}", "\u{E000}"),
            (r"[\u{0}-\u{10FFFF}]", "\u{10FFFF}", ""),
            (r"(?i)[^a-z]+", "é0", "A"),
            (r"(?i:[[:lower:]])[a-z]", "Az", "AZ"),
            (r"((?i)a)b", "Ab", "AB"),
            (r"(?i)a(?-i)b", "Ab", "aB"),
            ("a{,0}", "", "a"),
            ("a{,3}", "aaa", "aaaa"),
            ("(?x) a\t\r\n\x0b\x0c # | )\n {,3} # EOF", "aa", "aaaa"),
            ("(?x) ( a | b ) # text\n *", "abba", "ab c"),
            (r"(?x) [ #]+ \# \ ", " # # ", " #"),
            (r"(?x)a (?-x)b c", "ab c", "abc"),
            (r"(?imsx: a b ) c", "AB c", "ABc"),
            (r"(?x)(?-x:a b) + c", "a ba bc", "abc"),
            ("(?x)a\u{a0}b", "a\u{a0}b", "ab"),
            (r"(?ims)^a.$", "A\n", "b\n"),
            (r"(?<name>\d)(?P<word>\w)\s", "2_\x0b", "２é "),
            (r"\D\W\S", "é!_", "1!_"),
            (r"[-a-c\b-]+", "-a\x08c", "d"),
            (r"\.\x41\u00E9\u{1f600}\r\n\t", ".Aé😀\r\n\t", ".Aé\r\n\t"),
            (r"\Aa\Z\n", "a\n", "a\n\n"),
            (r"(?m)^a$\n^b$", "a\nb", "ab"),
            (r"(?:a|){2,3}?", "aaa", "aaaa"),
            (r"\B!\b_\b", "!_", "!!"),
            (
                r"[[:blank:]][[:cntrl:]][[:punct:]][[:xdigit:]]",
                " \n?F",
                " \n?G",
            ),
            (
                r"[[:alnum:]][[:word:]][[:digit:]][[:space:]]",
                "x_4\t",
                "x_4!",
            ),
            (
                r"[[:alpha:]][[:upper:]][[:graph:]][[:print:]]",
                "bZ! ",
                "bZ  ",
            ),
        ] {
            assert_eq!(
                compare(pattern, MatchMode::FullMatch, &[yes.into(), no.into()]),
                [true, false],
                "{pattern}"
            )
        }
        for (pat, mode, expected) in [
            (r"a$", MatchMode::MatchAtStart, true),
            (r"a\z", MatchMode::MatchAtStart, false),
            (r"a\Z", MatchMode::FullMatch, false),
        ] {
            assert_eq!(
                compare(pat, mode, &["a\n".into(), "a\nb".into()]),
                [expected, false]
            )
        }
    }
    #[test]
    fn exact_steps_and_caps() {
        let ast = parser::parse("a*", Flags::default(), &mut Budget::default()).unwrap();
        let p = Program::compile(&ast).unwrap();
        let a = Alphabet::build(&ast.predicates, &mut Budget::default()).unwrap();
        let opts = CheckOptions {
            max_steps: 500000,
            ..Default::default()
        };
        for (len, expected) in [(65536, Outcome::Match), (65537, Outcome::Exhausted)] {
            assert_eq!(run(&p, &a, &vec!['a'; len], opts, 1).outcome, expected)
        }
        assert_eq!(run(&p, &a, &['a'], opts, 1).steps, 5);
        let nested = parser::parse("(a|a)*", Flags::default(), &mut Budget::default()).unwrap();
        let overflow = run(
            &Program::compile(&nested).unwrap(),
            &a,
            &vec!['a'; 40000],
            opts,
            1,
        );
        assert_eq!(overflow.peak_stack, 65536);
        assert_eq!(overflow.outcome, Outcome::Exhausted);
        let c = Complexity::Polynomial { degree: 3 };
        assert!(growth(10, 57, c));
        assert!(!growth(10, 56, c));
        assert!(!growth(10, 114, c));
        assert!(!growth(10, 19, Complexity::Exponential));
        assert!(growth(10, 20, Complexity::Exponential))
    }
}
