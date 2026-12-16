# reproof architecture

`reproof` checks a regex or scans source files for excessive backtracking on rejected inputs. It analyzes a defined regex dialect, constructs a compact regression case and replays it locally. It never runs source code, invokes a host regex engine or contacts a target.

**A finding requires both a structural certificate and reproducible VM evidence.** Every report names the matching mode, dialect and limits. A proof applies to the reference VM. Host optimizations, timeouts, input constraints and actual reachability in an application are outside its scope. No finite benchmark guarantees zero false positives across engines.

## Crate and boundaries

One library and one thin binary, Rust 2021, MSRV 1.75. Use only `std`, including tests. No build script, generated tables or third-party dependencies. Both crate roots set `#![forbid(unsafe_code)]`. Keep internals private and pass immutable compiled data plus per-run scratch space. No global caches.

| File | Responsibility | Rough lines |
|---|---|---:|
| `src/lib.rs` | Public check and scan entry points, options, diagnostics, reports | 120 |
| `src/main.rs` | Process arguments, streams and exit status | 15 |
| `src/ast.rs` | Arena nodes, source spans, assertions, repeat bounds, flags | 75 |
| `src/parser.rs` | Iterative parsing, escapes, class syntax, feature checks | 365 |
| `src/charset.rs` | Scalar interval algebra and minterms | 175 |
| `src/nfa.rs` | Ordered Thompson program and lazy consuming graph | 290 |
| `src/analyzer.rs` | Reachability, products, SCCs, degree and certificates | 350 |
| `src/witness.rs` | Word reconstruction, rejection checks and candidate selection | 235 |
| `src/vm.rs` | Ordered search, counters, budgets and growth tests | 240 |
| `src/scanner.rs` | Traversal, tokenization, string decoding and call extraction | 570 |
| `src/format.rs` | Text, JSON escaping and SARIF projection | 230 |
| `src/cli.rs` | Argument validation, filters, output and exit policy | 145 |
| **Total** | **Production target, excluding tests** | **2,810** |

Treat 2,200–3,000 lines as a planning target. Keep correctness checks and readable functions if scanner coverage or formal analysis requires more space.

The scanner and direct CLI both produce a pattern record. It carries origin, raw spelling, decoded pattern, flags, match mode and a map from decoded byte offsets to source spans. Parsing produces an AST and interned predicates. Partition once, compile once, then let analysis consume the graph and replay consume the ordered program independently. A certificate stores state IDs, edge IDs and minterm words. A report adds a concrete witness, measured steps, classification, diagnostics and coverage counts. Formatters never reanalyze.

## 1. Parse a precise common dialect

Use half-open UTF-8 byte spans internally. Parse alternation, concatenation, quantified atom and atom in descending order of scope. Allow empty branches. Preserve branch order, duplicate alternatives, group boundaries and nullable bodies. Accumulate literal runs only if the last atom can still be quantified independently.

* Accept literals, escaped punctuation, `\d \D \w \W \s \S`, `\n \r \t`, exact `\xHH` and `\uHHHH`, and `\u{...}` with one to six hex digits. Reject invalid scalar values. Unknown semantic escapes never silently become literals.
* Parse `[a-z]`, negation, singleton and escaped items, literal edge hyphens and POSIX-style items such as `[[:alpha:]_\d]`. Define ASCII alpha, alnum, digit, xdigit, lower, upper, word, space, blank, punct, graph, print and cntrl. Require scalar range endpoints and ordered ranges. Inside a class `\b` means backspace.
* Support dot, `^ $ \A \Z \z \b \B`, ordinary captures, `(?:...)`, `(?<name>...)`, `(?P<name>...)` and `|`. Validate capture names. Captures have no observable effect on Boolean matching in the supported subset.
* Store minimum, optional maximum and greediness for `* + ? {m} {m,} {m,n} {,n}` with optional lazy `?`. Check decimal arithmetic, missing operands, reversed bounds and stacked quantifiers. Distinguish a possessive suffix from a syntax error.
* Seed flags from the record. Bare `(?i)`, `(?m)`, `(?s)`, `(?x)` and combinations affect the remainder of the enclosing group. Scoped forms such as `(?i:...)` restore flags on exit. In verbose mode skip ASCII whitespace and line comments between tokens while preserving character classes, escapes and group headers. Resolve effective flags at each consuming node and assertion.

**Whole-pattern exclusion.** Recognize numeric, named and relative backreferences, lookahead, lookbehind, atomic groups, possessive repeats, recursion, conditionals and unsupported flags or class operations. Return `UnsupportedFeature` with a span before analysis. Never drop a construct or analyze a supported fragment. In particular, a reference nested in a repeat or an atomic group produces no candidate. Malformed supported syntax is a distinct parse error.

### Reference semantics

Input positions count Unicode scalar values. Version the initial model as `scalar-ascii-v1`. Shorthands use ASCII digits, ASCII letters/digits/underscore and ASCII whitespace (space and U+0009–000D). Apply ASCII simple case closure before complement. Dot excludes LF unless `s`. Word boundaries compare adjacent word bits, treating missing neighbors as nonword. `\B` negates that comparison. `\A` and `\z` require absolute start and end. `\Z` also allows the position before a single final LF. In ordinary mode `^` means absolute start and `$` follows `\Z`. In multiline mode they also recognize positions after and before LF respectively.

Share these predicates between analysis and replay. Source adapters record known differences, including Unicode folding, UTF-16, line terminators, final-newline behavior and engine-specific escapes. If a difference affects the result or compatibility is unknown, keep it diagnostic-only for that source. Never assume all Python, JS, Java and Ruby engines implement the same semantics.

## 2. Alphabet and ordered automaton

### Exact minterms

Normalize each predicate to sorted, disjoint inclusive scalar intervals. Split around U+D800–DFFF. Collect every lower bound and every upper bound plus one in `u32`, including 0, 0xD800, 0xE000 and the exclusive sentinel 0x110000. Include word and LF predicates even when used only in assertions. Sort and deduplicate cuts, then sweep consecutive intervals, skipping the surrogate gap. Membership is constant between adjacent cuts.

Intern equal membership vectors in first-interval order. Assign dense checked `u16` IDs and keep a sorted interval-to-ID table for binary search. Each predicate has a bitset of IDs. Pick the first available character from a fixed preference list starting with `a A 0 _ !`, then printable ASCII, then a non-control scalar, then the lowest member. Escape nonprinting representatives in output. A newline-only class cannot have a printable member. Start and end are boundary conditions, never pump symbols.

### Two views of one program

Compile Thompson fragments with consume, ordered split, jump, assertion, repeat progress check and accept instructions. Patch exits by ID. Expand mandatory copies and chain bounded optional copies so skipping one exits the entire repeat. An unbounded tail loops through a split. Prefer the body for greedy repeats and the exit for lazy repeats. Give every branch arm a stable identity.

At an unbounded repeat, remember the position at body entry. After a zero-width success, allow exit but forbid another optional iteration there. Mandatory empty copies still count. Restore progress on backtracking. In the graph, track which active loops entered since the last consumption, clearing that information on consumption. Nested loops need independent guards. This defines the VM's empty-repeat policy.

For static analysis, start at the initial instruction or immediately **after** a consume. Enumerate legal zero-width paths up to and including the next consume, yielding one edge per path and matching ID. Record terminal paths separately. Never append a second epsilon closure to the target. Each run then has a unique decomposition. Preserve parallel edges even when source, label and destination coincide. A global visited set during closure would erase the two choices in `(a|a)+`.

Graph states include the instruction, previous boundary class (start, LF, word, other), and any pending end requirement. Test assertions against that context and the next minterm or EOF. A final-LF exception before consuming LF obliges the next boundary to be EOF. Branch explicitly when multiline permits an ordinary LF. Avoid duplicate paths when conditions overlap. Evaluate terminal paths with the same lookahead. Only identical **future** contexts may share a state.

For search, add a synthetic start loop consuming one arbitrary scalar per skipped position, with one branch into the pattern at each boundary, including EOF. Skipping updates context. Match-at-start omits this loop. Full match additionally requires EOF at accept. Search restarts can contribute to polynomial work. The VM implements them directly.

### Resource contract

Default ceilings per pattern are 16 KiB of pattern text, depth 128, 4,096 instructions, 4,096 minterms, 16,384 contextual states, 100,000 consuming edges, 100,000 product vertices and 500,000 product edges across searches. Bound closure visits, interval work and attempted edge combinations too, including unsuccessful joins, with a shared 2,000,000-operation allowance. Check sizes before expansion or allocation. Use iterative graph traversals and predecessor indices. Cap retained scratch storage at 64 MiB per pattern by accounting for collection capacities. Exhaustion yields `LimitExceeded` with the phase and limit. Incomplete searches cannot establish absence or an exact degree.

## 3. Count paths and relate them to work

Use the ambiguity criteria of [Allauzen, Mohri and Rastogi](https://cs.nyu.edu/~mohri/pub/namb.pdf) and the backtracking interpretation of [Weideman et al. (2016)](https://doi.org/10.1007/978-3-319-40946-7_27). Generate synchronized edges lazily by joining outgoing edges on minterm ID. Traverse in stable ID order. Retain predecessors for reconstruction.

**Count partial runs.** For rejected inputs the VM exhausts every reachable consuming path, including dead ends. Build a work-counting automaton from the reachable graph. Make every boundary final and add a fresh final sink with one loop per ID. From every original state add one edge per ID to the sink, consuming the first unread symbol. A path stopping at EOF needs no sink edge. Each accepting run now represents exactly one run on one prefix of the input. For a fixed guarded program the zero-width work per boundary is bounded by a pattern-dependent constant. Thus on total failure this count models exhaustive work up to constant factors. Keep the original acceptance predicate for deciding failure.

### Exponential ambiguity (EDA)

In the synchronized square, seed reachable diagonals `(q,q)`. Compute strongly connected components (SCCs). A diagonal in an SCC containing an off-diagonal vertex has two distinct equal-label returns. Also detect any internal paired edge using different edge IDs in an SCC containing a diagonal. This covers parallel transitions with no off-diagonal visit. The sink cannot return to the pattern.

For each qualifying root, BFS within its component on `(left,right,diverged)`, setting the bit on unequal edge IDs. Recover the shortest path from `(q,q,false)` to `(q,q,true)`. Its word is nonempty. Two choices per repetition give **at least** 2^k paths after k repetitions. For fixed pump length this is exponential in input length. It does not imply a universal upper bound of 2^n.

### Polynomial ambiguity (IDA)

Only compute an exact polynomial degree after excluding EDA. For distinct reachable states p and q, test reachability from `(p,p,q)` to `(p,q,q)` in the synchronized **cube**. BFS yields the shortest common nonempty word w for the three paths p→p, p→q and q→q. Separate pairwise tests can choose incompatible words.

Condense the work graph into an SCC DAG. Assign ordinary edges weight zero and add a weight-one edge from the component of p to that of q for each IDA relation. In the absence of EDA these components differ. The maximum path weight from the start is the polynomial degree of the work automaton. Keep ties deterministic and retain the connecting paths. Only degrees at least two qualify. The final transfer into the counting sink accounts for summing over prefixes. Do not add another degree for failure or search.

For `^[a-z]+[A-Za-z0-9]*$`, after the first `a`, another `a` can stay in the first loop, transfer to the second or stay in the second. This gives one IDA relation, then another into the sink. The work degree is two. An isolated anchored `^a+$` has only the sink transfer and stays linear. A growth bound on all partial runs still needs a rejecting family to establish a lower bound on failure.

## 4. Construct and check a rejecting family

1. BFS from the true start for the shortest feasible prefix to each certificate root. Use the contextual graph, including legal search skips. Never prepend arbitrary text before an absolute start assertion. Reconstruct the shortest pump for that root from the product predecessors. Break ties by prefix length, pump length, then stable IDs.
2. Prefer `prefix + pump^k + suffix`. For an IDA chain, try a common pump first. If different words are needed, retain an ordered list of repeated words with fixed connecting strings, all using the same k. Each transfer has k possible placements. A sink transfer counts stopping positions and needs no literal sink in the regex. Report the actual family and its certified degree, which may be below the global upper bound.
3. Check rejection with a separate subset simulation of the original graph. Here parallel paths may merge. Track any earlier successful match as absorbing, testing terminal assertions against the next scalar before consumption and testing EOF only at the actual end. For full match accept only at EOF. Include every search restart. A mismatched last character alone cannot invalidate an earlier match.
4. Try the empty suffix, then short strings in BFS order, preferring `_`, `!`, LF and representatives outside the continuation set. Include alternatives to a required trailing literal. Never assume LF defeats `$`. Limit suffixes to four scalars and 256 candidates. For the example above, prefix `a`, pump `a` and suffix `!` suffice. An unanchored `(a|a)+` can accept early and must not be promoted on structural evidence alone.
5. To certify all k ≥ 1, iterate the deterministic subset transition for one pump until a subset repeats. Require the same suffix to reject from every visited positive-count subset. For multiple blocks, close each incoming subset under positive repetitions independently and propagate through the connectors. This conservative check covers equal counts too. Bound the exploration to 4,096 subsets and the shared operation budget. Never treat a failed universal check as proof of safety.

Recheck certificate edge sequences, labels, divergence, connectors and context before promotion. A rejecting family plus the corresponding path lower bound proves excessive work in the model. Keep failed searches as coverage diagnostics. Store compact words and counts, never a large expanded input.

## 5. Deterministic replay and confidence

Run the ordered program with an explicit depth-first stack. A frame holds a resume instruction, scalar offset and checkpoint into a repeat-guard undo log. Push the lower-priority branch, follow the preferred branch, restore on failure and stop at the first legal success. Do not memoize failed states or deduplicate choices. Search tries offsets 0 through length inclusive with one shared counter. Anchors inspect the original input. Match-at-start and full match start only at zero.

Count one step per start attempt, instruction dispatch and frame restoration. Check the budget before each charge. Return `Match`, `Reject` or `Exhausted` with steps and peak stack size. Default to 200,000 steps per input, 65,536 input scalars, 65,536 live frames and 24 samples per pattern across candidates. Check expansion arithmetic first. A cap is a censored measurement. Never count it as rejection.

* For EDA start with k = 2, 4, 6, 8 and continue by two. For polynomial candidates start with 2, 4, 8, 16 and continue doubling. Record k, scalar length, steps and outcome. Stop a series on success, exhaustion or the sample limit.
* Require four consecutive completed rejections with strictly increasing counts. For EDA require each of the last three step ratios to be at least 2 over the two-repeat increment. For degree d use the last three estimates `log2(steps(2k) / steps(k))` and require each to lie within 0.5 of d. Use integer comparisons on squared ratios with checked arithmetic for decisions. Logarithms are display-only. These conservative thresholds can miss slow-onset growth.
* `Proven` and `verified = true` require the structural lower bound, universal rejection check and passing replay series. A completed match invalidates that family. A disagreement with the rejection checker is an internal error. `StaticOnly` carries the reason for missing evidence and `verified = false`. Unsupported patterns have no certificate. Neither category counts as a finding. `--strict` suppresses candidate details while retaining skip and limit diagnostics.

## 6. Source scanner

Walk sorted directory entries using symlink metadata. Skip symlinks, including explicit symlink roots, and deduplicate overlapping paths. Ignore `.git`, `target`, `node_modules`, `.venv`, `dist` and `build`. Skip known minified names (`.min.js`, `.min.mjs`, `.min.cjs`, `.min.css`) and bundles with a line over 32 KiB. Treat a NUL anywhere in a file as binary. Stop with a fatal diagnostic at the aggregate scan budget of 64 MiB of estimated path and report storage or 100 million combined analysis operations and replay steps. Limit reads to 4 MiB plus one byte per file. Record skipped files by reason. Report invalid UTF-8 and traversal, metadata, read or write errors with path and operation. Continue independent files after recoverable errors.

Tokenize once with bounded lookahead. Track comments, strings, escapes, balanced delimiters and expression context. Split arguments only at top-level commas. Match literal tokens and recognized constant flags. Skip computed strings, interpolation, unknown flags and uncertain syntax with diagnostics. Never evaluate a source expression or scan inside comments and unrelated strings.

Each occurrence records `(file, line, column, language, raw_pattern, flags)` plus decoded text, mode, API and end position. Raw text spans the first payload start through the last payload end, retaining escapes and intervening delimiters. Join literal strings separated by `+` in Python, Java, JavaScript and TypeScript. Locate the first payload character in the original file, even after a raw prefix or triple quote. Use one-based Unicode scalar columns, tabs counting once, CRLF counting as one newline and exclusive ends. Map decoded units back to the full originating escape. Preserve distinct occurrences of identical patterns.

| Adapter | Extraction and matching mode |
|---|---|
| Python `.py` | Recognize `re.compile`, `regex.compile` and `re.match/search/fullmatch/sub/subn/split/findall/finditer`. Read raw and normal single, double and triple quotes. Join adjacent literals of the same type. Accept ASCII bytes patterns and diagnose non-ASCII bytes. Decode host escapes once, preserving regex escapes left literal by Python. Read `flags=` or the API-specific positional slot, including OR combinations of `re.IGNORECASE`, `re.MULTILINE`, `re.DOTALL`, `re.VERBOSE` and short aliases. Use start mode for match and full mode for fullmatch. |
| JavaScript `.js .mjs .cjs .jsx` and TypeScript `.ts .tsx` | Read slash literals only where an expression may begin, e.g. after assignment, return or an opening argument delimiter. After a value, postfix operator or ordinary closing parenthesis, treat slash as division. Track control-header parentheses separately. Consume comments first, honor escaped slashes and class brackets, then read flags. Decode literal arguments of `new RegExp("...", "flags")`. Skip uncertain JSX, templates and ambiguous slash contexts. |
| Java `.java` | Read `Pattern.compile`, `.matches`, `.replaceAll` and `.split`. Decode Java strings once so source `"\\d"` becomes regex `\d`. Handle recognized `Pattern` flag constants including `Pattern.COMMENTS`. Skip ambiguous Unicode preprocessing or text blocks. Use full mode for matches. |
| Ruby `.rb` | Use expression context for `/pattern/flags` and read `Regexp.new("...")`. Respect Ruby quoting and skip interpolation. Map `x` and `Regexp::EXTENDED` to verbose mode. Map Ruby `m` to dotall and model line-oriented anchors separately. |

Default to search for search-like operations. For compiled values and standalone literals label search as an assumption, since later use is unknown. Model only the first search for repeated APIs. Preserve original flags alongside normalized flags. Ignore iteration-only flags only when immaterial to this mode. Diagnose unsupported sticky, Unicode or other semantic changes. Lexical extraction cannot resolve aliases, shadowed APIs or arbitrary language grammars. Include coverage gaps in every format.

## 7. Commands and reports

```text
reproof check <PATTERN> [--flags imsx] [--format text|json|sarif] [--max-steps N] [--strict]
reproof scan <PATHS...> [--lang auto|py|js|ts|java|rb] [--format text|json|sarif]
             [--output FILE] [--fail-on low|medium|high|critical]
             [--min-complexity poly|exp] [--strict]
```

Use OS-native paths, support `--` and validate arguments before work. Default to search, no flags, text on stdout, automatic extension detection, low threshold and poly (includes exponential). A forced language overrides extension selection. Require a positive bounded step count. Keep operational messages on stderr. Finish scanning before opening output and reject input/output collisions. Flush and check errors.

| Rule | Severity | Example guidance |
|---|---|---|
| REDO-001 · Exponential ReDoS · CWE-1333 | critical | Remove duplicate branches or simplify nested repetitions such as `(a+)+` to `a+` when captures are unused. |
| REDO-002 · Polynomial ReDoS · CWE-1333 | medium for quadratic, high for cubic or higher | Remove overlap when language-preserving. The anchored example can use `^[a-z][A-Za-z0-9]*$`. |

Select advice from the responsible spans. Recommend checking capture behavior and accepted language before changing a pattern. Offer a bounded input length or a linear-time engine where compatible. Never apply automatic rewrites.

* **Text** gives location, rule, severity, mode, complexity, escaped witness, step series and advice, then diagnostics and totals.
* **JSON** uses a versioned object with findings, diagnostics, coverage and limits. Include origin, flags, model, degree or exponential classification, certificate summary, confidence, witness blocks, samples and observed growth. Sort by path, span and rule. Use one string writer for both JSON formats, escaping quotes, backslashes and all control characters. Emit only finite numbers.
* **[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)** sets `version` to `2.1.0`, with one run, `columnKind` set to `unicodeCodePoints` and both rules under `tool.driver.rules`. Supply IDs, names, descriptions, help text and CWE-1333 tags. Each result has a matching `ruleId`, message, level (error for critical/high, warning for medium) and properties containing severity, model, mode, witness, degree, verified status and VM samples. For files use `locations[].physicalLocation` with percent-encoded artifact URI and exact region. Omit file locations for direct checks. Put diagnostics in invocation tool execution notifications and set execution success independently of findings.

Apply the complexity filter before the exit threshold. Severity controls exit only. **2** takes precedence for CLI, syntax, I/O and internal errors. Otherwise **1** means at least one included finding at or above threshold. **0** means no threshold violation. Report incomplete coverage explicitly so zero is never read as a safety guarantee. Unsupported features and limits are skips, not syntax errors.

## 8. Acceptance tests

* Run formatting, `cargo test --all-targets` and `cargo clippy --all-targets -- -D warnings` on stable. Build and test on 1.75 with a compatible lockfile. Check both dependency lists stay empty.
* Enumerate small ASTs and short words. Compare ordered VM acceptance with subset simulation, and exhaustive prefix path counts with the work automaton. Test interval endpoints, complements, surrogate gaps, flags, nullable nesting, final LF and repeated boundaries.
* Require parallel-edge EDA for `^(a|a)+$`, off-diagonal EDA for `^(a|aa)+$`, quadratic work for the anchored overlap example and cubic work for `^a*a*a*$`. Check linear, early-success, incompatible-context, lazy and search-restart controls. Exercise nested references, atomic groups, malformed input and every cap.
* Snapshot extraction and source positions across adapters, division versus literals, escaped strings, non-ASCII columns, CRLF, ignored files, symlinks and I/O errors. Repeat runs byte-for-byte. Test all exit thresholds, truncated replay and JSON control characters. Validate golden SARIF externally against the [OASIS schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json) without adding a crate dependency.
