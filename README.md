# PacketSafe

A toy packet-processing language for ECS 240, with:

- an **interpreter** that runs a program on an input packet trace, and
- a **static analyzer** that reports buffer-ownership errors for *every* possible trace.

The property we check: **every received packet is released (sent or dropped) exactly once on every path.**

Written in Rust using only the standard library.

```
$ packetsafe analyze examples/firewall_buggy.ps
warning: possible leak: 'p' may still own a packet when overwritten (line 4)
warning: possible leak: 'p' may still own a packet at program exit (line 11)

$ packetsafe run examples/firewall_buggy.ps --trace examples/traces/firewall_ok.txt
send port 1: [80 10 20]
send port 1: [80 11 22]
2

$ packetsafe run examples/firewall_buggy.ps --trace examples/traces/firewall_leak.txt
send port 1: [80 10 20]
runtime error: leak: 'p' still owns a packet when overwritten (line 4)
```

## Building and running

```sh
cargo build --release
cargo test --release            # 40 tests

./target/release/packetsafe run     prog.ps [--trace packets.txt] [--max-steps N]
./target/release/packetsafe analyze prog.ps
./target/release/packetsafe check   prog.ps [--runs N] [--seed S]
```

| Command | What it does | Exit status |
|---|---|---|
| `run` | Interprets the program. With no `--trace`, the trace is empty. Prints `print` output and a `send port K: [bytes]` line for each send. | 1 on a runtime error |
| `analyze` | Prints each finding as `error:` (definite) or `warning:` (possible). | 1 if there are any findings |
| `check` | Cross-checks the analyzer against the interpreter on random traces (see below). | 1 on any violation |

Syntax and kind errors exit with status 2.

## The language

```
Program ::= Stmt*
Stmt    ::= let x;  |  x = recv();  |  x = alloc(n);  |  x = e;
          | print(e);  |  send(p, e);  |  drop(p);  |  write(p, e, e);
          | if (e) { Stmt* } [else { Stmt* } | else if ...]
          | while (e) { Stmt* }
Expr    ::= n | x | has_packet() | read(p, e) | len(p) | (e) | -e
          | e op e      op ∈ + - * / % == != < <= > >=
```

### Variables and kinds

- Every variable is either an **integer** or a **packet**. Its first assignment in source order decides which.
- Every variable must be declared once with `let`, before it is used.
- Packets never appear inside expressions. You inspect them only through `read(p, i)` and `len(p)`.

### Packet primitives

| Primitive | Meaning |
|---|---|
| `recv()` | Takes the next packet from the trace. |
| `alloc(n)` | Creates a zero-filled packet of `n` bytes. |
| `send(p, port)` | Sends the packet and *releases* it. |
| `drop(p)` | Releases the packet without sending it. |
| `write(p, i, v)` | Stores `v mod 256` at byte `i`. |
| `has_packet()` | Returns 1 if the trace has packets left, else 0. |

`recv()` and `alloc(n)` may only appear directly on the right of an assignment.

`q = p;` *moves* the packet: afterwards `q` owns it and `p` is unset. This means at most one variable owns a packet at any time, so the analysis never has to deal with aliasing.

### Trace files

A trace file has one packet per line, written as space-separated bytes. `#` starts a comment. See [examples/traces/](examples/traces/).

## Semantics (interpreter)

A concrete state is (σ, H, T, O):

- **σ** maps each variable to Unset, an integer, or a buffer id.
- **H** maps each buffer id to its bytes and a status, Owned or Consumed.
- **T** is the remaining trace.
- **O** is the output: printed values and send records.

Execution stops at the first runtime error. Each error records its class, variable, statement id, and line.

| Error class | Raised when | Checked statically? |
|---|---|---|
| uninitialized use | An integer or packet variable is used while unset. | yes |
| use-after-release | `read`, `len`, `write`, or a move uses a Consumed packet. | yes |
| double release | `send` or `drop` is applied to a Consumed packet. | yes |
| leak on overwrite | `x = recv()`, `x = alloc()`, `x = q`, or `let x` runs while `x` owns a packet. | yes |
| leak at exit | The program ends while some variable still owns a packet. | yes |
| out-of-bounds, `recv()` on an empty trace, division by zero, step limit | — | no (runtime only) |

## The analyzer

Implemented in [src/analyzer.rs](src/analyzer.rs). It is a forward dataflow analysis over a control-flow graph, solved with a worklist.

- **Abstract state.** For every variable *x*, the set *S(x)* of situations it may be in at that point:
  - integers: *S* ⊆ {Unset, Set}
  - packets: *S* ⊆ {Unset, Owned, Consumed}

  States are joined by union. Each per-variable lattice has height ≤ 3 and every transfer function is monotone, so loops always reach a fixed point without widening.
- **Checks.** Each check looks for one bad situation *b*:
  - *S(x) = {b}* gives a **definite** finding: every run that reaches this point fails here.
  - *b ∈ S(x)* gives a **possible** finding.
- **Filtering.** After a check, the state is narrowed to the good situations, because runs that fail stop there. If nothing is left, the rest of that path is unreachable. This makes the analysis more precise. In [counter_buggy.ps](examples/counter_buggy.ps), for example, the uninitialized read inside the loop is reported as *definite*: no run can come back around the loop with `bytes` set.
- **Conditions are not evaluated.** Both successors of an `if` or `while` get the same state. This is where the false positives come from.

### Transfer functions

| Statement | Check (before update) | Update |
|---|---|---|
| `let x;` | packet: leak if Owned ∈ S(x) | x ↦ {Unset} |
| `x = recv();` / `x = alloc(n);` | leak if Owned ∈ S(x) | x ↦ {Owned} |
| `x = q;` (packets) | q: Unset → uninit, Consumed → use-after-release; x: leak if Owned | x ↦ {Owned}, q ↦ {Unset} |
| `x = e;` | every variable read in `e` | x ↦ {Set} |
| `read`/`len`/`write` on p | Unset → uninit, Consumed → use-after-release | — |
| `send(p,e);` / `drop(p);` | Unset → uninit, Consumed → double release | p ↦ {Consumed} |
| `if (e)` / `while (e)` | every variable read in `e` | — |
| program exit | leak if Owned ∈ S(x), for each packet variable | — |

## Cross-checking the analyzer against the interpreter

Implemented in [src/check.rs](src/check.rs). `packetsafe check` generates random traces and runs the interpreter on each one. The traces are biased toward byte values that appear as constants in the program, so branches like `port == 22` actually get taken. For each run it verifies two properties:

1. **Soundness.** Every statically-checked runtime error, and every variable leaking at exit, matches a finding with the same class, variable, and statement.
2. **Definiteness.** No run gets past a statement that has a definite finding.

It also reports which findings no run ever triggered. Those are candidate false positives.

### Results on the example suite

From 2,000 random traces per program (`check --runs 2000 --seed 1`):

| Program | Findings | Triggered by a run | Notes |
|---|---|---|---|
| `firewall.ps`, `load_balancer.ps`, `echo.ps`, `rate_limiter.ps`, `counter.ps` | 0 | — | correct programs, no warnings |
| `firewall_buggy.ps` | 2 possible leaks | 2 / 2 | non-22/80 ports are leaked |
| `load_balancer_buggy.ps` | 3 possible | 3 / 3 | fall-through after `drop`, plus an unhandled protocol |
| `echo_buggy.ps` | 1 definite use-after-release | 1 / 1 | |
| `rate_limiter_buggy.ps` | 1 possible double release | 1 / 1 | missing `else` |
| `counter_buggy.ps` | 1 definite uninitialized read | 1 / 1 | |
| `uninit.ps`, `use_after_send.ps`, `double_release.ps` | 1 definite each | 1 / 1 | straight-line checks |
| `fp_correlated.ps` | 3 possible | **0 / 3** | false positives: complementary `if`s |
| `fp_range.ps` | 2 possible | **0 / 2** | false positives: `b < 256` is always true |
| `batcher.ps` | 6 possible | **0 / 6** | false positives: a flag tracks ownership |

Every program had **0 soundness and 0 definiteness violations**. `tests/crosscheck.rs` repeats this check with three seeds on every test run.

### Expected imprecision

- **False positives.** The analysis does not track path conditions, values, or relations between variables. The three `fp_*`/`batcher` programs are correct, but the analyzer warns about them, and the cross-check confirms that no run ever fails.
- **False negatives.** For the five checked error classes we expect none, and we have observed none. Each variable owns at most one packet, moves rule out aliasing, joins over-approximate, and filtering only removes situations whose runs have already stopped. Out-of-bounds indices, `recv()` on an empty trace, and division by zero are **not** checked statically. `check` lists them separately as "not checked statically".

## Project layout

```
src/
  lexer.rs     tokens with line/column            parser.rs   recursive descent -> AST
  ast.rs       AST, statement ids                 kinds.rs    integer/packet kind check
  interp.rs    concrete interpreter               analyzer.rs CFG + worklist analysis
  check.rs     random traces + cross-check        trace.rs    trace file format
  diag.rs      error classes, load errors         main.rs     CLI
examples/      .ps programs (correct, buggy, false-positive) and traces/
tests/         frontend, interp, analyzer, crosscheck
```

## Status relative to the proposal

- **Minimum: done.** Parser, interpreter with trace input, and straight-line checks.
- **Target: done.** `if`/`else` and `while` with the worklist fixed point, leak detection, definite vs. possible findings, 5 example programs in correct and buggy versions, and a documented list of false positives and false negatives.
- **Reach: partly done.** Automatic analyzer-vs-interpreter checking on random *traces* is done. Not done yet: random *program* generation, interval-based bounds checking, handler functions, and packet queues.
