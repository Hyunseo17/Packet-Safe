//! Cross-checking the analyzer against the interpreter on random traces.
//!
//! For each generated trace we run the interpreter and check:
//!
//! 1. **Soundness** — every statically-checked runtime error (and every
//!    variable leaking at exit) matches a finding with the same class,
//!    variable, and statement.
//! 2. **Definiteness** — no run gets past a statement that has a
//!    *definite* finding (and no run reaches exit without the leak a
//!    definite exit finding predicts).
//!
//! We also record which findings some run actually triggered. Findings that
//! are never triggered are candidate false positives.

use std::collections::BTreeMap;

use crate::analyzer::Finding;
use crate::ast::*;
use crate::diag::ErrorClass;
use crate::interp::{self, RuntimeError};

/// Small deterministic PRNG (xorshift64*), so runs are reproducible without dependencies.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

/// Byte values worth trying: the program's small integer literals and their neighbours.
fn interesting_bytes(prog: &Program) -> Vec<u8> {
    fn walk(e: &Expr, out: &mut Vec<u8>) {
        match e {
            Expr::Int(n) => {
                for v in [n - 1, *n, n + 1] {
                    if (0..=255).contains(&v) {
                        out.push(v as u8);
                    }
                }
            }
            Expr::Read(_, i) => walk(i, out),
            Expr::Bin(_, a, b) => {
                walk(a, out);
                walk(b, out);
            }
            _ => {}
        }
    }
    let mut out = vec![0];
    for_each_expr(&prog.stmts, &mut |e| walk(e, &mut out));
    out.sort();
    out.dedup();
    out
}

/// A random trace of 0-7 packets, each 1-6 bytes, biased toward interesting bytes.
pub fn random_trace(rng: &mut Rng, interesting: &[u8]) -> Vec<Vec<u8>> {
    let packets = rng.below(8);
    (0..packets)
        .map(|_| {
            let len = 1 + rng.below(6);
            (0..len)
                .map(|_| {
                    if !interesting.is_empty() && rng.below(4) != 0 {
                        interesting[rng.below(interesting.len() as u64) as usize]
                    } else {
                        rng.below(256) as u8
                    }
                })
                .collect()
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Violation<T> {
    pub trace: Vec<Vec<u8>>,
    pub what: T,
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub runs: usize,
    pub failing_runs: usize,
    /// For each finding (same order as the input): how many runs triggered it.
    pub witnessed: Vec<usize>,
    /// Runtime errors the analyzer does not check, by class.
    pub unchecked: BTreeMap<ErrorClass, usize>,
    pub soundness_violations: Vec<Violation<RuntimeError>>,
    pub definiteness_violations: Vec<Violation<Finding>>,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.soundness_violations.is_empty() && self.definiteness_violations.is_empty()
    }
}

/// Check `findings` against `runs` interpreter runs on random traces.
pub fn cross_check(prog: &Program, findings: &[Finding], runs: usize, seed: u64, step_limit: usize) -> CheckReport {
    let mut rng = Rng::new(seed);
    let interesting = interesting_bytes(prog);
    let mut rep = CheckReport {
        runs,
        failing_runs: 0,
        witnessed: vec![0; findings.len()],
        unchecked: BTreeMap::new(),
        soundness_violations: Vec::new(),
        definiteness_violations: Vec::new(),
    };

    for _ in 0..runs {
        let trace = random_trace(&mut rng, &interesting);
        let r = interp::run(prog, trace.clone(), step_limit);

        // 1. Soundness.
        let mut observed: Vec<(ErrorClass, Option<String>, StmtId, usize)> = Vec::new();
        if let Some(e) = &r.error {
            rep.failing_runs += 1;
            if e.class.statically_checked() {
                observed.push((e.class, e.var.clone(), e.stmt, e.line));
            } else {
                *rep.unchecked.entry(e.class).or_insert(0) += 1;
            }
        }
        for v in r.exit_leaks.iter().skip(1) {
            // the first exit leak is already `r.error`
            observed.push((ErrorClass::LeakExit, Some(v.clone()), EXIT_ID, prog.end_line));
        }
        for (class, var, stmt, line) in observed {
            let mut hit = false;
            for (i, f) in findings.iter().enumerate() {
                if f.matches(class, var.as_deref(), stmt) {
                    rep.witnessed[i] += 1;
                    hit = true;
                }
            }
            if !hit {
                let name = var.clone().unwrap_or_default();
                rep.soundness_violations.push(Violation {
                    trace: trace.clone(),
                    what: RuntimeError {
                        class,
                        var,
                        stmt,
                        line,
                        msg: format!("{} of '{name}' not predicted by the analyzer", class.name()),
                    },
                });
            }
        }

        // 2. Definiteness.
        let reached_exit = r.error.as_ref().is_none_or(|e| e.class == ErrorClass::LeakExit);
        for f in findings.iter().filter(|f| f.definite) {
            let violated = if f.stmt == EXIT_ID {
                reached_exit && !r.exit_leaks.contains(&f.var)
            } else {
                r.passed.contains(&f.stmt)
            };
            if violated {
                rep.definiteness_violations.push(Violation { trace: trace.clone(), what: f.clone() });
            }
        }
    }
    rep
}
