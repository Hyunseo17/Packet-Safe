//! Analyzer vs. interpreter on random traces (proposal Section 4.5).

mod common;

use packetsafe::analyzer::analyze;
use packetsafe::check::cross_check;
use packetsafe::interp::DEFAULT_STEP_LIMIT;

const RUNS: usize = 1500;

#[test]
fn no_soundness_or_definiteness_violations_on_any_example() {
    for name in common::all_examples() {
        let prog = common::load(&common::example(&name));
        let a = analyze(&prog);
        for seed in [1, 2, 3] {
            let rep = cross_check(&prog, &a.findings, RUNS, seed, DEFAULT_STEP_LIMIT);
            assert!(
                rep.soundness_violations.is_empty(),
                "{name} (seed {seed}): {:?}",
                rep.soundness_violations.first()
            );
            assert!(
                rep.definiteness_violations.is_empty(),
                "{name} (seed {seed}): {:?}",
                rep.definiteness_violations.first()
            );
        }
    }
}

#[test]
fn real_bugs_are_triggered_by_some_trace() {
    for name in ["firewall_buggy.ps", "load_balancer_buggy.ps", "echo_buggy.ps", "rate_limiter_buggy.ps", "counter_buggy.ps"] {
        let prog = common::load(&common::example(name));
        let a = analyze(&prog);
        let rep = cross_check(&prog, &a.findings, RUNS, 7, DEFAULT_STEP_LIMIT);
        for (f, n) in a.findings.iter().zip(&rep.witnessed) {
            assert!(*n > 0, "{name}: '{f}' was never triggered");
        }
    }
}

#[test]
fn false_positives_are_never_triggered() {
    for name in ["fp_correlated.ps", "fp_range.ps", "batcher.ps"] {
        let prog = common::load(&common::example(name));
        let a = analyze(&prog);
        assert!(!a.findings.is_empty());
        let rep = cross_check(&prog, &a.findings, RUNS, 7, DEFAULT_STEP_LIMIT);
        assert_eq!(rep.failing_runs, 0, "{name} is a correct program");
        assert!(rep.witnessed.iter().all(|&n| n == 0), "{name}");
    }
}
