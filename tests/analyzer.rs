//! Analyzer tests: one positive and one negative test per transfer-function
//! rule, the example programs, and the expected false positives.

mod common;

use common::{f, findings};
use packetsafe::analyzer::analyze;
use packetsafe::diag::ErrorClass::*;

// ---------------------------------------------------------------- straight-line rules

#[test]
fn uninitialized_read() {
    assert_eq!(findings("let x;\nprint(x);"), vec![f(Uninit, "x", 2, true)]);
    assert!(findings("let x;\nx = 1;\nprint(x);").is_empty());
}

#[test]
fn use_after_release() {
    let src = "let p;\np = recv();\nsend(p, 1);\nprint(read(p, 0));";
    assert_eq!(findings(src), vec![f(UseAfterRelease, "p", 4, true)]);
    assert_eq!(findings("let p;\np = alloc(2);\ndrop(p);\nwrite(p, 0, 1);"), vec![f(UseAfterRelease, "p", 4, true)]);
    assert!(findings("let p;\np = recv();\nprint(read(p, 0));\nsend(p, 1);").is_empty());
}

#[test]
fn double_release() {
    assert_eq!(findings("let p;\np = alloc(1);\ndrop(p);\nsend(p, 2);"), vec![f(DoubleRelease, "p", 4, true)]);
    assert!(findings("let p;\np = alloc(1);\ndrop(p);").is_empty());
}

#[test]
fn leak_on_overwrite_and_exit() {
    assert_eq!(findings("let p;\np = recv();\np = recv();\ndrop(p);"), vec![f(LeakOverwrite, "p", 3, true)]);
    assert_eq!(findings("let p;\np = alloc(1);"), vec![f(LeakExit, "p", 2, true)]);
    assert!(findings("let p;\np = recv();\ndrop(p);\np = recv();\ndrop(p);").is_empty());
}

#[test]
fn use_of_unset_packet() {
    // p is a packet variable (from its later assignment) but unset at line 2
    assert_eq!(findings("let p;\ndrop(p);\np = recv();\ndrop(p);"), vec![f(Uninit, "p", 2, true)]);
}

#[test]
fn move_semantics() {
    assert!(findings("let p; let q;\np = recv();\nq = p;\ndrop(q);").is_empty());
    // p is unset after the move. drop(p) fails in every run, so the exit
    // (where q would leak) is unreachable and is not reported.
    assert_eq!(findings("let p; let q;\np = recv();\nq = p;\ndrop(p);"), vec![f(Uninit, "p", 4, true)]);
}

#[test]
fn definite_error_makes_rest_of_path_unreachable() {
    // After a definite error no run continues, so nothing later is reported.
    assert_eq!(findings("let x; let y;\nprint(x);\nprint(y);"), vec![f(Uninit, "x", 2, true)]);
}

// ---------------------------------------------------------------- branches and joins

#[test]
fn join_gives_possible_findings() {
    let src = "let p; let y; let c;\nc = 1;\np = alloc(8);\nif (c == 1) { drop(p); } else { y = 5; }\nprint(y);\nprint(len(p));\ndrop(p);";
    assert_eq!(
        findings(src),
        vec![f(Uninit, "y", 5, false), f(UseAfterRelease, "p", 6, false)]
    );
}

#[test]
fn check_filters_state() {
    // After a possible use-after-release, surviving runs own p: drop(p) is fine.
    let src = "let p; let c;\nc = 1;\np = recv();\nif (c) { drop(p); }\nprint(len(p));\ndrop(p);";
    assert_eq!(findings(src), vec![f(UseAfterRelease, "p", 5, false)]);
}

// ---------------------------------------------------------------- loops

#[test]
fn loop_reaches_fixed_point() {
    let src = "let i; let j;\ni = 0;\nwhile (i < 3) {\n  j = 0;\n  while (j < 3) { j = j + 1; }\n  i = i + 1;\n}";
    let prog = common::load(src);
    let a = analyze(&prog);
    assert!(a.findings.is_empty());
    assert!(a.iterations < 100, "took {} iterations", a.iterations);
}

#[test]
fn leak_inside_loop() {
    let src = "let p;\nwhile (has_packet()) {\n  p = recv();\n}";
    assert_eq!(findings(src), vec![f(LeakOverwrite, "p", 3, false), f(LeakExit, "p", 4, false)]);
}

#[test]
fn uninit_in_loop_is_definite_on_first_iteration() {
    assert_eq!(findings(&common::example("counter_buggy.ps")), vec![f(Uninit, "bytes", 7, true)]);
}

// ---------------------------------------------------------------- example programs

#[test]
fn correct_examples_have_no_findings() {
    for name in ["firewall.ps", "load_balancer.ps", "echo.ps", "rate_limiter.ps", "counter.ps"] {
        assert!(findings(&common::example(name)).is_empty(), "{name}");
    }
}

#[test]
fn buggy_firewall_matches_proposal() {
    // The exact warnings shown in the proposal (Section 1.2).
    let prog = common::load(&common::example("firewall_buggy.ps"));
    let out: Vec<String> = analyze(&prog).findings.iter().map(|f| f.to_string()).collect();
    assert_eq!(
        out,
        vec![
            "warning: possible leak: 'p' may still own a packet when overwritten (line 4)",
            "warning: possible leak: 'p' may still own a packet at program exit (line 11)",
        ]
    );
}

#[test]
fn buggy_examples() {
    assert_eq!(
        findings(&common::example("load_balancer_buggy.ps")),
        vec![f(LeakOverwrite, "p", 4, false), f(UseAfterRelease, "p", 6, false), f(LeakExit, "p", 11, false)]
    );
    assert_eq!(findings(&common::example("echo_buggy.ps")), vec![f(UseAfterRelease, "req", 13, true)]);
    assert_eq!(findings(&common::example("rate_limiter_buggy.ps")), vec![f(DoubleRelease, "p", 8, false)]);
}

// ---------------------------------------------------------------- expected false positives

#[test]
fn false_positive_correlated_branches() {
    assert_eq!(
        findings(&common::example("fp_correlated.ps")),
        vec![f(LeakOverwrite, "p", 6, false), f(DoubleRelease, "p", 9, false), f(LeakExit, "p", 10, false)]
    );
}

#[test]
fn false_positive_value_range() {
    assert_eq!(
        findings(&common::example("fp_range.ps")),
        vec![f(LeakOverwrite, "p", 5, false), f(LeakExit, "p", 8, false)]
    );
}

#[test]
fn false_positive_flag_correlation() {
    let got = findings(&common::example("batcher.ps"));
    assert_eq!(got.len(), 6);
    assert!(got.iter().all(|x| !x.3), "all batcher findings should be 'possible'");
}
