//! Interpreter tests: concrete semantics and runtime errors.

mod common;

use packetsafe::ast::EXIT_ID;
use packetsafe::diag::ErrorClass;
use packetsafe::interp::{run, Event, RunResult, DEFAULT_STEP_LIMIT};

fn exec(src: &str, trace: &[&[u8]]) -> RunResult {
    run(&common::load(src), trace.iter().map(|p| p.to_vec()).collect(), DEFAULT_STEP_LIMIT)
}

fn error(r: &RunResult) -> (ErrorClass, Option<&str>, usize) {
    let e = r.error.as_ref().expect("expected a runtime error");
    (e.class, e.var.as_deref(), e.line)
}

#[test]
fn firewall_forwards_http_and_counts() {
    let r = exec(&common::example("firewall.ps"), &[&[80, 1], &[22, 2], &[80, 3], &[25]]);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(
        r.events,
        vec![
            Event::Send { port: 1, bytes: vec![80, 1] },
            Event::Send { port: 1, bytes: vec![80, 3] },
            Event::Print(2)
        ]
    );
}

#[test]
fn buggy_firewall_only_fails_on_some_inputs() {
    let src = common::example("firewall_buggy.ps");
    assert!(exec(&src, &[&[80], &[22], &[80]]).error.is_none());
    // a port-25 packet followed by another packet: leaked on overwrite
    assert_eq!(error(&exec(&src, &[&[25], &[80]])), (ErrorClass::LeakOverwrite, Some("p"), 4));
    // a port-25 packet last: leaked at exit
    let r = exec(&src, &[&[80], &[25]]);
    assert_eq!(error(&r), (ErrorClass::LeakExit, Some("p"), 11));
    assert_eq!(r.error.unwrap().stmt, EXIT_ID);
}

#[test]
fn echo_builds_replies() {
    let r = exec(&common::example("echo.ps"), &[&[4, 9, 0], &[1]]);
    assert!(r.error.is_none());
    assert_eq!(r.events, vec![Event::Send { port: 9, bytes: vec![9, 4] }, Event::Print(1)]);
}

#[test]
fn load_balancer_routes_by_protocol() {
    let r = exec(&common::example("load_balancer.ps"), &[&[6, 4], &[6, 5], &[17, 0], &[1, 1]]);
    assert!(r.error.is_none());
    let ports: Vec<i64> = r
        .events
        .iter()
        .map(|e| match e {
            Event::Send { port, .. } => *port,
            _ => panic!(),
        })
        .collect();
    assert_eq!(ports, vec![1, 2, 3]);
}

#[test]
fn rate_limiter_stops_after_limit() {
    let r = exec(&common::example("rate_limiter.ps"), &[&[1], &[2], &[3], &[4], &[5]]);
    assert!(r.error.is_none());
    assert_eq!(r.events.len(), 4); // three sends and the final print
    assert_eq!(r.events.last(), Some(&Event::Print(3)));
}

#[test]
fn each_runtime_error_class() {
    let cases: Vec<(&str, Vec<&[u8]>, ErrorClass)> = vec![
        ("let x; print(x);", vec![], ErrorClass::Uninit),
        ("let p; p = recv(); send(p, 1); print(read(p, 0));", vec![&[1]], ErrorClass::UseAfterRelease),
        ("let p; p = alloc(1); drop(p); drop(p);", vec![], ErrorClass::DoubleRelease),
        ("let p; p = recv(); p = recv();", vec![&[1], &[2]], ErrorClass::LeakOverwrite),
        ("let p; p = alloc(1);", vec![], ErrorClass::LeakExit),
        ("let p; p = recv(); print(read(p, 5)); drop(p);", vec![&[1]], ErrorClass::OutOfBounds),
        ("let p; p = recv(); drop(p);", vec![], ErrorClass::EmptyTrace),
        ("let x; x = 0; print(1 / x);", vec![], ErrorClass::DivByZero),
        ("while (1) { }", vec![], ErrorClass::StepLimit),
    ];
    for (src, trace, class) in cases {
        let r = exec(src, &trace);
        assert_eq!(r.error.as_ref().map(|e| e.class), Some(class), "{src}");
    }
}

#[test]
fn move_transfers_ownership() {
    // after q = p, p is unset and q owns the packet
    assert!(exec("let p; let q; p = recv(); q = p; drop(q);", &[&[1]]).error.is_none());
    let r = exec("let p; let q; p = recv(); q = p; drop(p);", &[&[1]]);
    assert_eq!(error(&r), (ErrorClass::Uninit, Some("p"), 1));
}

#[test]
fn redeclaring_an_owning_variable_leaks() {
    let src = "let i; i = 0;\nwhile (i < 2) {\n  let p;\n  p = recv();\n  i = i + 1;\n}";
    let r = exec(src, &[&[1], &[2]]);
    assert_eq!(error(&r), (ErrorClass::LeakOverwrite, Some("p"), 3));
}

#[test]
fn write_wraps_values_to_bytes() {
    let r = exec("let p; p = alloc(1); write(p, 0, 300); print(read(p, 0)); drop(p);", &[]);
    assert_eq!(r.events, vec![Event::Print(44)]);
}

#[test]
fn records_every_exit_leak() {
    let r = exec("let a; let b; a = alloc(1); b = alloc(1);", &[]);
    assert_eq!(r.exit_leaks, vec!["a".to_string(), "b".to_string()]);
}
