//! Lexer, parser, and kind-checker tests.

mod common;

use packetsafe::ast::{Kind, StmtKind};
use packetsafe::diag::LoadErrorKind;

fn load_err(src: &str) -> packetsafe::diag::LoadError {
    match packetsafe::load(src) {
        Ok(_) => panic!("expected an error for:\n{src}"),
        Err(e) => e,
    }
}

#[test]
fn parses_every_example() {
    for name in common::all_examples() {
        packetsafe::load(&common::example(&name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn infers_kinds() {
    let p = common::load("let p; let q; let n; let u; p = recv(); q = p; n = len(q); drop(q);");
    assert_eq!(p.kinds["p"], Kind::Packet);
    assert_eq!(p.kinds["q"], Kind::Packet); // moved from a packet
    assert_eq!(p.kinds["n"], Kind::Int);
    assert_eq!(p.kinds["u"], Kind::Int); // never assigned
}

#[test]
fn else_if_is_nested_if() {
    let p = common::load("let x; x = 1; if (x == 1) { print(1); } else if (x == 2) { print(2); } else { print(3); }");
    let StmtKind::If(_, _, els) = &p.stmts[2].kind else { panic!() };
    assert!(matches!(els[0].kind, StmtKind::If(..)));
}

#[test]
fn statement_ids_are_unique() {
    let p = common::load(&common::example("load_balancer.ps"));
    let mut ids = Vec::new();
    fn walk(s: &[packetsafe::ast::Stmt], ids: &mut Vec<usize>) {
        for s in s {
            ids.push(s.id);
            match &s.kind {
                StmtKind::If(_, t, e) => {
                    walk(t, ids);
                    walk(e, ids);
                }
                StmtKind::While(_, b) => walk(b, ids),
                _ => {}
            }
        }
    }
    walk(&p.stmts, &mut ids);
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), n);
    assert_eq!(n, p.num_stmts);
}

#[test]
fn syntax_error_has_position() {
    let e = load_err("let x;\nx = 1\nprint(x);");
    assert_eq!(e.kind, LoadErrorKind::Syntax);
    assert_eq!((e.line, e.col), (3, Some(1)));
    assert!(e.msg.contains("expected ';'"), "{}", e.msg);
}

#[test]
fn recv_only_on_assignment_rhs() {
    let e = load_err("print(recv());");
    assert!(e.msg.contains("right-hand side of an assignment"), "{}", e.msg);
    let e = load_err("let p; p = recv() + 1;");
    assert_eq!(e.kind, LoadErrorKind::Syntax);
}

#[test]
fn rejects_bad_characters_and_unclosed_blocks() {
    assert!(load_err("let x; x = 1 & 2;").msg.contains("unexpected character '&'"));
    assert!(load_err("while (1) { print(1);").msg.contains("expected '}'"));
}

#[test]
fn kind_errors() {
    let cases = [
        ("let p; p = recv(); print(p);", "cannot be used as an integer"),
        ("let n; n = 3; drop(n);", "a packet is required"),
        ("let p; p = recv(); p = 5;", "holds a packet but is assigned an integer"),
        ("let x; x = 1; let x;", "declared more than once"),
        ("y = 1;", "undeclared variable 'y'"),
        ("print(z);", "undeclared variable 'z'"),
        ("print(z); let z;", "undeclared variable 'z'"),
    ];
    for (src, want) in cases {
        let e = load_err(src);
        assert_eq!(e.kind, LoadErrorKind::Kind, "{src}");
        assert!(e.msg.contains(want), "{src}: got '{}'", e.msg);
    }
}

#[test]
fn alloc_size_is_bounded() {
    assert!(load_err("let p; p = alloc(100000);").msg.contains("exceeds the maximum"));
}
