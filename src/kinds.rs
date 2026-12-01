//! Kind checking: every variable is either an integer or a packet, decided
//! by its first assignment in source order, and must be used consistently.
//! Variables must be declared with `let` (once) before they are used.

use std::collections::{BTreeMap, HashSet};

use crate::ast::*;
use crate::diag::LoadError;

type KResult = Result<(), LoadError>;

pub fn check(prog: &mut Program) -> KResult {
    // Pass 1: declarations and the kind of each variable.
    let mut kinds = BTreeMap::new();
    let mut declared = HashSet::new();
    infer(&prog.stmts, &mut declared, &mut kinds)?;
    for d in declared {
        kinds.entry(d).or_insert(Kind::Int); // declared but never assigned
    }

    // Pass 2: every use agrees with the inferred kinds.
    let mut checker = Checker { kinds: &kinds, declared: HashSet::new() };
    checker.stmts(&prog.stmts)?;

    prog.kinds = kinds;
    Ok(())
}

fn rhs_kind(rhs: &Rhs, kinds: &BTreeMap<String, Kind>) -> Kind {
    match rhs {
        Rhs::Recv | Rhs::Alloc(_) => Kind::Packet,
        Rhs::Expr(Expr::Var(q)) if kinds.get(q) == Some(&Kind::Packet) => Kind::Packet,
        Rhs::Expr(_) => Kind::Int,
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Int => "an integer",
        Kind::Packet => "a packet",
    }
}

fn infer(stmts: &[Stmt], declared: &mut HashSet<String>, kinds: &mut BTreeMap<String, Kind>) -> KResult {
    for s in stmts {
        match &s.kind {
            StmtKind::Let(x) => {
                if !declared.insert(x.clone()) {
                    return Err(LoadError::kind(s.line, format!("variable '{x}' is declared more than once")));
                }
            }
            StmtKind::Assign(x, rhs) => {
                if !declared.contains(x) {
                    return Err(LoadError::kind(s.line, format!("assignment to undeclared variable '{x}'")));
                }
                if !kinds.contains_key(x) {
                    let k = rhs_kind(rhs, kinds);
                    kinds.insert(x.clone(), k);
                }
            }
            StmtKind::If(_, t, e) => {
                infer(t, declared, kinds)?;
                infer(e, declared, kinds)?;
            }
            StmtKind::While(_, b) => infer(b, declared, kinds)?,
            _ => {}
        }
    }
    Ok(())
}

struct Checker<'a> {
    kinds: &'a BTreeMap<String, Kind>,
    declared: HashSet<String>,
}

impl Checker<'_> {
    fn declared(&self, line: usize, v: &str) -> KResult {
        if self.declared.contains(v) {
            Ok(())
        } else {
            Err(LoadError::kind(line, format!("use of undeclared variable '{v}'")))
        }
    }

    fn packet(&self, line: usize, p: &str) -> KResult {
        self.declared(line, p)?;
        if self.kinds[p] == Kind::Packet {
            Ok(())
        } else {
            Err(LoadError::kind(line, format!("'{p}' is an integer variable, but a packet is required here")))
        }
    }

    fn int_expr(&self, line: usize, e: &Expr) -> KResult {
        match e {
            Expr::Int(_) | Expr::HasPacket => Ok(()),
            Expr::Var(v) => {
                self.declared(line, v)?;
                if self.kinds[v] == Kind::Packet {
                    Err(LoadError::kind(
                        line,
                        format!("packet variable '{v}' cannot be used as an integer (use read({v}, i) or len({v}))"),
                    ))
                } else {
                    Ok(())
                }
            }
            Expr::Read(p, i) => {
                self.packet(line, p)?;
                self.int_expr(line, i)
            }
            Expr::Len(p) => self.packet(line, p),
            Expr::Bin(_, a, b) => {
                self.int_expr(line, a)?;
                self.int_expr(line, b)
            }
        }
    }

    fn stmts(&mut self, stmts: &[Stmt]) -> KResult {
        for s in stmts {
            let line = s.line;
            match &s.kind {
                StmtKind::Let(x) => {
                    self.declared.insert(x.clone());
                }
                StmtKind::Assign(x, rhs) => {
                    let need = self.kinds[x];
                    let got = rhs_kind(rhs, self.kinds);
                    match rhs {
                        Rhs::Expr(Expr::Var(q)) if got == Kind::Packet => self.declared(line, q)?,
                        Rhs::Expr(e) => self.int_expr(line, e)?,
                        _ => {}
                    }
                    if need != got {
                        return Err(LoadError::kind(
                            line,
                            format!("'{x}' holds {} but is assigned {}", kind_name(need), kind_name(got)),
                        ));
                    }
                }
                StmtKind::Print(e) => self.int_expr(line, e)?,
                StmtKind::Send(p, port) => {
                    self.packet(line, p)?;
                    self.int_expr(line, port)?;
                }
                StmtKind::Drop(p) => self.packet(line, p)?,
                StmtKind::Write(p, i, v) => {
                    self.packet(line, p)?;
                    self.int_expr(line, i)?;
                    self.int_expr(line, v)?;
                }
                StmtKind::If(c, t, e) => {
                    self.int_expr(line, c)?;
                    self.stmts(t)?;
                    self.stmts(e)?;
                }
                StmtKind::While(c, b) => {
                    self.int_expr(line, c)?;
                    self.stmts(b)?;
                }
            }
        }
        Ok(())
    }
}
