//! Abstract syntax tree.

use std::collections::BTreeMap;

/// Every statement gets a unique id (pre-order). The interpreter and the
/// analyzer both refer to program points by these ids, which is what lets
/// `check` match runtime errors to analyzer findings exactly.
pub type StmtId = usize;

/// Pseudo statement id for the implicit "program exit" point.
pub const EXIT_ID: StmtId = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Integer-valued expressions. Packets never flow through expressions:
/// they are only inspected via `read(p, i)` and `len(p)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Int(i64),
    Var(String),
    HasPacket,
    Read(String, Box<Expr>),
    Len(String),
    Bin(BinOp, Box<Expr>, Box<Expr>),
}

/// Right-hand side of an assignment. `recv()` and `alloc(n)` are only
/// allowed here, so packet creation is always bound to a variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rhs {
    Recv,
    Alloc(i64),
    /// Either an integer expression, or (if it is a bare packet variable)
    /// a *move* of that packet.
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StmtKind {
    Let(String),
    Assign(String, Rhs),
    Print(Expr),
    Send(String, Expr),
    Drop(String),
    Write(String, Expr, Expr),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    While(Expr, Vec<Stmt>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stmt {
    pub id: StmtId,
    pub line: usize,
    pub kind: StmtKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Int,
    Packet,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub stmts: Vec<Stmt>,
    /// Line reported for problems found at program exit.
    pub end_line: usize,
    pub num_stmts: usize,
    /// Kind of every declared variable (filled in by `kinds::check`).
    pub kinds: BTreeMap<String, Kind>,
}

impl Program {
    pub fn is_packet(&self, var: &str) -> bool {
        self.kinds.get(var) == Some(&Kind::Packet)
    }
}

/// Call `f` on every expression in the program (not recursing into sub-expressions).
pub fn for_each_expr<'a>(stmts: &'a [Stmt], f: &mut impl FnMut(&'a Expr)) {
    for s in stmts {
        match &s.kind {
            StmtKind::Let(_) | StmtKind::Drop(_) => {}
            StmtKind::Assign(_, Rhs::Expr(e)) | StmtKind::Print(e) | StmtKind::Send(_, e) => f(e),
            StmtKind::Assign(..) => {}
            StmtKind::Write(_, i, e) => {
                f(i);
                f(e);
            }
            StmtKind::If(c, t, e) => {
                f(c);
                for_each_expr(t, f);
                for_each_expr(e, f);
            }
            StmtKind::While(c, b) => {
                f(c);
                for_each_expr(b, f);
            }
        }
    }
}
