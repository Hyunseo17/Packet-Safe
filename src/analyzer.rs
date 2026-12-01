//! Static analyzer: a forward dataflow analysis over a control-flow graph.
//!
//! **Abstract domain.** For each variable x the analyzer keeps the set S(x)
//! of situations x may be in at a program point, as a bitset:
//! integers use {Unset, Set}, packets use {Unset, Owned, Consumed}.
//! States are ordered by ⊆ and joined by union; `None` is ⊥ (unreachable).
//! Each per-variable lattice has height ≤ 3 and every transfer function is
//! monotone, so the worklist algorithm always terminates (no widening).
//!
//! **Checks.** A check names one bad situation b for a variable. If
//! S(x) = {b} the finding is *definite* (every run reaching this point fails
//! here); if b ∈ S(x) it is *possible*. After a check the state is filtered
//! to the good situations ("assume the check passed"), because runs that
//! fail stop there. If nothing is left the successor is unreachable.
//!
//! Branch and loop conditions are never evaluated: both successors get the
//! same state. This is the main source of false positives.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use crate::ast::*;
use crate::diag::ErrorClass;

const UNSET: u8 = 1;
const SET: u8 = 2; // integers
const OWNED: u8 = 2; // packets
const CONSUMED: u8 = 4; // packets

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub class: ErrorClass,
    pub var: String,
    pub stmt: StmtId,
    pub line: usize,
    pub definite: bool,
}

impl Finding {
    pub fn message(&self) -> String {
        let m = if self.definite { "definite" } else { "possible" };
        let owns = if self.definite { "still owns" } else { "may still own" };
        let v = &self.var;
        match self.class {
            ErrorClass::Uninit => format!("{m} uninitialized use of '{v}'"),
            ErrorClass::UseAfterRelease => format!("{m} use-after-release of '{v}'"),
            ErrorClass::DoubleRelease => format!("{m} double release of '{v}'"),
            ErrorClass::LeakOverwrite => format!("{m} leak: '{v}' {owns} a packet when overwritten"),
            ErrorClass::LeakExit => format!("{m} leak: '{v}' {owns} a packet at program exit"),
            other => format!("{m} {} involving '{v}'", other.name()),
        }
    }

    /// Does this finding predict the given runtime error?
    pub fn matches(&self, class: ErrorClass, var: Option<&str>, stmt: StmtId) -> bool {
        self.class == class && Some(self.var.as_str()) == var && self.stmt == stmt
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sev = if self.definite { "error" } else { "warning" };
        write!(f, "{sev}: {} (line {})", self.message(), self.line)
    }
}

#[derive(Debug, Clone)]
pub struct Analysis {
    /// Sorted by line, then statement, then class, then variable.
    pub findings: Vec<Finding>,
    pub cfg_nodes: usize,
    /// Number of node visits the worklist needed to reach the fixed point.
    pub iterations: usize,
}

// ---------------------------------------------------------------- CFG

enum NodeKind<'a> {
    Entry,
    /// A non-branching statement.
    Simple(&'a Stmt),
    /// The condition of an `if` or `while`.
    Cond(&'a Stmt, &'a Expr),
    Exit,
}

struct Node<'a> {
    kind: NodeKind<'a>,
    succs: Vec<usize>,
}

fn add_node<'a>(nodes: &mut Vec<Node<'a>>, kind: NodeKind<'a>, preds: &[usize]) -> usize {
    let id = nodes.len();
    nodes.push(Node { kind, succs: Vec::new() });
    for &p in preds {
        nodes[p].succs.push(id);
    }
    id
}

/// Add the nodes for `stmts`, entered from `preds`; return the nodes control leaves from.
fn build<'a>(nodes: &mut Vec<Node<'a>>, stmts: &'a [Stmt], preds: Vec<usize>) -> Vec<usize> {
    let mut cur = preds;
    for s in stmts {
        cur = match &s.kind {
            StmtKind::If(c, then, els) => {
                let n = add_node(nodes, NodeKind::Cond(s, c), &cur);
                let mut out = build(nodes, then, vec![n]);
                out.extend(build(nodes, els, vec![n]));
                out
            }
            StmtKind::While(c, body) => {
                let head = add_node(nodes, NodeKind::Cond(s, c), &cur);
                for end in build(nodes, body, vec![head]) {
                    nodes[end].succs.push(head); // back edge
                }
                vec![head]
            }
            _ => vec![add_node(nodes, NodeKind::Simple(s), &cur)],
        };
    }
    cur
}

// ---------------------------------------------------------------- transfer functions

struct Vars {
    names: Vec<String>,
    index: HashMap<String, usize>,
    is_packet: Vec<bool>,
}

struct Ctx<'a> {
    st: Vec<u8>,
    dead: bool,
    out: Option<&'a mut Vec<Finding>>,
    vars: &'a Vars,
    stmt: StmtId,
    line: usize,
}

impl Ctx<'_> {
    fn idx(&self, v: &str) -> usize {
        self.vars.index[v]
    }

    fn report(&mut self, class: ErrorClass, v: usize, definite: bool) {
        if self.dead {
            return; // this point is unreachable in any run that got this far
        }
        if let Some(out) = self.out.as_deref_mut() {
            out.push(Finding { class, var: self.vars.names[v].clone(), stmt: self.stmt, line: self.line, definite });
        }
    }

    fn filter(&mut self, v: usize, keep: u8) {
        self.st[v] &= keep;
        if self.st[v] == 0 {
            self.dead = true;
        }
    }

    fn read_int(&mut self, v: usize) {
        let s = self.st[v];
        if s & UNSET != 0 {
            self.report(ErrorClass::Uninit, v, s == UNSET);
            self.filter(v, SET);
        }
    }

    /// Use of a packet that must be Owned; `on_consumed` is the error class
    /// for a Consumed packet (use-after-release or double release).
    fn need_owned(&mut self, v: usize, on_consumed: ErrorClass) {
        let s = self.st[v];
        if s & UNSET != 0 {
            self.report(ErrorClass::Uninit, v, s == UNSET);
        }
        if s & CONSUMED != 0 {
            self.report(on_consumed, v, s == CONSUMED);
        }
        self.filter(v, OWNED);
    }

    fn overwrite(&mut self, v: usize) {
        let s = self.st[v];
        if s & OWNED != 0 {
            self.report(ErrorClass::LeakOverwrite, v, s == OWNED);
            self.filter(v, !OWNED);
        }
    }

    fn reads(&mut self, e: &Expr) {
        match e {
            Expr::Int(_) | Expr::HasPacket => {}
            Expr::Var(x) => self.read_int(self.idx(x)),
            Expr::Read(p, i) => {
                self.reads(i);
                self.need_owned(self.idx(p), ErrorClass::UseAfterRelease);
            }
            Expr::Len(p) => self.need_owned(self.idx(p), ErrorClass::UseAfterRelease),
            Expr::Bin(_, a, b) => {
                self.reads(a);
                self.reads(b);
            }
        }
    }
}

/// Apply node `kind` to `st`. With `out = Some(..)`, also record findings.
fn transfer(
    kind: &NodeKind,
    st: Vec<u8>,
    vars: &Vars,
    end_line: usize,
    out: Option<&mut Vec<Finding>>,
) -> Option<Vec<u8>> {
    let (stmt, line) = match kind {
        NodeKind::Simple(s) | NodeKind::Cond(s, _) => (s.id, s.line),
        NodeKind::Entry => (0, 0),
        NodeKind::Exit => (EXIT_ID, end_line),
    };
    let mut c = Ctx { st, dead: false, out, vars, stmt, line };

    match kind {
        NodeKind::Entry => {}
        NodeKind::Cond(_, cond) => c.reads(cond),
        NodeKind::Exit => {
            for v in 0..vars.names.len() {
                if vars.is_packet[v] && c.st[v] & OWNED != 0 {
                    let definite = c.st[v] == OWNED;
                    c.report(ErrorClass::LeakExit, v, definite);
                }
            }
        }
        NodeKind::Simple(s) => match &s.kind {
            StmtKind::Let(x) => {
                let v = c.idx(x);
                if vars.is_packet[v] {
                    c.overwrite(v);
                }
                c.st[v] = UNSET;
            }
            StmtKind::Assign(x, Rhs::Recv) | StmtKind::Assign(x, Rhs::Alloc(_)) => {
                let v = c.idx(x);
                c.overwrite(v);
                c.st[v] = OWNED;
            }
            StmtKind::Assign(x, Rhs::Expr(Expr::Var(q))) if vars.is_packet[c.idx(q)] => {
                // Move: q must own a packet; x must not; afterwards q is Unset.
                let (vx, vq) = (c.idx(x), c.idx(q));
                c.need_owned(vq, ErrorClass::UseAfterRelease);
                c.overwrite(vx);
                c.st[vx] = OWNED;
                if vx != vq {
                    c.st[vq] = UNSET;
                }
            }
            StmtKind::Assign(x, Rhs::Expr(e)) => {
                c.reads(e);
                let v = c.idx(x);
                c.st[v] = SET;
            }
            StmtKind::Print(e) => c.reads(e),
            StmtKind::Send(p, port) => {
                c.reads(port);
                let v = c.idx(p);
                c.need_owned(v, ErrorClass::DoubleRelease);
                c.st[v] = CONSUMED;
            }
            StmtKind::Drop(p) => {
                let v = c.idx(p);
                c.need_owned(v, ErrorClass::DoubleRelease);
                c.st[v] = CONSUMED;
            }
            StmtKind::Write(p, i, val) => {
                c.reads(i);
                c.reads(val);
                c.need_owned(c.idx(p), ErrorClass::UseAfterRelease);
            }
            StmtKind::If(..) | StmtKind::While(..) => unreachable!("branches are Cond nodes"),
        },
    }

    if c.dead {
        None
    } else {
        Some(c.st)
    }
}

// ---------------------------------------------------------------- worklist

pub fn analyze(prog: &Program) -> Analysis {
    let names: Vec<String> = prog.kinds.keys().cloned().collect();
    let vars = Vars {
        index: names.iter().enumerate().map(|(i, n)| (n.clone(), i)).collect(),
        is_packet: names.iter().map(|n| prog.is_packet(n)).collect(),
        names,
    };

    let mut nodes = vec![Node { kind: NodeKind::Entry, succs: Vec::new() }];
    let ends = build(&mut nodes, &prog.stmts, vec![0]);
    add_node(&mut nodes, NodeKind::Exit, &ends);
    let n = nodes.len();

    // in-state of every node; None = not (yet) reachable
    let mut input: Vec<Option<Vec<u8>>> = vec![None; n];
    input[0] = Some(vec![UNSET; vars.names.len()]);
    let mut work = VecDeque::from([0usize]);
    let mut queued = vec![false; n];
    queued[0] = true;
    let mut iterations = 0;

    while let Some(i) = work.pop_front() {
        queued[i] = false;
        iterations += 1;
        let Some(st) = input[i].clone() else { continue };
        let Some(out) = transfer(&nodes[i].kind, st, &vars, prog.end_line, None) else { continue };
        for &s in &nodes[i].succs {
            let changed = match &mut input[s] {
                slot @ None => {
                    *slot = Some(out.clone());
                    true
                }
                Some(old) => {
                    let mut changed = false;
                    for (o, &v) in old.iter_mut().zip(&out) {
                        if *o | v != *o {
                            *o |= v;
                            changed = true;
                        }
                    }
                    changed
                }
            };
            if changed && !queued[s] {
                queued[s] = true;
                work.push_back(s);
            }
        }
    }

    // Report from the fixed point.
    let mut findings = Vec::new();
    for i in 0..n {
        if let Some(st) = input[i].clone() {
            transfer(&nodes[i].kind, st, &vars, prog.end_line, Some(&mut findings));
        }
    }
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert((f.stmt, f.class, f.var.clone())));
    findings.sort_by(|a, b| (a.line, a.stmt, a.class, &a.var).cmp(&(b.line, b.stmt, b.class, &b.var)));

    Analysis { findings, cfg_nodes: n, iterations }
}
