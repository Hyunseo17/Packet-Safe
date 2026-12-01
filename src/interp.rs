//! Concrete interpreter.
//!
//! State is (σ, H, T, O): `env` maps variables to slots, `heap` holds
//! buffers with an Owned/Consumed status, `trace` is the remaining input,
//! and `events` is the output (prints and sends). Execution stops at the
//! first runtime error.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use crate::ast::*;
use crate::diag::ErrorClass;

pub const DEFAULT_STEP_LIMIT: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Print(i64),
    Send { port: i64, bytes: Vec<u8> },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Print(v) => write!(f, "{v}"),
            Event::Send { port, bytes } => {
                let b: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
                write!(f, "send port {port}: [{}]", b.join(" "))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    pub class: ErrorClass,
    pub var: Option<String>,
    /// Statement where the error happened (`EXIT_ID` for exit leaks).
    pub stmt: StmtId,
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "runtime error: {} (line {})", self.msg, self.line)
    }
}

#[derive(Debug, Clone)]
pub struct RunResult {
    pub events: Vec<Event>,
    pub error: Option<RuntimeError>,
    /// Statements that completed at least once without an error.
    pub passed: HashSet<StmtId>,
    /// If the run reached the end of the program: every variable that still
    /// owned a packet there (sorted). `error` reports the first one.
    pub exit_leaks: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Unset,
    Int(i64),
    Pkt(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Owned,
    Consumed,
}

struct Buffer {
    bytes: Vec<u8>,
    status: Status,
}

/// Run `prog` on `trace` (a list of packets, each a list of bytes).
pub fn run(prog: &Program, trace: Vec<Vec<u8>>, step_limit: usize) -> RunResult {
    let mut m = Machine {
        prog,
        env: prog.kinds.keys().map(|k| (k.clone(), Slot::Unset)).collect(),
        heap: Vec::new(),
        trace: trace.into(),
        events: Vec::new(),
        passed: HashSet::new(),
        steps: 0,
        limit: step_limit,
        cur: (0, 0),
    };

    let mut exit_leaks = Vec::new();
    let error = match m.block(&prog.stmts) {
        Err(e) => Some(e),
        Ok(()) => {
            for (name, kind) in &prog.kinds {
                if *kind == Kind::Packet {
                    if let Slot::Pkt(id) = m.slot(name) {
                        if m.heap[id].status == Status::Owned {
                            exit_leaks.push(name.clone());
                        }
                    }
                }
            }
            exit_leaks.first().map(|v| RuntimeError {
                class: ErrorClass::LeakExit,
                var: Some(v.clone()),
                stmt: EXIT_ID,
                line: prog.end_line,
                msg: format!("leak: '{v}' still owns a packet at program exit"),
            })
        }
    };

    RunResult { events: m.events, error, passed: m.passed, exit_leaks }
}

type R<T> = Result<T, RuntimeError>;

struct Machine<'a> {
    prog: &'a Program,
    env: HashMap<String, Slot>,
    heap: Vec<Buffer>,
    trace: VecDeque<Vec<u8>>,
    events: Vec<Event>,
    passed: HashSet<StmtId>,
    steps: usize,
    limit: usize,
    /// (statement id, line) currently executing, for error reports.
    cur: (StmtId, usize),
}

impl<'a> Machine<'a> {
    fn fail<T>(&self, class: ErrorClass, var: Option<&str>, msg: String) -> R<T> {
        Err(RuntimeError { class, var: var.map(String::from), stmt: self.cur.0, line: self.cur.1, msg })
    }

    fn slot(&self, x: &str) -> Slot {
        self.env.get(x).copied().unwrap_or(Slot::Unset)
    }

    fn tick(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > self.limit {
            return self.fail(
                ErrorClass::StepLimit,
                None,
                format!("step limit of {} exceeded (possible infinite loop)", self.limit),
            );
        }
        Ok(())
    }

    /// The buffer `p` owns, or an error. `on_consumed` says what using a
    /// consumed buffer means here (use-after-release vs. double release).
    fn live(&self, p: &str, on_consumed: ErrorClass) -> R<usize> {
        match self.slot(p) {
            Slot::Pkt(id) if self.heap[id].status == Status::Owned => Ok(id),
            Slot::Pkt(_) => {
                let msg = if on_consumed == ErrorClass::DoubleRelease {
                    format!("double release of '{p}' (it was already sent or dropped)")
                } else {
                    format!("use-after-release of '{p}' (it was already sent or dropped)")
                };
                self.fail(on_consumed, Some(p), msg)
            }
            _ => self.fail(ErrorClass::Uninit, Some(p), format!("uninitialized use of '{p}'")),
        }
    }

    fn overwrite_check(&self, x: &str) -> R<()> {
        if let Slot::Pkt(id) = self.slot(x) {
            if self.heap[id].status == Status::Owned {
                return self.fail(
                    ErrorClass::LeakOverwrite,
                    Some(x),
                    format!("leak: '{x}' still owns a packet when overwritten"),
                );
            }
        }
        Ok(())
    }

    fn bounds(&self, p: &str, id: usize, idx: i64) -> R<usize> {
        let n = self.heap[id].bytes.len();
        if idx < 0 || idx as usize >= n {
            return self.fail(
                ErrorClass::OutOfBounds,
                Some(p),
                format!("index {idx} is out of bounds for packet '{p}' of length {n}"),
            );
        }
        Ok(idx as usize)
    }

    fn new_buffer(&mut self, bytes: Vec<u8>) -> usize {
        self.heap.push(Buffer { bytes, status: Status::Owned });
        self.heap.len() - 1
    }

    fn block(&mut self, stmts: &'a [Stmt]) -> R<()> {
        for s in stmts {
            self.stmt(s)?;
        }
        Ok(())
    }

    fn stmt(&mut self, s: &'a Stmt) -> R<()> {
        self.cur = (s.id, s.line);
        self.tick()?;
        match &s.kind {
            StmtKind::Let(x) => {
                if self.prog.is_packet(x) {
                    self.overwrite_check(x)?;
                }
                self.env.insert(x.clone(), Slot::Unset);
            }
            StmtKind::Assign(x, Rhs::Recv) => {
                self.overwrite_check(x)?;
                let Some(bytes) = self.trace.pop_front() else {
                    return self.fail(ErrorClass::EmptyTrace, None, "recv() called with no packets left in the trace".into());
                };
                let id = self.new_buffer(bytes);
                self.env.insert(x.clone(), Slot::Pkt(id));
            }
            StmtKind::Assign(x, Rhs::Alloc(n)) => {
                self.overwrite_check(x)?;
                let id = self.new_buffer(vec![0; *n as usize]);
                self.env.insert(x.clone(), Slot::Pkt(id));
            }
            StmtKind::Assign(x, Rhs::Expr(Expr::Var(q))) if self.prog.is_packet(q) => {
                // Move: ownership passes from q to x.
                let id = self.live(q, ErrorClass::UseAfterRelease)?;
                self.overwrite_check(x)?;
                self.env.insert(q.clone(), Slot::Unset);
                self.env.insert(x.clone(), Slot::Pkt(id));
            }
            StmtKind::Assign(x, Rhs::Expr(e)) => {
                let v = self.eval(e)?;
                self.env.insert(x.clone(), Slot::Int(v));
            }
            StmtKind::Print(e) => {
                let v = self.eval(e)?;
                self.events.push(Event::Print(v));
            }
            StmtKind::Send(p, port) => {
                let port = self.eval(port)?;
                let id = self.live(p, ErrorClass::DoubleRelease)?;
                self.heap[id].status = Status::Consumed;
                let bytes = self.heap[id].bytes.clone();
                self.events.push(Event::Send { port, bytes });
            }
            StmtKind::Drop(p) => {
                let id = self.live(p, ErrorClass::DoubleRelease)?;
                self.heap[id].status = Status::Consumed;
            }
            StmtKind::Write(p, i, v) => {
                let idx = self.eval(i)?;
                let val = self.eval(v)?;
                let id = self.live(p, ErrorClass::UseAfterRelease)?;
                let idx = self.bounds(p, id, idx)?;
                self.heap[id].bytes[idx] = val.rem_euclid(256) as u8;
            }
            StmtKind::If(c, then, els) => {
                let v = self.eval(c)?;
                self.passed.insert(s.id);
                return if v != 0 { self.block(then) } else { self.block(els) };
            }
            StmtKind::While(c, body) => {
                loop {
                    self.cur = (s.id, s.line);
                    let v = self.eval(c)?;
                    self.passed.insert(s.id);
                    if v == 0 {
                        return Ok(());
                    }
                    self.block(body)?;
                    self.cur = (s.id, s.line);
                    self.tick()?;
                }
            }
        }
        self.passed.insert(s.id);
        Ok(())
    }

    fn eval(&mut self, e: &Expr) -> R<i64> {
        Ok(match e {
            Expr::Int(n) => *n,
            Expr::Var(x) => match self.slot(x) {
                Slot::Int(v) => v,
                _ => return self.fail(ErrorClass::Uninit, Some(x), format!("uninitialized use of '{x}'")),
            },
            Expr::HasPacket => !self.trace.is_empty() as i64,
            Expr::Read(p, i) => {
                let idx = self.eval(i)?;
                let id = self.live(p, ErrorClass::UseAfterRelease)?;
                let idx = self.bounds(p, id, idx)?;
                self.heap[id].bytes[idx] as i64
            }
            Expr::Len(p) => {
                let id = self.live(p, ErrorClass::UseAfterRelease)?;
                self.heap[id].bytes.len() as i64
            }
            Expr::Bin(op, a, b) => {
                let x = self.eval(a)?;
                let y = self.eval(b)?;
                match op {
                    BinOp::Add => x.wrapping_add(y),
                    BinOp::Sub => x.wrapping_sub(y),
                    BinOp::Mul => x.wrapping_mul(y),
                    BinOp::Div | BinOp::Mod if y == 0 => {
                        return self.fail(ErrorClass::DivByZero, None, "division by zero".into())
                    }
                    BinOp::Div => x.wrapping_div(y),
                    BinOp::Mod => x.wrapping_rem(y),
                    BinOp::Eq => (x == y) as i64,
                    BinOp::Ne => (x != y) as i64,
                    BinOp::Lt => (x < y) as i64,
                    BinOp::Le => (x <= y) as i64,
                    BinOp::Gt => (x > y) as i64,
                    BinOp::Ge => (x >= y) as i64,
                }
            }
        })
    }
}
