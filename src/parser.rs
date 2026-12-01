//! Recursive-descent parser.
//!
//! ```text
//! Program ::= Stmt*
//! Stmt    ::= let Ident ;            | Ident = Rhs ;
//!           | print ( Expr ) ;       | send ( Ident , Expr ) ;
//!           | drop ( Ident ) ;       | write ( Ident , Expr , Expr ) ;
//!           | if ( Expr ) Block ( else ( Block | IfStmt ) )?
//!           | while ( Expr ) Block
//! Block   ::= { Stmt* }
//! Rhs     ::= recv ( ) | alloc ( Integer ) | Expr
//! Expr    ::= Sum ( ( == | != | < | <= | > | >= ) Sum )*
//! Sum     ::= Term ( ( + | - ) Term )*
//! Term    ::= Unary ( ( * | / | % ) Unary )*
//! Unary   ::= - Unary | Atom
//! Atom    ::= Integer | Ident | has_packet ( ) | read ( Ident , Expr )
//!           | len ( Ident ) | ( Expr )
//! ```

use crate::ast::*;
use crate::diag::LoadError;
use crate::lexer::{Tok, Token};

/// Largest packet `alloc(n)` may create.
pub const MAX_ALLOC: i64 = 65_535;

pub fn parse(toks: Vec<Token>) -> Result<Program, LoadError> {
    let mut p = Parser { toks, pos: 0, next_id: 0 };
    let mut stmts = Vec::new();
    while *p.peek() != Tok::Eof {
        stmts.push(p.stmt()?);
    }
    let end_line = p.toks.iter().rev().find(|t| t.tok != Tok::Eof).map(|t| t.line).unwrap_or(1);
    Ok(Program { stmts, end_line, num_stmts: p.next_id, kinds: Default::default() })
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    next_id: StmtId,
}

type PResult<T> = Result<T, LoadError>;

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos].tok
    }

    fn here(&self) -> &Token {
        &self.toks[self.pos]
    }

    fn bump(&mut self) -> Token {
        let t = self.toks[self.pos].clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn err<T>(&self, msg: String) -> PResult<T> {
        let t = self.here();
        Err(LoadError::syntax(t.line, t.col, msg))
    }

    fn expect(&mut self, want: Tok) -> PResult<Token> {
        if *self.peek() == want {
            Ok(self.bump())
        } else {
            self.err(format!("expected {want}, found {}", self.peek()))
        }
    }

    fn ident(&mut self) -> PResult<String> {
        match self.peek().clone() {
            Tok::Ident(s) => {
                self.bump();
                Ok(s)
            }
            t => self.err(format!("expected a variable name, found {t}")),
        }
    }

    fn block(&mut self) -> PResult<Vec<Stmt>> {
        self.expect(Tok::LBrace)?;
        let mut stmts = Vec::new();
        while *self.peek() != Tok::RBrace {
            if *self.peek() == Tok::Eof {
                return self.err("expected '}' before end of file".into());
            }
            stmts.push(self.stmt()?);
        }
        self.bump();
        Ok(stmts)
    }

    fn paren_expr(&mut self) -> PResult<Expr> {
        self.expect(Tok::LParen)?;
        let e = self.expr()?;
        self.expect(Tok::RParen)?;
        Ok(e)
    }

    fn stmt(&mut self) -> PResult<Stmt> {
        let id = self.next_id;
        self.next_id += 1;
        let line = self.here().line;
        let kind = match self.peek().clone() {
            Tok::Let => {
                self.bump();
                let x = self.ident()?;
                self.expect(Tok::Semi)?;
                StmtKind::Let(x)
            }
            Tok::Ident(x) => {
                self.bump();
                self.expect(Tok::Assign)?;
                let rhs = self.rhs()?;
                self.expect(Tok::Semi)?;
                StmtKind::Assign(x, rhs)
            }
            Tok::Print => {
                self.bump();
                let e = self.paren_expr()?;
                self.expect(Tok::Semi)?;
                StmtKind::Print(e)
            }
            Tok::Send => {
                self.bump();
                self.expect(Tok::LParen)?;
                let p = self.ident()?;
                self.expect(Tok::Comma)?;
                let port = self.expr()?;
                self.expect(Tok::RParen)?;
                self.expect(Tok::Semi)?;
                StmtKind::Send(p, port)
            }
            Tok::Drop => {
                self.bump();
                self.expect(Tok::LParen)?;
                let p = self.ident()?;
                self.expect(Tok::RParen)?;
                self.expect(Tok::Semi)?;
                StmtKind::Drop(p)
            }
            Tok::Write => {
                self.bump();
                self.expect(Tok::LParen)?;
                let p = self.ident()?;
                self.expect(Tok::Comma)?;
                let i = self.expr()?;
                self.expect(Tok::Comma)?;
                let v = self.expr()?;
                self.expect(Tok::RParen)?;
                self.expect(Tok::Semi)?;
                StmtKind::Write(p, i, v)
            }
            Tok::If => {
                self.bump();
                let c = self.paren_expr()?;
                let then = self.block()?;
                let els = if *self.peek() == Tok::Else {
                    self.bump();
                    if *self.peek() == Tok::If {
                        vec![self.stmt()?] // `else if` sugar
                    } else {
                        self.block()?
                    }
                } else {
                    Vec::new()
                };
                StmtKind::If(c, then, els)
            }
            Tok::While => {
                self.bump();
                let c = self.paren_expr()?;
                let body = self.block()?;
                StmtKind::While(c, body)
            }
            t => return self.err(format!("expected a statement, found {t}")),
        };
        Ok(Stmt { id, line, kind })
    }

    fn rhs(&mut self) -> PResult<Rhs> {
        match self.peek() {
            Tok::Recv => {
                self.bump();
                self.expect(Tok::LParen)?;
                self.expect(Tok::RParen)?;
                Ok(Rhs::Recv)
            }
            Tok::Alloc => {
                self.bump();
                self.expect(Tok::LParen)?;
                let n = match self.peek().clone() {
                    Tok::Int(n) if n <= MAX_ALLOC => n,
                    Tok::Int(n) => return self.err(format!("alloc size {n} exceeds the maximum of {MAX_ALLOC}")),
                    t => return self.err(format!("alloc expects an integer literal size, found {t}")),
                };
                self.bump();
                self.expect(Tok::RParen)?;
                Ok(Rhs::Alloc(n))
            }
            _ => Ok(Rhs::Expr(self.expr()?)),
        }
    }

    fn expr(&mut self) -> PResult<Expr> {
        let mut l = self.sum()?;
        loop {
            let op = match self.peek() {
                Tok::EqEq => BinOp::Eq,
                Tok::NotEq => BinOp::Ne,
                Tok::Lt => BinOp::Lt,
                Tok::Le => BinOp::Le,
                Tok::Gt => BinOp::Gt,
                Tok::Ge => BinOp::Ge,
                _ => return Ok(l),
            };
            self.bump();
            let r = self.sum()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
    }

    fn sum(&mut self) -> PResult<Expr> {
        let mut l = self.term()?;
        loop {
            let op = match self.peek() {
                Tok::Plus => BinOp::Add,
                Tok::Minus => BinOp::Sub,
                _ => return Ok(l),
            };
            self.bump();
            let r = self.term()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
    }

    fn term(&mut self) -> PResult<Expr> {
        let mut l = self.unary()?;
        loop {
            let op = match self.peek() {
                Tok::Star => BinOp::Mul,
                Tok::Slash => BinOp::Div,
                Tok::Percent => BinOp::Mod,
                _ => return Ok(l),
            };
            self.bump();
            let r = self.unary()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
    }

    fn unary(&mut self) -> PResult<Expr> {
        if *self.peek() == Tok::Minus {
            self.bump();
            let e = self.unary()?;
            return Ok(Expr::Bin(BinOp::Sub, Box::new(Expr::Int(0)), Box::new(e)));
        }
        self.atom()
    }

    fn atom(&mut self) -> PResult<Expr> {
        match self.peek().clone() {
            Tok::Int(n) => {
                self.bump();
                Ok(Expr::Int(n))
            }
            Tok::Ident(x) => {
                self.bump();
                Ok(Expr::Var(x))
            }
            Tok::HasPacket => {
                self.bump();
                self.expect(Tok::LParen)?;
                self.expect(Tok::RParen)?;
                Ok(Expr::HasPacket)
            }
            Tok::Read => {
                self.bump();
                self.expect(Tok::LParen)?;
                let p = self.ident()?;
                self.expect(Tok::Comma)?;
                let i = self.expr()?;
                self.expect(Tok::RParen)?;
                Ok(Expr::Read(p, Box::new(i)))
            }
            Tok::Len => {
                self.bump();
                self.expect(Tok::LParen)?;
                let p = self.ident()?;
                self.expect(Tok::RParen)?;
                Ok(Expr::Len(p))
            }
            Tok::LParen => self.paren_expr(),
            Tok::Recv | Tok::Alloc => {
                self.err(format!("{} can only appear directly on the right-hand side of an assignment", self.peek()))
            }
            t => self.err(format!("expected an expression, found {t}")),
        }
    }
}
