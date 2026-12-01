//! PacketSafe: a toy packet-processing language, an interpreter that runs
//! programs on input packet traces, and a static analyzer that reports
//! buffer-ownership errors (uninitialized use, use-after-release, double
//! release, and packet leaks) for *all* possible traces.
//!
//! Pipeline: `lexer` -> `parser` (AST) -> `kinds` (integer/packet check),
//! then either `interp` (concrete run) or `analyzer` (CFG + worklist
//! fixed point). `check` compares the two on randomly generated traces.

pub mod analyzer;
pub mod ast;
pub mod check;
pub mod diag;
pub mod interp;
pub mod kinds;
pub mod lexer;
pub mod parser;
pub mod trace;

/// Lex, parse, and kind-check a PacketSafe source file.
pub fn load(src: &str) -> Result<ast::Program, diag::LoadError> {
    let toks = lexer::lex(src)?;
    let mut prog = parser::parse(toks)?;
    kinds::check(&mut prog)?;
    Ok(prog)
}
