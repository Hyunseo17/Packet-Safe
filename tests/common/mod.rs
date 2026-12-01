#![allow(dead_code)]

use packetsafe::analyzer::{self, Finding};
use packetsafe::ast::Program;
use packetsafe::diag::ErrorClass;

pub fn example(name: &str) -> String {
    let path = format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

pub fn load(src: &str) -> Program {
    packetsafe::load(src).unwrap_or_else(|e| panic!("program should load: {e}\n{src}"))
}

/// (class, variable, line, definite) for every finding.
pub fn findings(src: &str) -> Vec<(ErrorClass, String, usize, bool)> {
    summarize(&analyzer::analyze(&load(src)).findings)
}

pub fn summarize(fs: &[Finding]) -> Vec<(ErrorClass, String, usize, bool)> {
    fs.iter().map(|f| (f.class, f.var.clone(), f.line, f.definite)).collect()
}

pub fn f(class: ErrorClass, var: &str, line: usize, definite: bool) -> (ErrorClass, String, usize, bool) {
    (class, var.to_string(), line, definite)
}

pub fn all_examples() -> Vec<String> {
    let dir = format!("{}/examples", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".ps"))
        .collect();
    names.sort();
    names
}
