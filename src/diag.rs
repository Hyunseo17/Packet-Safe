//! Diagnostics shared by the front end, interpreter, and analyzer.

use std::fmt;

/// Classes of errors. The first five are checked by the static analyzer;
/// the rest are only detected at run time by the interpreter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ErrorClass {
    /// Reading an integer variable, or using a packet variable, that holds no value.
    Uninit,
    /// Reading, writing, or measuring a packet after it was sent or dropped.
    UseAfterRelease,
    /// Sending or dropping a packet that was already sent or dropped.
    DoubleRelease,
    /// Overwriting (or re-declaring) a variable that still owns a packet.
    LeakOverwrite,
    /// Reaching the end of the program while a variable still owns a packet.
    LeakExit,
    /// `read`/`write` index outside the packet (not checked statically).
    OutOfBounds,
    /// `recv()` with no packets left in the trace (not checked statically).
    EmptyTrace,
    /// Division or remainder by zero (not checked statically).
    DivByZero,
    /// The interpreter's step budget ran out (likely an infinite loop).
    StepLimit,
}

impl ErrorClass {
    /// Whether the static analyzer is responsible for this class of error.
    pub fn statically_checked(self) -> bool {
        matches!(
            self,
            ErrorClass::Uninit
                | ErrorClass::UseAfterRelease
                | ErrorClass::DoubleRelease
                | ErrorClass::LeakOverwrite
                | ErrorClass::LeakExit
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            ErrorClass::Uninit => "uninitialized use",
            ErrorClass::UseAfterRelease => "use-after-release",
            ErrorClass::DoubleRelease => "double release",
            ErrorClass::LeakOverwrite => "leak on overwrite",
            ErrorClass::LeakExit => "leak at exit",
            ErrorClass::OutOfBounds => "out-of-bounds access",
            ErrorClass::EmptyTrace => "recv on empty trace",
            ErrorClass::DivByZero => "division by zero",
            ErrorClass::StepLimit => "step limit exceeded",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadErrorKind {
    Syntax,
    Kind,
}

/// An error found before running or analyzing a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    pub kind: LoadErrorKind,
    pub line: usize,
    pub col: Option<usize>,
    pub msg: String,
}

impl LoadError {
    pub fn syntax(line: usize, col: usize, msg: impl Into<String>) -> Self {
        LoadError { kind: LoadErrorKind::Syntax, line, col: Some(col), msg: msg.into() }
    }
    pub fn kind(line: usize, msg: impl Into<String>) -> Self {
        LoadError { kind: LoadErrorKind::Kind, line, col: None, msg: msg.into() }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            LoadErrorKind::Syntax => "syntax error",
            LoadErrorKind::Kind => "kind error",
        };
        match self.col {
            Some(c) => write!(f, "{what} at line {}, column {c}: {}", self.line, self.msg),
            None => write!(f, "{what} at line {}: {}", self.line, self.msg),
        }
    }
}

impl std::error::Error for LoadError {}
