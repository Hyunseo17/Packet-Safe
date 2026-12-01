use std::fs;
use std::process::ExitCode;

use packetsafe::{analyzer, check, interp, trace};

const USAGE: &str = "\
PacketSafe: a packet-processing language with a static ownership analyzer

usage:
  packetsafe run     <prog.ps> [--trace <packets.txt>] [--max-steps N]
  packetsafe analyze <prog.ps>
  packetsafe check   <prog.ps> [--runs N] [--seed S] [--max-steps N]

commands:
  run      interpret the program on an input trace (default: no packets)
  analyze  report possible/definite errors for every possible trace
  check    compare the analyzer against the interpreter on random traces

exit status: 0 = clean, 1 = runtime error / findings / check violations,
             2 = usage, syntax, or kind error";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match real_main(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}

struct Opts {
    file: String,
    trace: Option<String>,
    runs: usize,
    seed: u64,
    max_steps: usize,
}

fn parse_opts(rest: &[String]) -> Result<Opts, String> {
    let mut o = Opts { file: String::new(), trace: None, runs: 1000, seed: 1, max_steps: interp::DEFAULT_STEP_LIMIT };
    let mut file = None;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--trace" => o.trace = Some(value("--trace")?),
            "--runs" => o.runs = value("--runs")?.parse().map_err(|_| "--runs expects a number")?,
            "--seed" => o.seed = value("--seed")?.parse().map_err(|_| "--seed expects a number")?,
            "--max-steps" => o.max_steps = value("--max-steps")?.parse().map_err(|_| "--max-steps expects a number")?,
            s if s.starts_with('-') => return Err(format!("unknown option {s}\n\n{USAGE}")),
            s if file.is_none() => file = Some(s.to_string()),
            s => return Err(format!("unexpected argument {s}\n\n{USAGE}")),
        }
    }
    o.file = file.ok_or(format!("missing program file\n\n{USAGE}"))?;
    Ok(o)
}

fn real_main(args: &[String]) -> Result<ExitCode, String> {
    let Some((cmd, rest)) = args.split_first() else { return Err(USAGE.into()) };
    if cmd == "-h" || cmd == "--help" || cmd == "help" {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    if !matches!(cmd.as_str(), "run" | "analyze" | "check") {
        return Err(format!("unknown command '{cmd}'\n\n{USAGE}"));
    }
    let o = parse_opts(rest)?;
    let src = fs::read_to_string(&o.file).map_err(|e| format!("cannot read {}: {e}", o.file))?;
    let prog = match packetsafe::load(&src) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}: {e}", o.file);
            return Ok(ExitCode::from(2));
        }
    };

    match cmd.as_str() {
        "run" => {
            let packets = match &o.trace {
                Some(t) => trace::parse(&fs::read_to_string(t).map_err(|e| format!("cannot read {t}: {e}"))?)?,
                None => Vec::new(),
            };
            let r = interp::run(&prog, packets, o.max_steps);
            for ev in &r.events {
                println!("{ev}");
            }
            match r.error {
                Some(e) => {
                    eprintln!("{e}");
                    Ok(ExitCode::from(1))
                }
                None => Ok(ExitCode::SUCCESS),
            }
        }
        "analyze" => {
            let a = analyzer::analyze(&prog);
            for f in &a.findings {
                println!("{f}");
            }
            let definite = a.findings.iter().filter(|f| f.definite).count();
            if a.findings.is_empty() {
                println!("no findings");
                Ok(ExitCode::SUCCESS)
            } else {
                println!(
                    "{} finding(s): {definite} definite, {} possible",
                    a.findings.len(),
                    a.findings.len() - definite
                );
                Ok(ExitCode::from(1))
            }
        }
        _ => {
            let a = analyzer::analyze(&prog);
            let rep = check::cross_check(&prog, &a.findings, o.runs, o.seed, o.max_steps);
            println!("{} finding(s); {} random traces (seed {}), {} hit a runtime error", a.findings.len(), rep.runs, o.seed, rep.failing_runs);
            for (f, n) in a.findings.iter().zip(&rep.witnessed) {
                let tag = if *n > 0 { format!("triggered in {n} run(s)") } else { "never triggered (candidate false positive)".into() };
                println!("  {f}  -- {tag}");
            }
            for (class, n) in &rep.unchecked {
                println!("  not checked statically: {} in {n} run(s)", class.name());
            }
            println!("soundness violations: {}", rep.soundness_violations.len());
            for v in rep.soundness_violations.iter().take(5) {
                println!("  {} on trace {}", v.what, trace::format(&v.trace));
            }
            println!("definiteness violations: {}", rep.definiteness_violations.len());
            for v in rep.definiteness_violations.iter().take(5) {
                println!("  {} passed on trace {}", v.what, trace::format(&v.trace));
            }
            Ok(if rep.ok() { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
    }
}
