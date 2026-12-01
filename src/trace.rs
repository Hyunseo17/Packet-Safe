//! Input trace files: one packet per line, written as space-separated byte
//! values (0-255). Blank lines and `#` comments are ignored.
//!
//! ```text
//! # dst  src  payload...
//! 80     7    1 2 3
//! 22     9
//! ```

pub fn parse(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut packets = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut bytes = Vec::new();
        for word in line.split_whitespace() {
            let b = word
                .parse::<u8>()
                .map_err(|_| format!("trace line {}: '{word}' is not a byte value (0-255)", n + 1))?;
            bytes.push(b);
        }
        packets.push(bytes);
    }
    Ok(packets)
}

pub fn format(packets: &[Vec<u8>]) -> String {
    if packets.is_empty() {
        return "(empty trace)".into();
    }
    packets
        .iter()
        .map(|p| p.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(" | ")
}
