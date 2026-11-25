use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use anyhow::{bail, Context, Result};

fn ip_bin() -> &'static str {
    static BIN: OnceLock<&'static str> = OnceLock::new();
    BIN.get_or_init(|| {
        for candidate in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"] {
            if Path::new(candidate).is_file() {
                return candidate;
            }
        }
        "ip"
    })
}

pub fn ip(args: &[&str]) -> Result<()> {
    let output = Command::new(ip_bin())
        .args(args)
        .output()
        .context("run ip")?;
    if output.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&output.stderr);
    bail!("ip {} failed: {}", args.join(" "), err.trim());
}

pub fn ip_out(args: &[&str]) -> Result<String> {
    let output = Command::new(ip_bin())
        .args(args)
        .output()
        .context("run ip")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("ip {} failed: {}", args.join(" "), err.trim());
    }
    Ok(String::from_utf8(output.stdout).context("ip utf8")?)
}
