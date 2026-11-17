use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let obj = out_dir.join("craba.bpf.o");
    let arch = bpf_arch();
    let includes = find_includes();
    if includes.is_empty() {
        panic!("no bpf/bpf_helpers.h found; install linux-headers or libbpf-dev");
    }

    let mut cmd = Command::new("clang");
    cmd.args([
        "-O2",
        "-g",
        "-Wall",
        "-fno-addrsig",
        "-Wextra",
        "-target",
        "bpf",
        &format!("-D__TARGET_ARCH_{arch}"),
        "-c",
        "bpf/craba.bpf.c",
        "-o",
    ]);
    cmd.arg(&obj);
    for dir in &includes {
        cmd.arg("-I").arg(dir);
    }
    let status = cmd.status().expect("run clang");
    if !status.success() {
        panic!("clang failed to build bpf/craba.bpf.c");
    }
    println!("cargo:rerun-if-changed=bpf/craba.bpf.c");
    println!("cargo:rerun-if-changed=build.rs");
}

fn bpf_arch() -> &'static str {
    match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default().as_str() {
        "x86_64" | "x86" => "x86",
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv",
        "loongarch64" => "loongarch",
        other => panic!("unsupported TARGET_ARCH for BPF: {other}"),
    }
}

fn uname_r() -> String {
    String::from_utf8(
        Command::new("uname")
            .arg("-r")
            .output()
            .map(|o| o.stdout)
            .unwrap_or_default(),
    )
    .unwrap_or_default()
    .trim()
    .to_string()
}

fn gcc_multiarch() -> Option<String> {
    let out = Command::new("gcc")
        .arg("-print-multiarch")
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn find_includes() -> Vec<String> {
    let mut out = Vec::new();
    let release = uname_r();
    let mut candidates = vec![
        format!("/usr/src/linux-headers-{release}/tools/bpf/resolve_btfids/libbpf/include"),
        "/usr/include".into(),
        "/usr/local/include".into(),
    ];
    let triples = [
        "x86_64-linux-gnu".into(),
        "aarch64-linux-gnu".into(),
        "riscv64-linux-gnu".into(),
        gcc_multiarch().unwrap_or_default(),
    ];
    for triple in triples {
        if !triple.is_empty() {
            candidates.push(format!("/usr/include/{triple}"));
        }
    }
    let mut have_helpers = false;
    for dir in candidates {
        if dir.is_empty() || out.iter().any(|x| x == &dir) {
            continue;
        }
        if !Path::new(&dir).is_dir() {
            continue;
        }
        if Path::new(&dir).join("bpf/bpf_helpers.h").is_file() {
            have_helpers = true;
        }
        out.push(dir);
    }
    if !have_helpers {
        return Vec::new();
    }
    out
}
