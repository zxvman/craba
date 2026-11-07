use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let obj = out_dir.join("craba.bpf.o");
    let release = String::from_utf8(
        Command::new("uname")
            .arg("-r")
            .output()
            .expect("uname -r")
            .stdout,
    )
    .expect("uname utf8");
    let headers = format!(
        "/usr/src/linux-headers-{}/tools/bpf/resolve_btfids/libbpf/include",
        release.trim()
    );
    if !PathBuf::from(&headers).is_dir() {
        panic!("libbpf headers not found at {headers}");
    }

    let status = Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-fno-addrsig",
            "-Wextra",
            "-target",
            "bpf",
            "-D__TARGET_ARCH_x86",
            "-I",
            &headers,
            "-I",
            "/usr/include/x86_64-linux-gnu",
            "-c",
            "bpf/craba.bpf.c",
            "-o",
        ])
        .arg(&obj)
        .status()
        .expect("run clang");
    if !status.success() {
        panic!("clang failed to build bpf/craba.bpf.c");
    }
    println!("cargo:rerun-if-changed=bpf/craba.bpf.c");
    println!("cargo:rerun-if-changed=build.rs");
}
