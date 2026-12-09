use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=fixtures/loop.c");
    println!("cargo:rerun-if-changed=plugins/logplugin.rs");
    println!("cargo:rerun-if-changed=plugins/evilplugin.rs");

    let status = Command::new("gcc")
        .args([
            "-O0",
            "-g",
            "-fno-omit-frame-pointer",
            "-pthread",
            "fixtures/loop.c",
            "-o",
        ])
        .arg(out.join("loop"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/loop.c");
    }

    for (src, dest) in [
        ("plugins/logplugin.rs", "logplugin.so"),
        ("plugins/evilplugin.rs", "evilplugin.so"),
    ] {
        let status = Command::new("rustc")
            .args(["--crate-type", "cdylib", "--edition", "2021", "-O", src, "-o"])
            .arg(out.join(dest))
            .status()
            .expect("rustc");
        if !status.success() {
            panic!("rustc failed to build {src}");
        }
    }
}
