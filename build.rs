use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=fixtures/loop.c");
    println!("cargo:rerun-if-changed=fixtures/after.c");
    println!("cargo:rerun-if-changed=fixtures/ctor.c");
    println!("cargo:rerun-if-changed=fixtures/note.c");
    println!("cargo:rerun-if-changed=fixtures/threads.c");
    println!("cargo:rerun-if-changed=fixtures/cloneguard.c");
    println!("cargo:rerun-if-changed=fixtures/stripped.c");
    println!("cargo:rerun-if-changed=fixtures/xrefstr.c");
    println!("cargo:rerun-if-changed=fixtures/wide.c");
    println!("cargo:rerun-if-changed=fixtures/sighand.c");
    println!("cargo:rerun-if-changed=fixtures/loadlib.c");
    println!("cargo:rerun-if-changed=fixtures/exportlib.c");
    println!("cargo:rerun-if-changed=fixtures/crash.c");
    println!("cargo:rerun-if-changed=fixtures/cxx.cpp");

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-pthread", "fixtures/threads.c", "-o"])
        .arg(out.join("threads"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/threads.c");
    }

    let status = Command::new("gcc")
        .args(["-shared", "-fPIC", "-O2", "fixtures/cloneguard.c", "-ldl", "-o"])
        .arg(out.join("cloneguard.so"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/cloneguard.c");
    }
    println!("cargo:rerun-if-changed=plugins/logplugin.rs");
    println!("cargo:rerun-if-changed=plugins/evilplugin.rs");

    let ctor = out.join("ctor.so");
    let status = Command::new("gcc")
        .args([
            "-shared",
            "-fPIC",
            "-O0",
            "-g",
            "-fno-stack-protector",
            "-nostartfiles",
            "fixtures/ctor.c",
            "-o",
        ])
        .arg(&ctor)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/ctor.c");
    }

    let after = out.join("after");
    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/after.c", "-o"])
        .arg(&after)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/after.c");
    }

    let status = Command::new("gcc")
        .args([
            "-O0",
            "-g",
            "-fno-omit-frame-pointer",
            "-pthread",
            "-ldl",
            &format!("-DCTOR_SO=\"{}\"", ctor.display()),
            &format!("-DAFTER_PATH=\"{}\"", after.display()),
            "fixtures/loop.c",
            "-o",
        ])
        .arg(out.join("loop"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/loop.c");
    }

    let note = out.join("note");
    let debug = out.join("note.debug");
    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/note.c", "-o"])
        .arg(&note)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/note.c");
    }
    let status = Command::new("objcopy")
        .arg("--only-keep-debug")
        .arg(&note)
        .arg(&debug)
        .status()
        .expect("objcopy");
    if !status.success() {
        panic!("objcopy --only-keep-debug failed");
    }
    let status = Command::new("strip")
        .args(["--strip-unneeded"])
        .arg(&note)
        .status()
        .expect("strip");
    if !status.success() {
        panic!("strip failed");
    }
    let status = Command::new("objcopy")
        .arg(format!("--add-gnu-debuglink={}", debug.display()))
        .arg(&note)
        .status()
        .expect("objcopy");
    if !status.success() {
        panic!("objcopy --add-gnu-debuglink failed");
    }

    let stripped = out.join("stripped");
    let status = Command::new("gcc")
        .args(["-O0", "-fno-omit-frame-pointer", "fixtures/stripped.c", "-o"])
        .arg(&stripped)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/stripped.c");
    }
    let status = Command::new("strip")
        .args(["--strip-all"])
        .arg(&stripped)
        .status()
        .expect("strip");
    if !status.success() {
        panic!("strip failed");
    }

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/xrefstr.c", "-o"])
        .arg(out.join("xrefstr"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/xrefstr.c");
    }

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/wide.c", "-o"])
        .arg(out.join("wide"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/wide.c");
    }

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/sighand.c", "-o"])
        .arg(out.join("sighand"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/sighand.c");
    }

    let loadlib = out.join("loadlib");
    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/loadlib.c", "-ldl", "-o"])
        .arg(&loadlib)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/loadlib.c");
    }
    println!("cargo:rustc-env=OLIVERDBG_LOADLIB={}", loadlib.display());

    let status = Command::new("gcc")
        .args(["-shared", "-fPIC", "-O0", "-g", "fixtures/exportlib.c", "-o"])
        .arg(out.join("exportlib.so"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/exportlib.c");
    }

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/crash.c", "-o"])
        .arg(out.join("crash"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/crash.c");
    }

    let status = Command::new("g++")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/cxx.cpp", "-o"])
        .arg(out.join("cxx"))
        .status()
        .expect("g++");
    if !status.success() {
        panic!("g++ failed to build fixtures/cxx.cpp");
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
