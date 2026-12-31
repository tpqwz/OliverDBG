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
    println!("cargo:rerun-if-changed=fixtures/importlib.c");
    println!("cargo:rerun-if-changed=fixtures/crash.c");
    println!("cargo:rerun-if-changed=fixtures/cxx.cpp");
    println!("cargo:rerun-if-changed=fixtures/buildid.c");
    println!("cargo:rerun-if-changed=fixtures/largesym.c");
    println!("cargo:rerun-if-changed=fixtures/sigcopy.c");
    println!("cargo:rerun-if-changed=fixtures/gotcall.c");
    println!("cargo:rerun-if-changed=fixtures/napreg.c");
    println!("cargo:rerun-if-changed=fixtures/heapblocks.c");
    println!("cargo:rerun-if-changed=fixtures/srcbrowse.c");
    println!("cargo:rerun-if-changed=fixtures/srcpeer.c");
    println!("cargo:rerun-if-changed=fixtures/libscan.c");
    println!("cargo:rerun-if-changed=fixtures/libscanfn.c");
    println!("cargo:rerun-if-changed=fixtures/ctorhost.c");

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

    let ctorhost = out.join("ctorhost");
    let status = Command::new("gcc")
        .args([
            "-O0",
            "-g",
            "-fno-omit-frame-pointer",
            "fixtures/ctorhost.c",
            "-ldl",
            "-o",
        ])
        .arg(&ctorhost)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/ctorhost.c");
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

    let sigcopy = out.join("sigcopy");
    let status = Command::new("gcc")
        .args([
            "-nostdlib",
            "-static",
            "-fcf-protection=none",
            "-fno-asynchronous-unwind-tables",
            "fixtures/sigcopy.c",
            "-o",
        ])
        .arg(&sigcopy)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/sigcopy.c");
    }
    let status = Command::new("strip")
        .args(["--strip-all"])
        .arg(&sigcopy)
        .status()
        .expect("strip");
    if !status.success() {
        panic!("strip failed for fixtures/sigcopy.c");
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
        .args(["-shared", "-fPIC", "-O0", "-g", "fixtures/importlib.c", "-o"])
        .arg(out.join("importlib.so"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/importlib.c");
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

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/largesym.c", "-o"])
        .arg(out.join("largesym"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/largesym.c");
    }

    let buildid = out.join("buildid");
    let buildid_debug = out.join("buildid.debug");
    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/buildid.c", "-o"])
        .arg(&buildid)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/buildid.c");
    }
    let status = Command::new("objcopy")
        .arg("--only-keep-debug")
        .arg(&buildid)
        .arg(&buildid_debug)
        .status()
        .expect("objcopy");
    if !status.success() {
        panic!("objcopy --only-keep-debug failed");
    }
    let status = Command::new("strip")
        .args(["--strip-unneeded"])
        .arg(&buildid)
        .status()
        .expect("strip");
    if !status.success() {
        panic!("strip failed");
    }
    let id = gnu_build_id_hex(&buildid);
    if id.len() < 4 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        panic!("buildid fixture has a short GNU build-id: {id}");
    }
    let dest_dir = out.join(".build-id").join(&id[..2]);
    std::fs::create_dir_all(&dest_dir).expect("build-id dir");
    std::fs::copy(&buildid_debug, dest_dir.join(format!("{}.debug", &id[2..])))
        .expect("place build-id debug file");
    std::fs::remove_file(&buildid_debug).expect("remove beside-binary debug file");

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-plt", "-fno-omit-frame-pointer", "fixtures/gotcall.c", "-o"])
        .arg(out.join("gotcall"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/gotcall.c");
    }

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-fno-omit-frame-pointer", "fixtures/napreg.c", "-o"])
        .arg(out.join("napreg"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/napreg.c");
    }

    let status = Command::new("gcc")
        .args(["-O0", "-g", "-pthread", "-fno-omit-frame-pointer", "fixtures/heapblocks.c", "-o"])
        .arg(out.join("heapblocks"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/heapblocks.c");
    }

    let status = Command::new("gcc")
        .args([
            "-O0",
            "-g",
            "-fno-omit-frame-pointer",
            "fixtures/srcbrowse.c",
            "fixtures/srcpeer.c",
            "-o",
        ])
        .arg(out.join("srcbrowse"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/srcbrowse.c");
    }

    let libscan_obj = out.join("libscanfn.o");
    let status = Command::new("gcc")
        .args([
            "-O0",
            "-fno-inline",
            "-fno-omit-frame-pointer",
            "-c",
            "fixtures/libscanfn.c",
            "-o",
        ])
        .arg(&libscan_obj)
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/libscanfn.c");
    }
    let libscan_archive = out.join("libscanfn.a");
    let status = Command::new("ar")
        .args(["rcs"])
        .arg(&libscan_archive)
        .arg(&libscan_obj)
        .status()
        .expect("ar");
    if !status.success() {
        panic!("ar failed to build libscanfn.a");
    }
    let status = Command::new("gcc")
        .args([
            "-O0",
            "-fno-inline",
            "-fno-omit-frame-pointer",
            "-s",
            "fixtures/libscan.c",
        ])
        .arg(&libscan_obj)
        .arg("-o")
        .arg(out.join("libscan"))
        .status()
        .expect("gcc");
    if !status.success() {
        panic!("gcc failed to build fixtures/libscan.c");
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

fn gnu_build_id_hex(path: &std::path::Path) -> String {
    let output = Command::new("readelf")
        .args(["-n"])
        .arg(path)
        .output()
        .expect("readelf");
    if !output.status.success() {
        panic!("readelf failed for {}", path.display());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let line = line.trim();
        if let Some(id) = line.strip_prefix("Build ID:") {
            return id.trim().to_ascii_lowercase();
        }
    }
    panic!("no GNU build-id in {}", path.display());
}
