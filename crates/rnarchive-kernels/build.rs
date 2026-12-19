// SPDX-License-Identifier: GPL-3.0-or-later

//! Build integration for the x86-64 NASM CRC kernels.
//!
//! The Rust reference implementation stays in `src/crc32.rs`. On x86-64 we
//! assemble `src/crc32.asm` and `src/crc64.asm` with NASM, archive the objects with the platform
//! archiver, and link it into this crate. Non-x86 targets do not set
//! `rnarchive_nasm`; their `crc32::Crc32` keeps using the Rust reference path.
//!
//! NASM is intentionally required only on x86-64 targets. The executable is
//! looked up through the `NASM` environment variable first, then through PATH,
//! so CI and local developers can pin it without modifying the source.

use std::env;
use std::path::PathBuf;
use std::process::Command;

/// Runs a command, turning a missing executable or non-zero status into a
/// build-script panic that names the failing command. Build-script failures
/// otherwise surface as a generic Cargo error and are harder to diagnose.
fn run(mut command: Command, what: &str) {
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("failed to start {what}: {error}"));
    assert!(
        status.success(),
        "{what} failed with status {status}; install NASM 3.02 or set NASM to its path"
    );
}

fn main() {
    println!("cargo:rerun-if-changed=src/crc32.asm");
    println!("cargo:rerun-if-changed=src/crc32_tables.inc");
    println!("cargo:rerun-if-changed=src/crc64.asm");
    println!("cargo:rerun-if-changed=src/crc64_tables.inc");
    println!("cargo:rerun-if-env-changed=NASM");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("target arch");
    if target_arch != "x86_64" {
        // Leave `rnarchive_nasm` unset: crc32.rs then uses the safe Rust
        // reference implementation. The current release targets are x86_64,
        // but keeping this path explicit makes future targets fail safe rather
        // than accidentally building x86 assembly.
        return;
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("target os");
    let target_env = env::var("CARGO_CFG_TARGET_ENV").expect("target env");
    let format = match (target_os.as_str(), target_env.as_str()) {
        ("windows", "msvc") => "win64",
        ("linux", _) => "elf64",
        // Only the supported target families are handled. If a new target is
        // added later, choose and validate its NASM output format explicitly.
        (os, environment) => panic!("unsupported NASM target: {os}/{environment}"),
    };

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let nasm_include = manifest_dir.join("src");
    let nasm = env::var_os("NASM").unwrap_or_else(|| "nasm".into());
    let extension = if target_env == "msvc" { "obj" } else { "o" };
    let mut objects = Vec::new();
    for stem in ["crc32", "crc64"] {
        let object = out_dir.join(format!("{stem}-asm.{extension}"));
        let source = manifest_dir.join("src").join(format!("{stem}.asm"));
        let mut assemble = Command::new(&nasm);
        assemble
            .arg("-f")
            .arg(format)
            .arg("-I")
            .arg(&nasm_include)
            .arg("-o")
            .arg(&object)
            .arg(&source);
        run(assemble, "NASM assembly");
        objects.push(object);
    }

    // Reuse cc's archiver discovery: ar on Unix, lib.exe on MSVC. This keeps
    // the build independent of a developer's shell PATH and respects the
    // same AR/ARFLAGS conventions as other native dependencies.
    let library = out_dir.join(if target_env == "msvc" {
        "rnarchive_crc32_asm.lib"
    } else {
        "librnarchive_crc32_asm.a"
    });
    let mut archiver = cc::Build::new().get_archiver();
    if target_env == "msvc" {
        archiver.arg(format!("/OUT:{}", library.display()));
    } else {
        archiver.arg("crs").arg(&library);
    }
    for object in &objects {
        archiver.arg(object);
    }
    run(archiver, "static archive creation");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=rnarchive_crc32_asm");
    println!("cargo:rustc-cfg=rnarchive_nasm");
    println!("cargo:rustc-check-cfg=cfg(rnarchive_nasm)");
}
