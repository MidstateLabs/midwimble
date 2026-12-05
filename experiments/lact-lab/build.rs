//! Build script for the isolated LACT+ demonstrator.
//!
//! Exists to compile the pinned LACTv2 C reference and the bounds shim into one
//! private static archive that only this crate links. Nothing here is exported
//! to, or reachable from, the root `midwimble` workspace.
//!
//! # Preconditions
//! - `vendor/LACTv2` matches the commit recorded in `PROVENANCE.md`.
//! - A C compiler (`cc`) and `ar` are on `PATH`; OpenSSL, SQLite3 and libm are
//!   available as link-time libraries on the host.
//!
//! # Postconditions
//! - `OUT_DIR/liblactlab.a` exists and every object compiled without error.
//! - On any compiler failure the script panics, failing the build loudly rather
//!   than linking a partially built archive.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Reference C sources, relative to `vendor/LACTv2`.
const VENDOR_SOURCES: &[&str] = &[
    "src/lactx_coin.c",
    "src/lactx_db.c",
    "src/lactx_header.c",
    "src/lactx_pack.c",
    "src/lactx_store.c",
    "src/lattice256/fips202.c",
    "src/lattice256/ntt.c",
    "src/lattice256/poly.c",
    "src/lattice256/polyvec.c",
    "src/lattice256/random.c",
    "src/lattice256/shake.c",
    "src/lattice256/uniform.c",
];

/// C flags for the reference on gcc 14 / ARM64.
///
/// No warning is suppressed: the one genuine defect (an undeclared
/// `poly_uniform` in `poly.h`) is fixed in the vendored header instead, and the
/// shim casts its mask parameter to the exact pointer type the reference
/// declares. If a future upstream commit reintroduces an implicit declaration,
/// the build fails loudly rather than hiding it.
const CFLAGS: &[&str] = &["-std=gnu17", "-O2", "-fPIC"];

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("failed to spawn build tool");
    assert!(status.success(), "build tool failed: {:?}", cmd);
}

fn main() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR unset"));
    let vendor = Path::new("vendor/LACTv2");

    println!("cargo:rerun-if-changed=csrc/shim.c");
    println!("cargo:rerun-if-changed=csrc/shim.h");
    println!("cargo:rerun-if-changed=csrc/trace.c");
    println!("cargo:rerun-if-changed=vendor/LACTv2/src");
    println!("cargo:rerun-if-changed=vendor/LACTv2/include");

    let includes = [
        "-Ivendor/LACTv2/include",
        "-Ivendor/LACTv2/src",
        "-Ivendor/LACTv2/src/lattice256",
        "-Icsrc",
    ];

    let mut objects = Vec::new();

    let mut sources: Vec<PathBuf> = VENDOR_SOURCES.iter().map(|s| vendor.join(s)).collect();
    sources.push(PathBuf::from("csrc/shim.c"));
    sources.push(PathBuf::from("csrc/trace.c"));

    for src in &sources {
        let stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("source without a file stem");
        let obj = out_dir.join(format!("{stem}.o"));
        let mut cmd = Command::new("cc");
        cmd.args(CFLAGS);
        for inc in &includes {
            cmd.arg(inc);
        }
        cmd.arg("-c").arg(src).arg("-o").arg(&obj);
        run(&mut cmd);
        objects.push(obj);
    }

    let archive = out_dir.join("liblactlab.a");
    let mut ar = Command::new("ar");
    ar.arg("rcs").arg(&archive);
    for obj in &objects {
        ar.arg(obj);
    }
    run(&mut ar);

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=lactlab");
    println!("cargo:rustc-link-lib=dylib=ssl");
    println!("cargo:rustc-link-lib=dylib=crypto");
    println!("cargo:rustc-link-lib=dylib=sqlite3");
    println!("cargo:rustc-link-lib=dylib=m");
}
