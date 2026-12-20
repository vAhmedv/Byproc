//! Optional build script for `--features embedded-bundle`.
//! Points `bundle.rs` at the git-ignored release engine and SHA256-pinned
//! `WinDivert` binaries so `Byproc.exe` ships as a single self-contained file.

use std::path::PathBuf;

fn main() {
    if std::env::var_os("CARGO_FEATURE_EMBEDDED_BUNDLE").is_none() {
        return;
    }
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()));
    let workspace_root = manifest_dir
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| manifest_dir.clone());

    let engine = workspace_root
        .join("target")
        .join("release")
        .join("byproc-engine.exe");
    let wd_dll = workspace_root
        .join("vendor")
        .join("windivert")
        .join("WinDivert.dll");
    let wd_sys = workspace_root
        .join("vendor")
        .join("windivert")
        .join("WinDivert64.sys");

    for (env_key, path, hint) in [
        (
            "BYPROC_EMBED_ENGINE",
            &engine,
            "run `cargo build --release -p byproc-engine` first",
        ),
        (
            "BYPROC_EMBED_WD_DLL",
            &wd_dll,
            "run `scripts/fetch-windivert.ps1` first",
        ),
        (
            "BYPROC_EMBED_WD_SYS",
            &wd_sys,
            "run `scripts/fetch-windivert.ps1` first",
        ),
    ] {
        assert!(
            path.exists(),
            "embedded-bundle missing {}: {hint}",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env={env_key}={}", path.display());
    }
}
