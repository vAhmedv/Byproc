//! Build script for `Byproc.exe`.
//!
//! 1. Always embeds `assets/byproc.ico` as Win32 icon resource ID `1` on Windows
//!    so Desktop, File Explorer, Taskbar, Alt+Tab, titlebar, and header badge
//!    share the exact chosen broken-chain logo.
//! 2. When `--features embedded-bundle` is enabled, points `bundle.rs` at the
//!    git-ignored release engine and SHA256-pinned `WinDivert` binaries.

use std::path::{Path, PathBuf};
use std::process::Command;

const ICON_RESOURCE_ID: u16 = 1;

fn find_windows_sdk_rc() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where.exe").arg("rc.exe").output() {
        if output.status.success() {
            if let Some(first) = String::from_utf8_lossy(&output.stdout).lines().next() {
                let p = PathBuf::from(first.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = std::fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        for arch in ["x64", "arm64", "x86"] {
            let candidate = ver.join(arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn embed_app_icon(manifest_dir: &Path) {
    if std::env::var("CARGO_CFG_TARGET_OS").ok().as_deref() != Some("windows") {
        return;
    }
    let ico_src = manifest_dir.join("assets").join("byproc.ico");
    println!("cargo:rerun-if-changed={}", ico_src.display());
    if !ico_src.is_file() {
        println!(
            "cargo:warning=icon asset missing at {}; skipping EXE icon embedding",
            ico_src.display()
        );
        return;
    }
    let Ok(out_dir_str) = std::env::var("OUT_DIR") else {
        return;
    };
    let out_dir = PathBuf::from(out_dir_str);
    // Copy the .ico into OUT_DIR and run rc.exe from OUT_DIR with relative
    // filenames so spaces in the workspace path never confuse rc.exe quoting.
    let ico_dst = out_dir.join("byproc.ico");
    if let Err(e) = std::fs::copy(&ico_src, &ico_dst) {
        println!("cargo:warning=failed to stage byproc.ico: {e}");
        return;
    }
    let rc_path = out_dir.join("byproc.rc");
    let rc_content = format!("{ICON_RESOURCE_ID} ICON \"byproc.ico\"\r\n");
    if let Err(e) = std::fs::write(&rc_path, rc_content) {
        println!("cargo:warning=failed to write byproc.rc: {e}");
        return;
    }

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let Some(rc_exe) = find_windows_sdk_rc() else {
            println!("cargo:warning=Windows SDK rc.exe not found; skipping EXE icon embedding");
            return;
        };
        let status = Command::new(&rc_exe)
            .current_dir(&out_dir)
            .args(["/nologo", "/fo", "byproc.res", "byproc.rc"])
            .status();
        match status {
            Ok(s) if s.success() => {
                let res_path = out_dir.join("byproc.res");
                println!("cargo:rustc-link-arg-bin=Byproc={}", res_path.display());
            }
            Ok(s) => println!("cargo:warning=rc.exe failed with status {s}"),
            Err(e) => println!("cargo:warning=failed to run rc.exe: {e}"),
        }
    } else if target_env == "gnu" {
        let status = Command::new("windres")
            .current_dir(&out_dir)
            .args(["-i", "byproc.rc", "-O", "coff", "-o", "byproc_res.o"])
            .status();
        match status {
            Ok(s) if s.success() => {
                let obj_path = out_dir.join("byproc_res.o");
                println!("cargo:rustc-link-arg-bin=Byproc={}", obj_path.display());
            }
            Ok(s) => println!("cargo:warning=windres failed with status {s}"),
            Err(e) => println!("cargo:warning=windres not available: {e}"),
        }
    }
}

fn main() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()));
    embed_app_icon(&manifest_dir);

    if std::env::var_os("CARGO_FEATURE_EMBEDDED_BUNDLE").is_none() {
        return;
    }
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
