//! Optional embedded runtime payload (`--features embedded-bundle`).
//! Extracts `byproc-engine.exe`, `WinDivert.dll`, and `WinDivert64.sys` into
//! a temporary directory for one-shot elevated installation into
//! `%ProgramFiles%\Byproc`. After installation completes, the temp folder
//! (and even the user's downloaded `Byproc.exe`) can be deleted safely.

use std::path::PathBuf;

#[cfg(feature = "embedded-bundle")]
const ENGINE_BYTES: &[u8] = include_bytes!(env!("BYPROC_EMBED_ENGINE"));
#[cfg(feature = "embedded-bundle")]
const WD_DLL_BYTES: &[u8] = include_bytes!(env!("BYPROC_EMBED_WD_DLL"));
#[cfg(feature = "embedded-bundle")]
const WD_SYS_BYTES: &[u8] = include_bytes!(env!("BYPROC_EMBED_WD_SYS"));

pub const IS_STANDALONE: bool = cfg!(feature = "embedded-bundle");

/// RAII temp folder holding extracted installer payloads; removed on drop.
#[derive(Debug)]
pub struct ExtractedBundle {
    dir: PathBuf,
    pub engine_exe: PathBuf,
}

impl Drop for ExtractedBundle {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Extract embedded runtime binaries into a unique temp directory.
#[cfg(feature = "embedded-bundle")]
pub fn extract_to_temp() -> Result<ExtractedBundle, String> {
    let dir = std::env::temp_dir().join(format!("byproc-setup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("geçici kurulum klasörü oluşturulamadı: {e}"))?;

    let engine_exe = dir.join("byproc-engine.exe");
    for (name, bytes) in [
        ("byproc-engine.exe", ENGINE_BYTES),
        ("WinDivert.dll", WD_DLL_BYTES),
        ("WinDivert64.sys", WD_SYS_BYTES),
    ] {
        let path = dir.join(name);
        if let Err(e) = std::fs::write(&path, bytes) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("{name} çıkarılamadı: {e}"));
        }
    }
    Ok(ExtractedBundle { dir, engine_exe })
}

#[cfg(not(feature = "embedded-bundle"))]
pub fn extract_to_temp() -> Result<ExtractedBundle, String> {
    Err("Bu derleme gömülü paket içermiyor.".to_string())
}
