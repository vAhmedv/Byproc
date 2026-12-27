//! Isolated Win32 FFI helpers for `Byproc.exe`:
//! - Read-only SCM probes for `ByprocService` and `WinDivert` driver conflicts.
//! - Local binary discovery beside `Byproc.exe`.
//! - Single-instance mutex (RAII `Drop`).
//! - One-shot elevated `ShellExecuteExW("runas", byproc-engine.exe, ...)`.
//! - Native `.exe` file picker (`GetOpenFileNameW`).
//! - DPI awareness + wide-string conversion helpers.
//!
//! Every `unsafe` call in `crates/tray` lives here or in the Win32 window
//! message module; every OS handle is released by a `Drop` guard.

use crate::state::{DriverConflict, LocalFiles, ServiceStateInfo};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, ERROR_ALREADY_EXISTS, HANDLE, HWND,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetExitCodeProcess, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOW};

pub fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

/// Enable crisp Per-Monitor V2 DPI scaling before creating any window.
pub fn enable_dpi_awareness() {
    // SAFETY: process-wide startup call with a documented constant context.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// RAII wrapper for a Win32 `HANDLE`.
pub struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle owned exclusively by this guard.
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Try to claim the single-instance mutex. Returns `Ok(Some(guard))` if this
/// is the primary instance, `Ok(None)` if another `Byproc.exe` is already open.
pub fn acquire_single_instance(name: &str) -> Option<HandleGuard> {
    let wide = wide_nul(name);
    // SAFETY: wide is NUL-terminated; null security attributes select default DACL.
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: querying last Win32 error immediately after CreateMutexW.
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        // SAFETY: handle returned above; release before returning None.
        unsafe {
            CloseHandle(handle);
        }
        return None;
    }
    Some(HandleGuard(handle))
}

/// RAII wrapper for an SCM `SC_HANDLE`.
struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SCM handle owned exclusively by this guard.
            unsafe {
                CloseServiceHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn query_service_binary_path(service: SC_HANDLE) -> String {
    let mut needed: u32 = 0;
    // SAFETY: sizing query with null buffer and valid output size pointer.
    unsafe {
        let _ = QueryServiceConfigW(service, std::ptr::null_mut(), 0, &raw mut needed);
    }
    if needed == 0 || needed > 65536 {
        return String::new();
    }
    // Use u64 words so the buffer satisfies QUERY_SERVICE_CONFIGW alignment (8 bytes).
    let words = usize::try_from(needed).unwrap_or(0).div_ceil(8);
    let mut buf = vec![0u64; words];
    let byte_cap = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
    // SAFETY: buffer is 8-byte aligned and sized at least `needed` bytes.
    let ok = unsafe {
        QueryServiceConfigW(
            service,
            buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            byte_cap,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return String::new();
    }
    // SAFETY: successful QueryServiceConfigW populates an aligned header in `buf`.
    let cfg = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    if cfg.lpBinaryPathName.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 32768 {
        // SAFETY: advancing inside the NUL-terminated wide string owned by `buf`.
        let ptr = unsafe { cfg.lpBinaryPathName.add(len) };
        // SAFETY: `ptr` points to an initialized element of `buf`.
        let ch = unsafe { *ptr };
        if ch == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: scanned `len` initialized UTF-16 code units inside `buf`.
    let slice = unsafe { std::slice::from_raw_parts(cfg.lpBinaryPathName, len) };
    wide_to_string(slice)
}

fn query_service_raw(name: &str) -> Option<(u32, String)> {
    // SAFETY: null machine/database selects local SCM with read-only CONNECT.
    let scm_raw = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm_raw.is_null() {
        return None;
    }
    let scm = ScHandleGuard(scm_raw);
    let wide = wide_nul(name);
    // SAFETY: scm is live; read-only status/config access requires no admin rights.
    let svc_raw = unsafe {
        OpenServiceW(
            scm.0,
            wide.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    };
    if svc_raw.is_null() {
        return None;
    }
    let svc = ScHandleGuard(svc_raw);
    // SAFETY: SERVICE_STATUS_PROCESS is plain POD integers; zeroed is valid.
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed: u32 = 0;
    // SAFETY: status buffer matches cbBufSize.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast::<u8>(),
            u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0),
            &raw mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let exe_path = query_service_binary_path(svc.0);
    Some((status.dwCurrentState, exe_path))
}

/// Read-only query of `ByprocService`. Works without Administrator rights.
pub fn probe_byproc_service() -> ServiceStateInfo {
    match query_service_raw("ByprocService") {
        None => ServiceStateInfo::NotInstalled,
        Some((SERVICE_RUNNING, exe_path)) => ServiceStateInfo::Running { exe_path },
        Some((SERVICE_STOPPED, exe_path)) => ServiceStateInfo::Stopped { exe_path },
        Some((_, exe_path)) => ServiceStateInfo::Other { exe_path },
    }
}

/// Standard machine-wide install directory (`%ProgramFiles%\Byproc`).
pub fn program_files_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
        .join("Byproc")
}

/// Known conflicting DPI services checked before installing/starting Byproc.
pub const CONFLICTING_DPI_SERVICES: [&str; 4] = ["GoodbyeDPI", "zapret", "winws", "splitwire"];

/// One installed conflicting DPI service discovered via read-only SCM query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictingService {
    pub name: &'static str,
    pub running: bool,
}

/// Detect installed conflicting DPI services (`GoodbyeDPI`, `zapret`, `winws`,
/// `splitwire`). Read-only; requires no Administrator rights.
pub fn probe_conflicting_services() -> Vec<ConflictingService> {
    let mut found = Vec::new();
    for name in CONFLICTING_DPI_SERVICES {
        if let Some((state, _)) = query_service_raw(name) {
            found.push(ConflictingService {
                name,
                running: state == SERVICE_RUNNING,
            });
        }
    }
    found
}

/// Build the user-facing confirmation text asking permission before stopping
/// and removing detected conflicting DPI tools/drivers.
pub fn format_conflict_prompt(
    services: &[ConflictingService],
    foreign_driver: Option<&str>,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("Bilgisayarınızda Byproc ile çakışabilecek şu araçlar bulundu:\n\n");
    for svc in services {
        let state = if svc.running {
            "çalışıyor"
        } else {
            "kurulu"
        };
        let _ = writeln!(out, "• {name} ({state})", name = svc.name);
    }
    if let Some(path) = foreign_driver {
        let _ = writeln!(out, "• Farklı WinDivert sürücüsü ({path})");
    }
    out.push_str(
        "\nByproc ile çakışmaması için bunlar durdurulup kaldırılsın mı?\n\n\
         Evet: Kaldır ve Byproc'u kur\n\
         Hayır: Dokunmadan devam et\n\
         İptal: Kurulumu iptal et\n\n\
         Sistem DNS veya proxy ayarlarınıza dokunulmaz.",
    );
    out
}

/// Detect whether a foreign `WinDivert64.sys` (e.g. `SplitWire` / `GoodbyeDPI`)
/// is currently registered/running, which would cause an `os error 5` clash.
pub fn probe_driver_conflict(local_files: &LocalFiles) -> DriverConflict {
    let Some((_, raw_path)) = query_service_raw("WinDivert") else {
        return DriverConflict::None;
    };
    if raw_path.is_empty() {
        return DriverConflict::None;
    }
    let lower_svc = raw_path
        .trim_start_matches(r"\??\")
        .trim_matches('"')
        .to_ascii_lowercase();
    let pf_ours = program_files_dir()
        .join("WinDivert64.sys")
        .to_string_lossy()
        .to_ascii_lowercase();
    if lower_svc == pf_ours {
        return DriverConflict::None;
    }
    if let Some(engine_dir) = local_files.engine_exe.as_ref().and_then(|p| p.parent()) {
        let ours = engine_dir
            .join("WinDivert64.sys")
            .to_string_lossy()
            .to_ascii_lowercase();
        if lower_svc == ours {
            return DriverConflict::None;
        }
    }
    DriverConflict::ForeignDriver {
        path: raw_path.trim_start_matches(r"\??\").to_string(),
    }
}

/// Locate runtime files. In standalone single-file builds (`embedded-bundle`),
/// all binaries are built into `Byproc.exe` and installed into
/// `%ProgramFiles%\Byproc`, so the user never sees a "missing file" error.
pub fn probe_local_files() -> LocalFiles {
    if crate::bundle::IS_STANDALONE {
        return LocalFiles {
            engine_exe: Some(program_files_dir().join("byproc-engine.exe")),
            windivert_dll: true,
            windivert_sys: true,
        };
    }
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let Some(dir) = dir else {
        return LocalFiles::default();
    };
    let engine = dir.join("byproc-engine.exe");
    LocalFiles {
        engine_exe: engine.exists().then_some(engine),
        windivert_dll: dir.join("WinDivert.dll").exists(),
        windivert_sys: dir.join("WinDivert64.sys").exists(),
    }
}

/// Run `byproc-engine.exe <arg>` elevated via a single UAC prompt (`runas`)
/// with no console window, and wait for its exit code.
pub fn run_engine_elevated(engine_exe: &Path, arg: &str, hwnd: HWND) -> Result<(), String> {
    let verb = wide_nul("runas");
    let file = wide_nul(&engine_exe.to_string_lossy());
    let params = wide_nul(arg);
    let dir = engine_exe
        .parent()
        .map_or_else(|| wide_nul("."), |p| wide_nul(&p.to_string_lossy()));

    // SAFETY: SHELLEXECUTEINFOW is plain POD; zeroed is valid before setting cbSize.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.hwnd = hwnd;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.lpDirectory = dir.as_ptr();
    info.nShow = SW_HIDE;

    // SAFETY: all wide pointers stay alive across ShellExecuteExW.
    let ok = unsafe { ShellExecuteExW(&raw mut info) };
    if ok == 0 {
        return Err("UAC onayı iptal edildi veya işlem başlatılamadı.".to_string());
    }
    if info.hProcess.is_null() {
        return Ok(());
    }
    let proc_guard = HandleGuard(info.hProcess);
    // SAFETY: proc_guard owns a valid process handle.
    unsafe {
        let _ = WaitForSingleObject(proc_guard.0, INFINITE);
    }
    let mut exit_code: u32 = 1;
    // SAFETY: proc_guard owns the exited process handle; exit_code is live.
    let got = unsafe { GetExitCodeProcess(proc_guard.0, &raw mut exit_code) };
    if got == 0 || exit_code != 0 {
        return Err(format!("İşlem başarısız oldu (kod: {exit_code})."));
    }
    Ok(())
}

/// Show native Windows `.exe` file picker; returns the selected executable
/// file name (e.g. `Discord.exe`).
pub fn pick_exe_file(hwnd: HWND) -> Option<String> {
    let filter: Vec<u16> = "Uygulamalar (*.exe)\0*.exe\0Tüm Dosyalar (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let mut path_buf = vec![0u16; 1024];
    let title = wide_nul("Korunacak uygulamayı seçin");

    // SAFETY: OPENFILENAMEW is plain POD; zeroed is valid before setting lStructSize.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = u32::try_from(std::mem::size_of::<OPENFILENAMEW>()).unwrap_or(0);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = path_buf.as_mut_ptr();
    ofn.nMaxFile = u32::try_from(path_buf.len()).unwrap_or(0);
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    // SAFETY: all pointers outlive the synchronous modal dialog call.
    let ok = unsafe { GetOpenFileNameW(&raw mut ofn) };
    if ok == 0 {
        return None;
    }
    let full = wide_to_string(&path_buf);
    PathBuf::from(full)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
}

/// Show native Windows save dialog for exporting a plain-text support report.
pub fn pick_save_report_file(hwnd: HWND) -> Option<PathBuf> {
    let filter: Vec<u16> = "Metin Dosyası (*.txt)\0*.txt\0Tüm Dosyalar (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let default_ext = wide_nul("txt");
    let mut path_buf = vec![0u16; 1024];
    let default_name = wide_nul("byproc-rapor.txt");
    let copy_len = default_name.len().min(path_buf.len());
    path_buf[..copy_len].copy_from_slice(&default_name[..copy_len]);
    let title = wide_nul("Destek raporunu kaydet");

    // SAFETY: OPENFILENAMEW is plain POD; zeroed is valid before setting lStructSize.
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = u32::try_from(std::mem::size_of::<OPENFILENAMEW>()).unwrap_or(0);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = path_buf.as_mut_ptr();
    ofn.nMaxFile = u32::try_from(path_buf.len()).unwrap_or(0);
    ofn.lpstrDefExt = default_ext.as_ptr();
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    // SAFETY: all pointers outlive the synchronous modal dialog call.
    let ok = unsafe { GetSaveFileNameW(&raw mut ofn) };
    if ok == 0 {
        return None;
    }
    let full = wide_to_string(&path_buf);
    if full.is_empty() {
        None
    } else {
        Some(PathBuf::from(full))
    }
}

/// Shared service data directory (`%ProgramData%\Byproc`).
pub fn program_data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
        .join("Byproc")
}

/// Open a folder in Windows Explorer (creates it if absent).
pub fn open_folder(path: &Path) {
    let _ = std::fs::create_dir_all(path);
    let verb = wide_nul("open");
    let wide = wide_nul(&path.to_string_lossy());
    // SAFETY: NUL-terminated static verb and live path string.
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            wide.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOW,
        );
    }
}

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: only constructed after a successful OpenClipboard.
        unsafe {
            CloseClipboard();
        }
    }
}

/// Copy UTF-8 text to the Windows clipboard as `CF_UNICODETEXT`.
pub fn copy_to_clipboard(hwnd: HWND, text: &str) -> Result<(), String> {
    const CF_UNICODETEXT: u32 = 13;
    let wide = wide_nul(text);
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    // SAFETY: OpenClipboard associates with `hwnd` for the guard's lifetime.
    if unsafe { OpenClipboard(hwnd) } == 0 {
        return Err("Pano açılamadı.".to_string());
    }
    let _guard = ClipboardGuard;
    // SAFETY: clipboard is open and owned by this thread.
    unsafe {
        EmptyClipboard();
    }
    // SAFETY: allocating moveable global block sized for NUL-terminated UTF-16.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
    if hmem.is_null() {
        return Err("Pano belleği ayrılamadı.".to_string());
    }
    // SAFETY: hmem returned non-null by GlobalAlloc above.
    let dst = unsafe { GlobalLock(hmem) };
    if dst.is_null() {
        // SAFETY: Windows did not take ownership; free the failed allocation.
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err("Pano belleği kilitlenemedi.".to_string());
    }
    // SAFETY: `dst` points to `byte_len` writable bytes; `wide` holds `byte_len` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst.cast::<u16>(), wide.len());
    }
    // SAFETY: matching unlock for GlobalLock above.
    unsafe {
        GlobalUnlock(hmem);
    }
    // SAFETY: on success Windows takes ownership of `hmem`.
    let set = unsafe { SetClipboardData(CF_UNICODETEXT, hmem) };
    if set.is_null() {
        // SAFETY: SetClipboardData failed, so caller still owns `hmem`.
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err("Panoya kopyalanamadı.".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{format_conflict_prompt, ConflictingService};

    #[test]
    fn conflict_prompt_lists_services_and_driver_cleanly() {
        let svcs = [
            ConflictingService {
                name: "GoodbyeDPI",
                running: true,
            },
            ConflictingService {
                name: "zapret",
                running: false,
            },
        ];
        let text = format_conflict_prompt(&svcs, Some(r"C:\SplitWire\WinDivert64.sys"));
        assert!(
            text.contains("GoodbyeDPI (çalışıyor)"),
            "missing running service label"
        );
        assert!(
            text.contains("zapret (kurulu)"),
            "missing stopped service label"
        );
        assert!(
            text.contains(r"C:\SplitWire\WinDivert64.sys"),
            "missing foreign driver path"
        );
        assert!(
            text.contains("durdurulup kaldırılsın mı?"),
            "missing confirmation question"
        );
    }
}
