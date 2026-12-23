//! Windows Service (SCM) integration.
//!
//! - [`run_as_service`]: `StartServiceCtrlDispatcherW` entry used when the
//!   SCM launches the binary (also reachable via `--service`). Control
//!   events Stop/Shutdown are forwarded into the same shutdown channel the
//!   console Ctrl+C handler uses, then the shared [`crate::run_engine`]
//!   performs full RAII cleanup before the service reports `Stopped`.
//! - [`install_service`] / [`uninstall_service`]: `--install-service` /
//!   `--uninstall-service` CLI operations with elevated-privilege hints.

use crate::runtime::{atomic_write_text, EngineOptions};
use crate::shutdown::ShutdownSignal;
use std::error::Error;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{error, info, warn};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub const SERVICE_NAME: &str = "ByprocService";
pub const SERVICE_DISPLAY_NAME: &str = "Byproc Split-Tunnel Engine";

/// Default configuration seeded for `ByprocService` when no config file exists yet.
const DEFAULT_SERVICE_CONFIG_TOML: &str = r#"version = 1

[[rules]]
id = "discord"
name = "Discord"
enabled = true
include_children = true
match_criteria = { type = "any", patterns = [{ type = "glob", pattern = '**\Discord\app-*\Discord.exe' }, { type = "glob", pattern = '**\Discord\Update.exe' }] }
mode = { type = "dpi_bypass", config = { split_sni = true, split_mode = { payload_offset = 2 }, reverse_order = true, seqovl = 1, quic_policy = "drop_initial" } }
"#;

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        error!(error = %e, "service main failed");
    }
}

fn run_service() -> Result<(), Box<dyn Error>> {
    let (signal, tx) = ShutdownSignal::channel();
    let handler_tx = tx.clone();
    let event_handler = move |control_event: ServiceControl| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = handler_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .map_err(|e| -> Box<dyn Error> { e.to_string().into() })?;
    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        })
        .map_err(|e| -> Box<dyn Error> { e.to_string().into() })?;

    let config = Some(program_data_config_path());
    let opts = EngineOptions {
        config,
        pipe_name: byproc_core::ENGINE_PIPE_NAME.to_string(),
        dry_run: false,
        install_ctrlc: false,
        windivert_dir: None,
    };
    let result = crate::run_engine(opts, signal, tx);

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
    result
}

/// Enter SCM dispatch. Blocks until the service stops. Returns an error
/// when the process was not launched by the SCM (typical when run bare
/// from a console) — callers print a hint for `--console` instead.
pub fn run_as_service() -> Result<(), Box<dyn Error>> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| -> Box<dyn Error> { e.to_string().into() })
}

fn elevated_hint(context: &str, e: impl std::fmt::Display) -> String {
    format!(
        "{context} failed: {e}. \
         Re-run from an elevated (Administrator) prompt."
    )
}

fn program_data_config_path() -> PathBuf {
    std::env::var_os("ProgramData")
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
        .join("Byproc")
        .join("config.toml")
}

/// Standard machine-wide install directory (`%ProgramFiles%\Byproc`).
pub fn program_files_install_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
        .join("Byproc")
}

/// Confirm `WinDivert.dll` and `WinDivert64.sys` sit next to `exe_path`.
fn verify_windivert_beside(exe_path: &Path) -> Result<(), String> {
    let dir = exe_path
        .parent()
        .ok_or_else(|| format!("executable has no parent directory: {}", exe_path.display()))?;
    for name in ["WinDivert.dll", "WinDivert64.sys"] {
        let p = dir.join(name);
        if !p.exists() {
            return Err(format!(
                "missing {name} next to {} (expected {})",
                exe_path.display(),
                p.display()
            ));
        }
    }
    Ok(())
}

/// Write the default config to `path` only when it does not already exist.
fn seed_config_if_missing(path: &Path) -> Result<bool, String> {
    if path.exists() {
        return Ok(false);
    }
    atomic_write_text(path, DEFAULT_SERVICE_CONFIG_TOML)
        .map_err(|e| format!("failed to create default config {}: {e}", path.display()))?;
    Ok(true)
}

fn wait_service_stopped(service: &windows_service::service::Service) {
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(200));
        match service.query_status() {
            Ok(s) if s.current_state == ServiceState::Stopped => break,
            Ok(_) => {}
            Err(e) => {
                warn!(error = %e, "query_status failed while waiting for stop");
                break;
            }
        }
    }
}

fn copy_runtime_files(
    source_dir: &Path,
    dest_dir: &Path,
    ui_source: Option<&Path>,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("failed to create {}: {e}", dest_dir.display()))?;
    for name in ["byproc-engine.exe", "WinDivert.dll", "WinDivert64.sys"] {
        let src = source_dir.join(name);
        let dst = dest_dir.join(name);
        std::fs::copy(&src, &dst)
            .map_err(|e| format!("failed to copy {} -> {}: {e}", src.display(), dst.display()))?;
    }
    if let Some(ui_src) = ui_source {
        if ui_src.exists() {
            let ui_dst = dest_dir.join("Byproc.exe");
            // Ignore copy-onto-self when reinstalling from inside Program Files.
            let same = ui_src
                .canonicalize()
                .ok()
                .zip(ui_dst.canonicalize().ok())
                .is_some_and(|(a, b)| a == b);
            if !same {
                let _ = std::fs::copy(ui_src, &ui_dst);
            }
        }
    }
    Ok(dest_dir.join("byproc-engine.exe"))
}

fn remove_existing_service(manager: &ServiceManager) {
    if let Ok(existing) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
    ) {
        if let Ok(status) = existing.query_status() {
            if status.current_state != ServiceState::Stopped {
                let _ = existing.stop();
                wait_service_stopped(&existing);
            }
        }
        let _ = existing.delete();
        drop(existing);
        // SCM marks deleted services for removal until handles close.
        std::thread::sleep(Duration::from_millis(350));
    }
}

/// Install from a standalone bundle: stop any old service, copy runtime files
/// into `%ProgramFiles%\Byproc`, seed `%ProgramData%\Byproc\config.toml`,
/// then register & start `ByprocService` pointing at Program Files (so the
/// user can delete the downloaded `Byproc.exe` right after installation).
pub fn install_bundle_to_program_files(ui_source: Option<&Path>) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    verify_windivert_beside(&exe)?;
    let source_dir = exe
        .parent()
        .ok_or_else(|| "executable has no parent directory".to_string())?;
    let dest_dir = program_files_install_dir();

    let cfg_path = program_data_config_path();
    let seeded = seed_config_if_missing(&cfg_path)?;
    if seeded {
        info!(path = %cfg_path.display(), "seeded default service config");
    }

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| elevated_hint("open SCM", e))?;

    // Stop/remove any older service first so files inside Program Files are unlocked.
    remove_existing_service(&manager);

    let installed_engine = copy_runtime_files(source_dir, &dest_dir, ui_source)?;
    register_and_start_service(&manager, installed_engine)
}

fn register_and_start_service(
    manager: &ServiceManager,
    engine_exe: PathBuf,
) -> Result<String, String> {
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: engine_exe,
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::START,
        )
        .map_err(|e| elevated_hint("create service", e))?;
    service
        .start::<OsString>(&[])
        .map_err(|e| format!("service installed but start failed: {e}"))?;
    Ok(format!(
        "service '{SERVICE_NAME}' installed (auto-start, LocalSystem) and started"
    ))
}

/// Install (or cleanly reinstall when moved) and start `ByprocService`.
pub fn install_service() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    verify_windivert_beside(&exe)?;
    let cfg_path = program_data_config_path();
    let seeded = seed_config_if_missing(&cfg_path)?;
    if seeded {
        info!(path = %cfg_path.display(), "seeded default service config");
    }

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| elevated_hint("open SCM", e))?;

    remove_existing_service(&manager);
    register_and_start_service(&manager, exe)
}

/// Start an already-installed `ByprocService`.
pub fn start_service() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| elevated_hint("open SCM", e))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("open service '{SERVICE_NAME}' failed: {e}"))?;
    if let Ok(status) = service.query_status() {
        if status.current_state == ServiceState::Running {
            return Ok(format!("service '{SERVICE_NAME}' already running"));
        }
    }
    service
        .start::<OsString>(&[])
        .map_err(|e| elevated_hint("start service", e))?;
    Ok(format!("service '{SERVICE_NAME}' started"))
}

/// Known conflicting DPI services that may keep a foreign-signed `WinDivert` driver loaded.
const CONFLICTING_DPI_SERVICES: [&str; 4] = ["GoodbyeDPI", "zapret", "winws", "splitwire"];

/// Stop and remove known conflicting DPI services, then stop/delete the
/// `WinDivert` driver service so Byproc can load its own signed driver cleanly.
/// Never modifies unrelated services, Registry proxy, DNS, or `hosts`.
pub fn clean_driver_conflict() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| elevated_hint("open SCM", e))?;
    let mut cleaned: Vec<&'static str> = Vec::new();
    for name in CONFLICTING_DPI_SERVICES {
        let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
        if let Ok(svc) = manager.open_service(name, access) {
            if let Ok(status) = svc.query_status() {
                if status.current_state != ServiceState::Stopped {
                    let _ = svc.stop();
                    wait_service_stopped(&svc);
                }
            }
            if svc.delete().is_ok() {
                info!(service = name, "removed conflicting DPI service");
            }
            cleaned.push(name);
        } else if let Ok(svc) =
            manager.open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        {
            if let Ok(status) = svc.query_status() {
                if status.current_state != ServiceState::Stopped {
                    let _ = svc.stop();
                    wait_service_stopped(&svc);
                    cleaned.push(name);
                }
            }
        }
    }
    if let Ok(wd) = manager.open_service(
        "WinDivert",
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
    ) {
        if let Ok(status) = wd.query_status() {
            if status.current_state != ServiceState::Stopped {
                let _ = wd.stop();
                wait_service_stopped(&wd);
            }
        }
        let _ = wd.delete();
        drop(wd);
        std::thread::sleep(Duration::from_millis(350));
        cleaned.push("WinDivert");
    }
    if cleaned.is_empty() {
        Ok("no conflicting DPI service or WinDivert driver found".to_string())
    } else {
        Ok(format!(
            "cleaned conflicting driver/services: {}",
            cleaned.join(", ")
        ))
    }
}

/// Stop an installed `ByprocService` without uninstalling it.
pub fn stop_service() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| elevated_hint("open SCM", e))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("open service '{SERVICE_NAME}' failed: {e}"))?;
    if let Ok(status) = service.query_status() {
        if status.current_state == ServiceState::Stopped {
            return Ok(format!("service '{SERVICE_NAME}' already stopped"));
        }
    }
    service
        .stop()
        .map_err(|e| elevated_hint("stop service", e))?;
    wait_service_stopped(&service);
    Ok(format!("service '{SERVICE_NAME}' stopped"))
}

/// Stop (if running) and delete `ByprocService`.
pub fn uninstall_service() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| elevated_hint("open SCM", e))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
        )
        .map_err(|e| {
            format!("open service '{SERVICE_NAME}' failed: {e}. Is it installed? Run elevated.")
        })?;

    match service.query_status() {
        Ok(status) if status.current_state != ServiceState::Stopped => {
            service
                .stop()
                .map_err(|e| elevated_hint("stop service", e))?;
            wait_service_stopped(&service);
        }
        Ok(_) => info!("service already stopped"),
        Err(e) => warn!(error = %e, "query_status failed; proceeding to delete"),
    }

    service
        .delete()
        .map_err(|e| elevated_hint("delete service", e))?;
    Ok(format!("service '{SERVICE_NAME}' uninstalled"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_service_config_parses_with_verified_profile() {
        let cfg = byproc_core::AppConfig::from_toml_str(DEFAULT_SERVICE_CONFIG_TOML)
            .expect("default service config must parse");
        assert_eq!(cfg.rules.len(), 1);
        assert_eq!(cfg.rules[0].id, "discord");
        assert!(cfg.rules[0].enabled);
        assert!(cfg.rules[0].include_children);
    }

    #[test]
    fn seed_config_does_not_overwrite_existing_file() {
        let dir =
            std::env::temp_dir().join(format!("byproc-service-seed-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");

        assert!(seed_config_if_missing(&path).expect("initial seed"));
        let custom = "version = 1\nrules = []\n";
        std::fs::write(&path, custom).expect("write custom");
        assert!(!seed_config_if_missing(&path).expect("must skip existing"));
        assert_eq!(std::fs::read_to_string(&path).expect("read back"), custom);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_runtime_files_copies_engine_driver_and_ui() {
        let base =
            std::env::temp_dir().join(format!("byproc-copy-runtime-test-{}", std::process::id()));
        let src = base.join("src");
        let dst = base.join("dst");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&src).expect("src dir");
        for name in [
            "byproc-engine.exe",
            "WinDivert.dll",
            "WinDivert64.sys",
            "Byproc.exe",
        ] {
            std::fs::write(src.join(name), b"ok").expect("write dummy");
        }
        let ui_src = src.join("Byproc.exe");
        let installed = copy_runtime_files(&src, &dst, Some(&ui_src)).expect("copy must succeed");
        assert_eq!(installed, dst.join("byproc-engine.exe"));
        for name in [
            "byproc-engine.exe",
            "WinDivert.dll",
            "WinDivert64.sys",
            "Byproc.exe",
        ] {
            assert!(dst.join(name).exists(), "missing copied {name}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_windivert_beside_checks_both_binaries() {
        let dir =
            std::env::temp_dir().join(format!("byproc-service-wd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let exe = dir.join("byproc-engine.exe");
        std::fs::write(&exe, b"").expect("write dummy exe");
        assert!(verify_windivert_beside(&exe).is_err());

        std::fs::write(dir.join("WinDivert.dll"), b"").expect("write dummy dll");
        assert!(verify_windivert_beside(&exe).is_err());

        std::fs::write(dir.join("WinDivert64.sys"), b"").expect("write dummy sys");
        assert!(verify_windivert_beside(&exe).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
