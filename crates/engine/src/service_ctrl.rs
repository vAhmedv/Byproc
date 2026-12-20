//! Windows Service (SCM) integration.
//!
//! - [`run_as_service`]: `StartServiceCtrlDispatcherW` entry used when the
//!   SCM launches the binary (also reachable via `--service`). Control
//!   events Stop/Shutdown are forwarded into the same shutdown channel the
//!   console Ctrl+C handler uses, then the shared [`crate::run_engine`]
//!   performs full RAII cleanup before the service reports `Stopped`.
//! - [`install_service`] / [`uninstall_service`]: `--install-service` /
//!   `--uninstall-service` CLI operations with elevated-privilege hints.

use crate::runtime::EngineOptions;
use crate::shutdown::ShutdownSignal;
use std::error::Error;
use std::ffi::OsString;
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

    let opts = EngineOptions {
        config: None,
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

/// Install (and start) `ByprocService` pointing at the current executable.
pub fn install_service() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| elevated_hint("open SCM", e))?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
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
        .map_err(|e| {
            format!(
                "create service failed: {e}. \
                 If it is already installed, run --uninstall-service first. \
                 Run elevated (Administrator)."
            )
        })?;
    service
        .start::<OsString>(&[])
        .map_err(|e| format!("service installed but start failed: {e}"))?;
    Ok(format!(
        "service '{SERVICE_NAME}' installed (auto-start, LocalSystem) and started"
    ))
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
        Ok(_) => info!("service already stopped"),
        Err(e) => warn!(error = %e, "query_status failed; proceeding to delete"),
    }

    service
        .delete()
        .map_err(|e| elevated_hint("delete service", e))?;
    Ok(format!("service '{SERVICE_NAME}' uninstalled"))
}
