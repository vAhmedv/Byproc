//! `Byproc.exe`: lightweight native management window + optional tray UI.
//!
//! By default, `ByprocService` (`byproc-engine.exe`) runs completely silently
//! as a Windows Service with zero tray icon. Opening `Byproc.exe` displays a
//! small native Win32 window for one-click install/uninstall, rule editing,
//! and Auto-Tune. Closing the window exits this UI completely while the
//! service keeps running untouched (unless the user opts into the tray icon).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bundle;
mod client;
mod state;
mod sys_ui;
mod window;

use byproc_core::{AppConfig, Request, Response, RuleMetrics};
use client::EngineClient;
use state::{UiPrefs, UiState};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, info, warn};

const SINGLE_INSTANCE_MUTEX: &str = r"Local\ByprocUiSingleInstance";

#[derive(Debug)]
pub enum TrayCommand {
    ToggleEngine(bool),
    SetRules(AppConfig),
    RunAutoTune,
    RefreshApps,
    RefreshLogs,
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

struct LogsSnapshot {
    lines: Vec<String>,
    autotune_running: bool,
    autotune_step: usize,
    autotune_total: usize,
    autotune_current: String,
    autotune_elapsed_ms: u64,
}

fn fetch_logs(client: &mut EngineClient) -> Result<LogsSnapshot, String> {
    match client.request(Request::GetLogs)? {
        Response::Logs {
            lines,
            autotune_running,
            autotune_step,
            autotune_total,
            autotune_current,
            autotune_elapsed_ms,
        } => Ok(LogsSnapshot {
            lines,
            autotune_running,
            autotune_step,
            autotune_total,
            autotune_current,
            autotune_elapsed_ms,
        }),
        other => Err(format!("unexpected logs response: {other:?}")),
    }
}

/// One poll cycle against the engine pipe. Does NOT fetch `ListActiveProcesses`
/// (that runs on demand when the user opens the picker) to minimize engine CPU.
fn refresh_from_engine(
    client: &mut EngineClient,
    state: &Arc<Mutex<UiState>>,
) -> Result<bool, String> {
    let (
        paused,
        capture_active,
        capture_backend,
        active_profile_name,
        dns_status,
        last_diagnosis,
        active_rules,
        engine_version,
    ) = match client.request(Request::GetStatus)? {
        Response::Status {
            engine_running,
            capture_active,
            capture_backend,
            active_profile_name,
            dns_status,
            last_diagnosis,
            active_rules_count,
            engine_version,
            ..
        } => (
            !engine_running,
            capture_active,
            capture_backend,
            active_profile_name,
            dns_status,
            last_diagnosis,
            active_rules_count,
            engine_version,
        ),
        other => return Err(format!("unexpected status response: {other:?}")),
    };
    let config = match client.request(Request::GetRules)? {
        Response::Rules { config } => config,
        other => return Err(format!("unexpected rules response: {other:?}")),
    };
    let (total_modified, total_quic_dropped, total_send_failures, rule_metrics) =
        match client.request(Request::GetMetrics)? {
            Response::Metrics { per_rule, .. } => {
                let mut map: HashMap<String, RuleMetrics> = HashMap::with_capacity(per_rule.len());
                let mut modified = 0u64;
                let mut quic = 0u64;
                let mut failures = 0u64;
                for m in per_rule {
                    modified += m.packets_modified;
                    quic += m.quic_dropped;
                    failures += m.send_failures;
                    map.insert(m.rule_id.clone(), m);
                }
                (modified, quic, failures, map)
            }
            other => return Err(format!("unexpected metrics response: {other:?}")),
        };
    let logs = fetch_logs(client)?;

    let local_files = sys_ui::probe_local_files();
    let driver_conflict = sys_ui::probe_driver_conflict(&local_files);
    let service = sys_ui::probe_byproc_service();
    let mut slot = window::lock_state(state);
    let fresh = UiState {
        connected: true,
        paused,
        capture_active,
        capture_backend,
        active_profile_name,
        dns_status,
        last_diagnosis,
        total_modified,
        total_quic_dropped,
        total_send_failures,
        active_rules,
        config,
        rule_metrics,
        apps: Vec::new(),
        service,
        driver_conflict,
        local_files,
        status_message: String::new(),
        show_tray_icon: slot.show_tray_icon,
        install_done_notice: slot.install_done_notice,
        log_lines: logs.lines,
        autotune_running: logs.autotune_running,
        autotune_step: logs.autotune_step,
        autotune_total: logs.autotune_total,
        autotune_current: logs.autotune_current,
        autotune_elapsed_ms: logs.autotune_elapsed_ms,
        ui_version: slot.ui_version.clone(),
        engine_version,
        version: slot.version,
    };
    Ok(slot.merge_poll(&fresh))
}

fn execute_pending(
    client: &mut EngineClient,
    state: &Arc<Mutex<UiState>>,
    commands: &Receiver<TrayCommand>,
    hwnd_addr: usize,
) {
    let mut pending = Vec::new();
    while let Ok(cmd) = commands.try_recv() {
        pending.push(cmd);
    }
    let mut picker_updated = false;
    for cmd in pending {
        match cmd {
            TrayCommand::ToggleEngine(enabled) => {
                if let Err(e) = client.request(Request::ToggleEngine { enabled }) {
                    warn!(error = %e, "toggle command failed");
                    client.disconnect();
                    break;
                }
            }
            TrayCommand::SetRules(config) => {
                if let Err(e) = client.request(Request::SetRules { config }) {
                    warn!(error = %e, "set_rules command failed");
                    client.disconnect();
                    break;
                }
            }
            TrayCommand::RunAutoTune => {
                let msg = match client.request(Request::RunAutoTune) {
                    Ok(Response::Ack { message }) => message,
                    Ok(Response::Error { message }) => format!("Hata: {message}"),
                    Ok(_) => "Auto-Tune tamamlandı.".to_string(),
                    Err(e) => {
                        warn!(error = %e, "auto-tune command failed");
                        client.disconnect();
                        break;
                    }
                };
                let mut slot = window::lock_state(state);
                slot.status_message = msg;
                slot.version += 1;
                window::notify_refresh(hwnd_addr);
            }
            TrayCommand::RefreshLogs => {
                // Handled by the immediate refresh cycle right after execute_pending.
            }
            TrayCommand::RefreshApps => match client.request(Request::ListActiveProcesses {
                include_system: false,
            }) {
                Ok(Response::ActiveProcesses { apps }) => {
                    let mut slot = window::lock_state(state);
                    slot.apps = apps;
                    picker_updated = true;
                }
                Ok(_) => {}
                Err(e) => {
                    warn!(error = %e, "list_active_processes failed");
                    client.disconnect();
                    break;
                }
            },
        }
    }
    if picker_updated {
        window::notify_picker_ready(hwnd_addr);
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "thread owns its pipe client, shared state, and channels"
)]
fn poll_loop(
    mut client: EngineClient,
    state: Arc<Mutex<UiState>>,
    commands: Receiver<TrayCommand>,
    hwnd_slot: Arc<std::sync::atomic::AtomicUsize>,
    visible_flag: Arc<AtomicBool>,
) {
    loop {
        let hwnd_addr = hwnd_slot.load(Ordering::Relaxed);
        let local_files = sys_ui::probe_local_files();
        let driver_conflict = sys_ui::probe_driver_conflict(&local_files);
        let service = sys_ui::probe_byproc_service();

        if !client.is_connected() {
            let changed = {
                let mut slot = window::lock_state(&state);
                let mut next = slot.clone();
                next.connected = false;
                next.local_files = local_files;
                next.driver_conflict = driver_conflict;
                next.service = service;
                slot.merge_poll(&next)
            };
            if changed {
                window::notify_refresh(hwnd_addr);
            }
            if !client.connect_once(Duration::from_millis(200)) {
                let wait = client.next_backoff();
                // Wake early on UI command, else retry quietly.
                let _ = commands.recv_timeout(wait);
                continue;
            }
            info!("connected to ByprocService IPC pipe");
        }

        execute_pending(&mut client, &state, &commands, hwnd_addr);
        if !client.is_connected() {
            continue;
        }

        match refresh_from_engine(&mut client, &state) {
            Ok(changed) => {
                if changed {
                    window::notify_refresh(hwnd_addr);
                }
            }
            Err(e) => {
                debug!(error = %e, "engine pipe disconnected; retrying");
                client.disconnect();
                let mut slot = window::lock_state(&state);
                slot.connected = false;
                slot.paused = true;
                slot.capture_active = false;
                slot.version += 1;
                window::notify_refresh(hwnd_addr);
            }
        }

        let tuning = window::lock_state(&state).autotune_running;
        let wait = if tuning {
            Duration::from_millis(250)
        } else if visible_flag.load(Ordering::Relaxed) {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(5)
        };
        let _ = commands.recv_timeout(wait);
    }
}

fn main() {
    init_tracing();
    sys_ui::enable_dpi_awareness();

    let Some(_instance_guard) = sys_ui::acquire_single_instance(SINGLE_INSTANCE_MUTEX) else {
        let _ = window::focus_existing_window();
        return;
    };

    let prefs_path = UiPrefs::default_path();
    let prefs = UiPrefs::load(&prefs_path);
    let local_files = sys_ui::probe_local_files();
    let driver_conflict = sys_ui::probe_driver_conflict(&local_files);
    let service = sys_ui::probe_byproc_service();

    let initial = UiState {
        local_files,
        driver_conflict,
        service,
        show_tray_icon: prefs.show_tray_icon,
        ..UiState::default()
    };
    let state = Arc::new(Mutex::new(initial));
    let (cmd_tx, cmd_rx) = channel::<TrayCommand>();
    let hwnd_slot = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let visible_flag = Arc::new(AtomicBool::new(true));

    let poll_state = Arc::clone(&state);
    let poll_hwnd = Arc::clone(&hwnd_slot);
    let poll_visible = Arc::clone(&visible_flag);
    let _ = std::thread::Builder::new()
        .name("byproc-ui-poll".to_string())
        .spawn(move || {
            poll_loop(
                EngineClient::with_default_pipe(),
                poll_state,
                cmd_rx,
                poll_hwnd,
                poll_visible,
            );
        });

    let slot_setter = Arc::clone(&hwnd_slot);
    if let Err(e) = window::run_window(state, cmd_tx, prefs_path, visible_flag, move |addr| {
        slot_setter.store(addr, Ordering::Relaxed);
    }) {
        tracing::error!("UI error: {e}");
        std::process::exit(1);
    }
}
