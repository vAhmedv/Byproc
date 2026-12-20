//! byproc-tray: unprivileged system-tray UI (Phase 1, live).
//!
//! Architecture: a poll thread owns the pipe client (reconnect with
//! exponential backoff, status/rules/apps refresh every 2 s) and executes
//! queued [`TrayCommand`]s; the main thread runs a minimal Win32 message
//! pump (`PeekMessageW`) so muda/tray-icon windows receive clicks, and
//! rebuilds the native menu whenever the polled state changes.
//!
//! "Tepsiden Çık" exits only this tray process — the engine service keeps
//! running untouched; "Motoru Durdur" sends IPC `Shutdown` to the engine.

mod client;

use byproc_core::{
    AppConfig, AppRule, DpiProfile, MatchCriteria, Request, Response, RouteMode, RunningApp,
};
use client::EngineClient;
use std::collections::HashMap;
use std::error::Error;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, info, warn};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
};

#[derive(Debug, Clone)]
pub struct TrayUiState {
    connected: bool,
    paused: bool,
    capture_active: bool,
    capture_backend: String,
    active_profile_name: String,
    dns_status: String,
    total_modified: u64,
    active_rules: usize,
    config: AppConfig,
    apps: Vec<RunningApp>,
    version: u64,
}

impl Default for TrayUiState {
    fn default() -> Self {
        Self {
            connected: false,
            paused: true,
            capture_active: false,
            capture_backend: String::new(),
            active_profile_name: String::new(),
            dns_status: String::new(),
            total_modified: 0,
            active_rules: 0,
            config: AppConfig::default(),
            apps: Vec::new(),
            version: 0,
        }
    }
}

impl TrayUiState {
    fn status_text(&self) -> String {
        if !self.connected {
            "Durum: Motor Bağlı Değil".to_string()
        } else if self.paused {
            "Duraklatıldı".to_string()
        } else if !self.active_profile_name.is_empty() {
            let dns = match self.dns_status.as_str() {
                "clean" => "Temiz",
                "auto_doh_active" | "force_doh" => "DoH aktif",
                "off" => "Kapalı",
                _ => "—",
            };
            format!(
                "Aktif • {} • DNS: {dns} • {} paket",
                self.active_profile_name, self.total_modified
            )
        } else {
            let backend = match self.capture_backend.as_str() {
                "windivert" => "WinDivert",
                "mock" => "Mock",
                _ => "—",
            };
            format!(
                "Durum: Aktif ({backend}) • {} kural • {} paket",
                self.active_rules, self.total_modified
            )
        }
    }

    /// Replace contents; bumps `version` and returns true when changed.
    fn update(&mut self, other: TrayUiState) -> bool {
        let changed = self.connected != other.connected
            || self.paused != other.paused
            || self.capture_active != other.capture_active
            || self.capture_backend != other.capture_backend
            || self.active_profile_name != other.active_profile_name
            || self.dns_status != other.dns_status
            || self.total_modified != other.total_modified
            || self.active_rules != other.active_rules
            || self.config != other.config
            || self.apps != other.apps;
        if changed {
            self.version += 1;
            let version = self.version;
            *self = other;
            self.version = version;
        }
        changed
    }
}

enum TrayCommand {
    ToggleEngine(bool),
    SetRules(AppConfig),
    RunAutoTune,
    ShutdownEngine,
}

#[derive(Debug, Clone)]
enum MenuAction {
    ToggleEngine,
    ToggleRule(String),
    AddApp { exe_name: String },
    RunAutoTune,
    StopEngine,
    ExitTray,
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// Solid-color RGBA icon generated in code (no binary assets in the repo).
fn make_icon_rgba(size: u32, color: [u8; 4]) -> Vec<u8> {
    let dim = usize::try_from(size).unwrap_or(0);
    let mut rgba = Vec::with_capacity(dim * dim * 4);
    for _ in 0..size * size {
        rgba.extend_from_slice(&color);
    }
    rgba
}

fn slugify(exe_name: &str) -> String {
    let stem = exe_name
        .strip_suffix(".exe")
        .or_else(|| exe_name.strip_suffix(".EXE"))
        .unwrap_or(exe_name);
    let slug: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if slug.is_empty() {
        "app".to_string()
    } else {
        slug
    }
}

fn unique_rule_id(base: &str, existing: &[AppRule]) -> String {
    if !existing.iter().any(|r| r.id == base) {
        return base.to_string();
    }
    for n in 2.. {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|r| r.id == candidate) {
            return candidate;
        }
    }
    base.to_string()
}

/// Build the native menu from a state snapshot, returning the menu plus
/// an id → action routing table for click dispatch.
fn build_menu(state: &TrayUiState) -> (Menu, HashMap<MenuId, MenuAction>) {
    let mut actions: HashMap<MenuId, MenuAction> = HashMap::new();
    let menu = Menu::new();

    let status_label = state.status_text();
    let _ = menu.append(&MenuItem::new(&status_label, false, None));
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Pause / resume (master switch).
    let toggle = MenuItem::new(
        if state.paused {
            "Etkinleştir"
        } else {
            "Duraklat"
        },
        state.connected,
        None,
    );
    actions.insert(toggle.id().clone(), MenuAction::ToggleEngine);
    let _ = menu.append(&toggle);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Rules submenu: click flips `enabled` (persisted via SetRules).
    let rules_menu = Submenu::new("Kurallar", state.connected);
    if state.config.rules.is_empty() {
        let _ = rules_menu.append(&MenuItem::new("(kural yok)", false, None));
    } else {
        for rule in &state.config.rules {
            let label = format!("{} {}", if rule.enabled { "●" } else { "○" }, rule.name);
            let item = MenuItem::new(&label, state.connected, None);
            actions.insert(item.id().clone(), MenuAction::ToggleRule(rule.id.clone()));
            let _ = rules_menu.append(&item);
        }
    }
    let _ = menu.append(&rules_menu);

    // Add-from-running submenu: apps without any rule yet.
    let add_menu = Submenu::new("Çalışan Uygulamalardan Ekle", state.connected);
    let addable: Vec<&RunningApp> = state.apps.iter().filter(|a| !a.has_rule).collect();
    if addable.is_empty() {
        let _ = add_menu.append(&MenuItem::new("(eklenecek uygulama yok)", false, None));
    } else {
        for app in addable {
            let label = if app.pids.len() > 1 {
                format!("{} ({} süreç)", app.exe_name, app.pids.len())
            } else {
                app.exe_name.clone()
            };
            let item = MenuItem::new(&label, state.connected, None);
            actions.insert(
                item.id().clone(),
                MenuAction::AddApp {
                    exe_name: app.exe_name.clone(),
                },
            );
            let _ = add_menu.append(&item);
        }
    }
    let _ = menu.append(&add_menu);
    let _ = menu.append(&PredefinedMenuItem::separator());

    let autotune = MenuItem::new("Otomatik Profil Tara (Auto-Tune)", state.connected, None);
    actions.insert(autotune.id().clone(), MenuAction::RunAutoTune);
    let _ = menu.append(&autotune);

    let stop = MenuItem::new("Motoru Durdur", state.connected, None);
    actions.insert(stop.id().clone(), MenuAction::StopEngine);
    let _ = menu.append(&stop);

    let exit = MenuItem::new("Tepsiden Çık", true, None);
    actions.insert(exit.id().clone(), MenuAction::ExitTray);
    let _ = menu.append(&exit);

    (menu, actions)
}

fn lock_state(state: &Arc<Mutex<TrayUiState>>) -> std::sync::MutexGuard<'_, TrayUiState> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// One poll cycle; Err means "connection lost, reconnect next loop".
fn refresh(client: &mut EngineClient, state: &Arc<Mutex<TrayUiState>>) -> Result<(), String> {
    let status = client.request(Request::GetStatus)?;
    let (paused, capture_active, capture_backend, active_profile_name, dns_status, active_rules) =
        match status {
            Response::Status {
                engine_running,
                capture_active,
                capture_backend,
                active_profile_name,
                dns_status,
                active_rules_count,
                ..
            } => (
                !engine_running,
                capture_active,
                capture_backend,
                active_profile_name,
                dns_status,
                active_rules_count,
            ),
            other => return Err(format!("unexpected status response: {other:?}")),
        };
    let config = match client.request(Request::GetRules)? {
        Response::Rules { config } => config,
        other => return Err(format!("unexpected rules response: {other:?}")),
    };
    let apps = match client.request(Request::ListActiveProcesses {
        include_system: false,
    })? {
        Response::ActiveProcesses { apps } => apps,
        other => return Err(format!("unexpected processes response: {other:?}")),
    };
    let total_modified = match client.request(Request::GetMetrics)? {
        Response::Metrics { per_rule, .. } => per_rule.iter().map(|r| r.packets_modified).sum(),
        other => return Err(format!("unexpected metrics response: {other:?}")),
    };
    let mut fresh = TrayUiState {
        connected: true,
        paused,
        capture_active,
        capture_backend,
        active_profile_name,
        dns_status,
        total_modified,
        active_rules,
        config,
        apps,
        version: 0,
    };
    let mut slot = lock_state(state);
    let version = slot.version;
    fresh.version = version;
    slot.update(fresh);
    Ok(())
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "client, shared state, and command receiver are owned by the poll thread"
)]
fn poll_loop(
    mut client: EngineClient,
    state: Arc<Mutex<TrayUiState>>,
    commands: Receiver<TrayCommand>,
) {
    loop {
        if !client.is_connected() {
            debug!(
                backoff_ms = client.backoff_ms(),
                "connecting to engine (exponential backoff 500ms..5s)"
            );
            client.connect_with_backoff();
            info!(state = ?client.state(), "connected to engine");
            {
                let mut slot = lock_state(&state);
                slot.connected = true;
                slot.version += 1;
            }
        }

        let mut pending = Vec::new();
        while let Ok(command) = commands.try_recv() {
            pending.push(command);
        }
        for command in pending {
            let result = match command {
                TrayCommand::ToggleEngine(enabled) => {
                    client.request(Request::ToggleEngine { enabled })
                }
                TrayCommand::SetRules(config) => client.request(Request::SetRules { config }),
                TrayCommand::RunAutoTune => client.request(Request::RunAutoTune),
                TrayCommand::ShutdownEngine => client.request(Request::Shutdown),
            };
            match result {
                Ok(_) => debug!("command executed"),
                Err(e) => {
                    warn!(error = %e, "command failed; will reconnect");
                    client.disconnect();
                    break;
                }
            }
        }
        if !client.is_connected() {
            continue;
        }

        match refresh(&mut client, &state) {
            Ok(()) => {}
            Err(e) => {
                warn!(error = %e, "engine connection lost; reconnecting with backoff");
                client.disconnect();
                let mut slot = lock_state(&state);
                slot.connected = false;
                slot.paused = true;
                slot.capture_active = false;
                slot.version += 1;
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Dispatch one menu click. Returns false when the tray should exit.
fn handle_menu_action(
    action: MenuAction,
    state: &Arc<Mutex<TrayUiState>>,
    cmd_tx: &Sender<TrayCommand>,
) -> bool {
    match action {
        MenuAction::ExitTray => {
            info!("exit requested from tray menu (engine service untouched)");
            false
        }
        MenuAction::ToggleEngine => {
            let snapshot = lock_state(state).clone();
            if snapshot.connected {
                let _ = cmd_tx.send(TrayCommand::ToggleEngine(snapshot.paused));
            }
            true
        }
        MenuAction::ToggleRule(rule_id) => {
            let mut config = lock_state(state).config.clone();
            if let Some(rule) = config.rules.iter_mut().find(|r| r.id == rule_id) {
                rule.enabled = !rule.enabled;
                let _ = cmd_tx.send(TrayCommand::SetRules(config));
            }
            true
        }
        MenuAction::AddApp { exe_name } => {
            let mut config = lock_state(state).config.clone();
            let id = unique_rule_id(&slugify(&exe_name), &config.rules);
            config.rules.push(AppRule {
                id,
                name: slugify(&exe_name),
                enabled: true,
                match_criteria: MatchCriteria::ExactName { exe_name },
                include_children: false,
                mode: RouteMode::DpiBypass(DpiProfile::default()),
            });
            let _ = cmd_tx.send(TrayCommand::SetRules(config));
            true
        }
        MenuAction::RunAutoTune => {
            let _ = cmd_tx.send(TrayCommand::RunAutoTune);
            true
        }
        MenuAction::StopEngine => {
            let _ = cmd_tx.send(TrayCommand::ShutdownEngine);
            true
        }
    }
}

/// Minimal Win32 pump: dispatches window messages (tray/muda windows need
/// them) and menu events; rebuilds the menu on state change.
fn pump_loop(tray: &TrayIcon, state: &Arc<Mutex<TrayUiState>>, cmd_tx: &Sender<TrayCommand>) {
    let mut actions: HashMap<MenuId, MenuAction> = {
        let snapshot = lock_state(state).clone();
        let (menu, actions) = build_menu(&snapshot);
        tray.set_menu(Some(Box::new(menu)));
        actions
    };
    let mut last_version = lock_state(state).version;

    loop {
        // SAFETY: MSG is a plain POD struct; PeekMessageW fills it.
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        // SAFETY: msg points to live storage; null hwnd reads this thread's queue.
        while unsafe {
            PeekMessageW(
                std::ptr::addr_of_mut!(msg),
                std::ptr::null_mut(),
                0,
                0,
                PM_REMOVE,
            )
        } != 0
        {
            // SAFETY: msg was filled by PeekMessageW above.
            unsafe {
                TranslateMessage(std::ptr::addr_of!(msg));
            }
            // SAFETY: msg was filled by PeekMessageW above.
            unsafe {
                DispatchMessageW(std::ptr::addr_of!(msg));
            }
        }

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if let Some(action) = actions.get(&event.id).cloned() {
                if !handle_menu_action(action, state, cmd_tx) {
                    return;
                }
            }
        }
        let _ = TrayIconEvent::receiver().try_recv();

        let (version, snapshot) = {
            let slot = lock_state(state);
            (slot.version, slot.clone())
        };
        if version != last_version {
            last_version = version;
            let (menu, new_actions) = build_menu(&snapshot);
            actions = new_actions;
            tray.set_menu(Some(Box::new(menu)));
            let _ = tray.set_tooltip(Some(snapshot.status_text()));
            debug!("tray menu rebuilt: {}", snapshot.status_text());
        }

        std::thread::sleep(Duration::from_millis(30));
    }
}

fn build_tray_icon(menu: Menu) -> Result<TrayIcon, Box<dyn Error>> {
    const SIZE: u32 = 32;
    let icon = Icon::from_rgba(make_icon_rgba(SIZE, [64, 128, 255, 255]), SIZE, SIZE)
        .map_err(|e| format!("tray icon pixel data rejected: {e}"))?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Byproc")
        .with_icon(icon)
        .with_menu_on_left_click(true)
        .build()
        .map_err(|e| format!("failed to create tray icon: {e}"))?;
    Ok(tray)
}

fn main() {
    init_tracing();

    let state = Arc::new(Mutex::new(TrayUiState::default()));
    let (initial_menu, _initial_actions) = {
        let snapshot = lock_state(&state).clone();
        build_menu(&snapshot)
    };
    let tray = match build_tray_icon(initial_menu) {
        Ok(tray) => tray,
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(1);
        }
    };

    let (cmd_tx, cmd_rx) = channel::<TrayCommand>();
    let poll_state = Arc::clone(&state);
    let _poll_thread = std::thread::Builder::new()
        .name("byproc-tray-poll".to_string())
        .spawn(move || poll_loop(EngineClient::with_default_pipe(), poll_state, cmd_rx))
        .expect("spawn poll thread");

    info!("tray running; left-click the icon for controls");
    pump_loop(&tray, &state, &cmd_tx);
    info!("tray exiting (engine service untouched)");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_icon_has_expected_rgba_size() {
        let rgba = make_icon_rgba(32, [10, 20, 30, 255]);
        assert_eq!(rgba.len(), 32 * 32 * 4);
        assert_eq!(&rgba[0..4], &[10, 20, 30, 255]);
        assert_eq!(&rgba[rgba.len() - 4..], &[10, 20, 30, 255]);
    }

    #[test]
    fn slugify_handles_exe_names() {
        assert_eq!(slugify("Discord.exe"), "discord");
        assert_eq!(slugify("My App!.EXE"), "my-app");
    }

    #[test]
    fn unique_rule_id_avoids_collisions() {
        let rules = vec![AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::ExactName {
                exe_name: "Discord.exe".to_string(),
            },
            include_children: false,
            mode: RouteMode::default(),
        }];
        assert_eq!(unique_rule_id("discord", &rules), "discord-2");
        assert_eq!(unique_rule_id("other", &rules), "other");
    }

    #[test]
    fn menu_builds_with_actions_for_clickable_items() {
        let state = TrayUiState {
            connected: true,
            paused: false,
            capture_active: true,
            capture_backend: "windivert".to_string(),
            active_profile_name: String::new(),
            dns_status: "clean".to_string(),
            total_modified: 14,
            active_rules: 1,
            config: AppConfig::new(vec![AppRule {
                id: "discord".to_string(),
                name: "Discord".to_string(),
                enabled: true,
                match_criteria: MatchCriteria::ExactName {
                    exe_name: "Discord.exe".to_string(),
                },
                include_children: true,
                mode: RouteMode::default(),
            }]),
            apps: vec![RunningApp {
                exe_name: "Game.exe".to_string(),
                exe_path: r"C:\Games\Game.exe".to_string(),
                pids: vec![7],
                matched_rule_id: None,
                has_rule: false,
            }],
            version: 0,
        };
        let (_menu, actions) = build_menu(&state);
        // Toggle + rule toggle + add-app + autotune + stop + exit = 6 items.
        assert_eq!(actions.len(), 6);
        assert!(actions
            .values()
            .any(|a| matches!(a, MenuAction::RunAutoTune)));
        assert!(actions.values().any(|a| matches!(a, MenuAction::ExitTray)));
        assert!(actions
            .values()
            .any(|a| matches!(a, MenuAction::AddApp { exe_name } if exe_name == "Game.exe")));
        assert!(state.status_text().contains("Aktif"));
        assert!(state.status_text().contains("WinDivert"));
        assert!(state.status_text().contains("14 paket"));
    }
}
