//! Shared engine runtime used identically by console mode and Windows
//! Service mode (AGENTS.md: one core runner, no duplicated lifecycle).
//!
//! Owns the live config, the process tracker, the (mock, Phase 0/1)
//! capture handle, and the named-pipe server state. All request handling
//! lives in [`EngineState::handle_request`] so it is unit-testable without
//! sockets.

use crate::autotune::{AutoHealState, AutoTuneEvent, NetworkWatcher, ProfileCache};
use crate::capture::{CaptureLayer, MockPacketCapture, PacketCapture};
use crate::diag::{DiagLog, FileLogMode};
use crate::dns::{self, DnsResolver, DnsStatus};
use crate::flow::{CaptureOpenOpts, FlowTable};
#[cfg(unix)]
use crate::ipc_unix::PipeServer;
#[cfg(unix)]
use crate::linux_net::NfqueueCapture;
#[cfg(windows)]
use crate::pipe_server::PipeServer;
use crate::shutdown::{install_ctrlc_handler, ShutdownSignal};
use crate::tracker::ProcessTracker;
#[cfg(windows)]
use crate::windivert::WindivertCapture;
use byproc_core::{
    AppConfig, DpiProfile, Request, Response, RouteMode, RuleMatcher, ENGINE_PIPE_NAME,
    PROTOCOL_VERSION,
};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Explicit config path (`--config`); `None` = default resolution.
    pub config: Option<PathBuf>,
    pub pipe_name: String,
    /// Phase 1: informational only — tracker and IPC stay live in dry-run
    /// (smoke tests drive them), capture remains the mock either way.
    pub dry_run: bool,
    /// Install the console Ctrl+C handler (console mode only; the SCM
    /// control handler plays this role in service mode).
    pub install_ctrlc: bool,
    /// Directory containing `WinDivert.dll` (live capture only).
    /// `None` = executable directory, then `./vendor/windivert/`.
    pub windivert_dir: Option<PathBuf>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            config: None,
            pipe_name: ENGINE_PIPE_NAME.to_string(),
            dry_run: false,
            install_ctrlc: true,
            windivert_dir: None,
        }
    }
}

/// Which capture implementation backs the engine. `--dry-run` selects the
/// mock; live mode selects `WinDivert` on Windows or `nftables`+`NFQUEUE` on Linux
/// (opened lazily by `acquire` so missing privileges never prevent startup).
pub enum CaptureBackend {
    Mock(Arc<Mutex<MockPacketCapture>>),
    #[cfg(windows)]
    WinDivert {
        dll_dir: Option<PathBuf>,
        tracker: Arc<dyn ProcessTracker>,
        capture: Option<WindivertCapture>,
        filter_applied: Option<(bool, bool)>,
    },
    #[cfg(unix)]
    Nfqueue {
        tracker: Arc<dyn ProcessTracker>,
        capture: Option<NfqueueCapture>,
        filter_applied: Option<(bool, bool)>,
    },
}

impl std::fmt::Debug for CaptureBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mock(_) => write!(f, "CaptureBackend::Mock"),
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => {
                write!(f, "CaptureBackend::WinDivert(active={})", capture.is_some())
            }
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => {
                write!(f, "CaptureBackend::Nfqueue(active={})", capture.is_some())
            }
        }
    }
}

impl CaptureBackend {
    pub fn mock(capture: Arc<Mutex<MockPacketCapture>>) -> Self {
        Self::Mock(capture)
    }

    #[cfg(windows)]
    pub fn windivert(dll_dir: Option<PathBuf>, tracker: Arc<dyn ProcessTracker>) -> Self {
        Self::WinDivert {
            dll_dir,
            tracker,
            capture: None,
            filter_applied: None,
        }
    }

    #[cfg(unix)]
    pub fn nfqueue(tracker: Arc<dyn ProcessTracker>) -> Self {
        Self::Nfqueue {
            tracker,
            capture: None,
            filter_applied: None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Mock(_) => "mock",
            #[cfg(windows)]
            Self::WinDivert { .. } => "windivert",
            #[cfg(unix)]
            Self::Nfqueue { .. } => "nfqueue",
        }
    }

    pub fn acquire(&mut self, opts: CaptureOpenOpts) -> Result<(), String> {
        match self {
            Self::Mock(capture) => {
                drop(opts);
                let mut mock = lock_mock(capture);
                if !mock.is_active() {
                    mock.start(&[CaptureLayer::Flow, CaptureLayer::Network])?;
                }
                Ok(())
            }
            #[cfg(windows)]
            Self::WinDivert {
                dll_dir,
                tracker,
                capture,
                filter_applied,
            } => {
                if capture.is_none() {
                    let flags = (opts.udp_fake_active, opts.dns_active);
                    let opened =
                        WindivertCapture::open(dll_dir.as_deref(), Arc::clone(tracker), opts)?;
                    *capture = Some(opened);
                    *filter_applied = Some(flags);
                }
                Ok(())
            }
            #[cfg(unix)]
            Self::Nfqueue {
                tracker,
                capture,
                filter_applied,
            } => {
                if capture.is_none() {
                    let flags = (opts.udp_fake_active, opts.dns_active);
                    let opened = NfqueueCapture::open(Arc::clone(tracker), &opts)?;
                    *capture = Some(opened);
                    *filter_applied = Some(flags);
                }
                Ok(())
            }
        }
    }

    /// True when a live capture was opened with a different filter shape
    /// than (`udp_fake_active`, `dns_active`) and must reopen.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the two dynamic NETWORK filter branches"
    )]
    pub fn needs_reopen(&self, udp_fake_active: bool, dns_active: bool) -> bool {
        match self {
            Self::Mock(_) => false,
            #[cfg(windows)]
            Self::WinDivert {
                capture,
                filter_applied,
                ..
            } => capture.is_some() && *filter_applied != Some((udp_fake_active, dns_active)),
            #[cfg(unix)]
            Self::Nfqueue {
                capture,
                filter_applied,
                ..
            } => capture.is_some() && *filter_applied != Some((udp_fake_active, dns_active)),
        }
    }

    pub fn is_windivert(&self) -> bool {
        #[cfg(windows)]
        {
            matches!(self, Self::WinDivert { .. })
        }
        #[cfg(unix)]
        {
            matches!(self, Self::Nfqueue { .. })
        }
    }

    pub fn flow_table(&self) -> Option<Arc<FlowTable>> {
        match self {
            Self::Mock(_) => None,
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => capture.as_ref().map(WindivertCapture::flow_table),
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => capture.as_ref().map(NfqueueCapture::flow_table),
        }
    }

    pub fn release(&mut self) {
        match self {
            Self::Mock(capture) => {
                lock_mock(capture).stop();
            }
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => {
                // Dropping the capture runs the ordered teardown:
                // shutdown -> join -> close -> idle-driver stop attempt.
                drop(capture.take());
            }
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => {
                // Dropping NfqueueCapture joins the worker and deletes `table inet byproc`.
                drop(capture.take());
            }
        }
    }

    pub fn is_active(&self) -> bool {
        match self {
            Self::Mock(capture) => lock_mock(capture).is_active(),
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => capture.is_some(),
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => capture.is_some(),
        }
    }

    pub fn unmatched_passthrough(&self) -> u64 {
        match self {
            Self::Mock(_) => 0,
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => capture
                .as_ref()
                .map_or(0, WindivertCapture::unmatched_passthrough),
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => capture
                .as_ref()
                .map_or(0, NfqueueCapture::unmatched_passthrough),
        }
    }

    pub fn flow_counts(&self) -> HashMap<String, usize> {
        match self {
            Self::Mock(_) => HashMap::new(),
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => capture
                .as_ref()
                .map_or_else(HashMap::new, WindivertCapture::active_flows_by_rule),
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => capture
                .as_ref()
                .map_or_else(HashMap::new, NfqueueCapture::active_flows_by_rule),
        }
    }

    /// `rule_id` -> (`packets_modified`, `quic_dropped`, `udp_fakes`, `send_failures`)
    pub fn rule_counters(&self) -> HashMap<String, (u64, u64, u64, u64)> {
        match self {
            Self::Mock(_) => HashMap::new(),
            #[cfg(windows)]
            Self::WinDivert { capture, .. } => capture
                .as_ref()
                .map_or_else(HashMap::new, WindivertCapture::rule_counters),
            #[cfg(unix)]
            Self::Nfqueue { capture, .. } => capture
                .as_ref()
                .map_or_else(HashMap::new, NfqueueCapture::rule_counters),
        }
    }
}

fn lock_string(slot: &Mutex<String>) -> std::sync::MutexGuard<'_, String> {
    match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_mock(
    capture: &Arc<Mutex<MockPacketCapture>>,
) -> std::sync::MutexGuard<'_, MockPacketCapture> {
    match capture.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Default config location: `%APPDATA%\Byproc\config.toml`, falling back
/// to `%ProgramData%\Byproc\config.toml` when only the latter exists
/// (typical for the SYSTEM service account). `--config` always wins.
pub fn resolve_config_path(arg: Option<&Path>) -> PathBuf {
    if let Some(p) = arg {
        return p.to_path_buf();
    }
    #[cfg(windows)]
    let (primary, fallback) = (
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|d| d.join("Byproc").join("config.toml")),
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .map(|d| d.join("Byproc").join("config.toml")),
    );
    #[cfg(unix)]
    let (primary, fallback) = (
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|h| h.join(".config"))
            })
            .map(|d| d.join("byproc").join("config.toml")),
        Some(crate::linux_service::etc_config_path()),
    );
    match (&primary, &fallback) {
        (Some(a), _) if a.exists() => a.clone(),
        (_, Some(p)) if p.exists() => p.clone(),
        (Some(a), _) => a.clone(),
        (_, Some(p)) => p.clone(),
        _ => PathBuf::from("config.toml"),
    }
}

/// Load config from `path`.
/// - Explicit path (`must_exist`): missing/invalid file is a hard error —
///   the user asked for that exact file.
/// - Default-resolved path: missing file yields an empty config (with a
///   warning) so first run works before any file exists; a present but
///   invalid file is still a hard error.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "distinguishes an explicit --config path from a default-resolved one at the two call sites"
)]
pub fn load_config_file(path: &Path, must_exist: bool) -> Result<AppConfig, Box<dyn Error>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(AppConfig::from_toml_str(&text)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !must_exist => {
            warn!(
                path = %path.display(),
                "no config file found; using empty config (0 rules)"
            );
            Ok(AppConfig::default())
        }
        Err(e) => Err(Box::new(e)),
    }
}

/// Crash-safe persistence: write a temp sibling, flush, rename over the
/// target. A crash mid-write can never leave a half-written file.
pub fn atomic_write_text(path: &Path, text: &str) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = path.file_name().map_or_else(
        || "config.toml".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let tmp = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    let write_result = (|| -> Result<(), Box<dyn Error>> {
        use std::io::Write;
        let mut file = fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn atomic_write_config(path: &Path, config: &AppConfig) -> Result<(), Box<dyn Error>> {
    let serialized = config.to_toml_string()?;
    atomic_write_text(path, &serialized)
}

fn validate_config(config: &AppConfig) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for rule in &config.rules {
        if rule.id.trim().is_empty() {
            return Err("rule id must not be empty".to_string());
        }
        if rule.name.trim().is_empty() {
            return Err(format!("rule '{}' has an empty name", rule.id));
        }
        if !seen.insert(rule.id.clone()) {
            return Err(format!("duplicate rule id '{}'", rule.id));
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
struct AutoTuneProgress {
    running: bool,
    step: usize,
    total: usize,
    current: String,
    started_at: Option<Instant>,
    last_elapsed_ms: u64,
}

impl AutoTuneProgress {
    fn elapsed_ms(&self) -> u64 {
        if self.running {
            self.started_at.map_or(0, |t| {
                u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
            })
        } else {
            self.last_elapsed_ms
        }
    }
}

pub struct EngineState {
    config_path: PathBuf,
    config: RwLock<AppConfig>,
    tracker: Arc<dyn ProcessTracker>,
    capture: Mutex<CaptureBackend>,
    enabled: std::sync::atomic::AtomicBool,
    started_at: Instant,
    shutdown_tx: Sender<()>,
    dns_resolver: Arc<DnsResolver>,
    dns_status: Mutex<DnsStatus>,
    known_clean_dns_ips: Mutex<Vec<std::net::IpAddr>>,
    active_profile_name: Mutex<String>,
    last_diagnosis: Mutex<String>,
    network_cache: ProfileCache,
    diag: Arc<DiagLog>,
    autotune_progress: Arc<Mutex<AutoTuneProgress>>,
}

impl std::fmt::Debug for EngineState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineState")
            .field("config_path", &self.config_path)
            .field(
                "enabled",
                &self.enabled.load(std::sync::atomic::Ordering::SeqCst),
            )
            .field("capture_active", &self.capture_active())
            .finish_non_exhaustive()
    }
}

impl EngineState {
    pub fn new(
        config_path: PathBuf,
        config: AppConfig,
        tracker: Arc<dyn ProcessTracker>,
        capture: CaptureBackend,
        shutdown_tx: Sender<()>,
        dns_status: DnsStatus,
        active_profile_name: String,
    ) -> Self {
        let cache_path = match config_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("network_profiles.toml"),
            _ => PathBuf::from("network_profiles.toml"),
        };
        let log_path = match config_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("engine.log"),
            _ => PathBuf::from("engine.log"),
        };
        let diag = Arc::new(DiagLog::with_file_mode(
            Some(log_path),
            FileLogMode::from(config.diagnostics_log),
        ));
        diag.info(format!(
            "engine initialized: config={} rules={} dns={} profile={}",
            config_path.display(),
            config.rules.len(),
            dns_status.as_str(),
            if active_profile_name.is_empty() {
                "-"
            } else {
                active_profile_name.as_str()
            }
        ));
        Self {
            config_path,
            config: RwLock::new(config),
            tracker,
            capture: Mutex::new(capture),
            enabled: std::sync::atomic::AtomicBool::new(true),
            started_at: Instant::now(),
            shutdown_tx,
            dns_resolver: Arc::new(DnsResolver::new()),
            dns_status: Mutex::new(dns_status),
            known_clean_dns_ips: Mutex::new(Vec::new()),
            active_profile_name: Mutex::new(active_profile_name),
            last_diagnosis: Mutex::new(String::new()),
            network_cache: ProfileCache::new(cache_path),
            diag,
            autotune_progress: Arc::new(Mutex::new(AutoTuneProgress::default())),
        }
    }

    fn read_config(&self) -> std::sync::RwLockReadGuard<'_, AppConfig> {
        match self.config.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_backend(&self) -> std::sync::MutexGuard<'_, CaptureBackend> {
        match self.capture.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn dns_status(&self) -> DnsStatus {
        match self.dns_status.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn desired_filter_flags(&self) -> (bool, bool) {
        let config = self.read_config();
        let udp_any =
            config.rules.iter().filter(|r| r.enabled).any(
                |r| matches!(&r.mode, RouteMode::DpiBypass(profile) if profile.udp_fake.enabled),
            );
        (udp_any, self.dns_status().needs_recovery())
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "mirrors the two dynamic NETWORK filter branches"
    )]
    fn make_open_opts(&self, udp_fake_active: bool, dns_active: bool) -> CaptureOpenOpts {
        #[cfg(windows)]
        let (dns_tx, dns_rx) = if dns_active {
            let (tx, rx) = std::sync::mpsc::sync_channel(256);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        CaptureOpenOpts {
            udp_fake_active,
            dns_active,
            #[cfg(windows)]
            dns_tx,
            #[cfg(windows)]
            dns_rx,
            dns_resolver: if dns_active {
                Some(Arc::clone(&self.dns_resolver))
            } else {
                None
            },
            diag: Some(Arc::clone(&self.diag)),
        }
    }

    pub fn capture_active(&self) -> bool {
        self.lock_backend().is_active()
    }

    /// Acquire/release the capture handle so that it is held **iff** the
    /// engine is enabled and at least one rule is enabled. Releasing is
    /// the zero-footprint state (`WinDivert` handles fully closed, driver
    /// asked to stop). Acquire failures (missing DLL, no admin rights) are
    /// logged loudly; the engine keeps serving IPC without capture.
    pub fn reconcile_capture(&self) {
        let any_enabled = self.read_config().rules.iter().any(|r| r.enabled);
        let desired = self.enabled.load(std::sync::atomic::Ordering::SeqCst) && any_enabled;
        let (udp_any, dns_active) = self.desired_filter_flags();
        let mut backend = self.lock_backend();
        if desired && backend.needs_reopen(udp_any, dns_active) {
            // Filter shape changed (UDP/DNS branches): reopen cleanly.
            backend.release();
        }
        let was_active = backend.is_active();
        if desired && !was_active {
            let opts = self.make_open_opts(udp_any, dns_active);
            match backend.acquire(opts) {
                Ok(()) => {
                    info!(backend = %backend.name(), "capture acquired");
                    self.diag
                        .info(format!("capture acquired: backend={}", backend.name()));
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        backend = %backend.name(),
                        "capture unavailable; engine continues without capture \
                         (check WinDivert.dll placement and Administrator rights)"
                    );
                    self.diag.error(format!(
                        "capture open failed (backend={}): {e}",
                        backend.name()
                    ));
                }
            }
        } else if !desired && was_active {
            backend.release();
            info!(backend = %backend.name(), "capture released (zero footprint)");
            self.diag.info(format!(
                "capture released ({}): zero footprint",
                backend.name()
            ));
        }
    }

    pub fn release_capture(&self) {
        let mut backend = self.lock_backend();
        if backend.is_active() {
            backend.release();
            info!("capture released on shutdown");
        }
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }

    /// Replace every `DpiBypass` rule profile with `profile`, persist
    /// atomically, refresh the matcher, and reconcile capture.
    pub fn apply_profile(&self, name: &str, profile: &DpiProfile) {
        let mut config = self.read_config().clone();
        for rule in &mut config.rules {
            if let RouteMode::DpiBypass(current) = &mut rule.mode {
                *current = profile.clone();
            }
        }
        if let Err(e) = atomic_write_config(&self.config_path, &config) {
            warn!(error = %e, "failed to persist auto-tuned profile");
            return;
        }
        {
            let mut slot = match self.config.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *slot = config.clone();
        }
        self.tracker.set_rules(&config);
        *lock_string(&self.active_profile_name) = name.to_string();
        self.reconcile_capture();
    }

    fn lock_progress(&self) -> std::sync::MutexGuard<'_, AutoTuneProgress> {
        match self.autotune_progress.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// Replace only `rule_id`'s `DpiBypass` profile, persist atomically,
    /// and reconcile capture. Other rules keep their independent profiles.
    pub fn apply_profile_for_rule(&self, rule_id: &str, name: &str, profile: &DpiProfile) {
        let mut config = self.read_config().clone();
        let mut matched = false;
        for rule in &mut config.rules {
            if rule.id == rule_id {
                if let RouteMode::DpiBypass(current) = &mut rule.mode {
                    *current = profile.clone();
                    matched = true;
                }
            }
        }
        if !matched {
            return;
        }
        if let Err(e) = atomic_write_config(&self.config_path, &config) {
            warn!(error = %e, rule_id = %rule_id, "failed to persist per-rule profile");
            return;
        }
        {
            let mut slot = match self.config.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *slot = config.clone();
        }
        self.tracker.set_rules(&config);
        self.reconcile_capture();
        self.diag.info(format!(
            "per-rule profile applied: rule={rule_id} profile={name}"
        ));
    }

    /// Start Auto-Tune targeting a single rule (`target_rule = Some(id)`) or
    /// all `DpiBypass` rules (`None`).
    pub fn start_autotune_async_for(self: &Arc<Self>, target_rule: Option<String>) -> String {
        {
            let mut prog = self.lock_progress();
            if prog.running {
                return "Auto-Tune zaten çalışıyor...".to_string();
            }
            prog.running = true;
            prog.step = 0;
            prog.total = crate::autotune::strategy_ladder().len();
            prog.current = "Bağlantı sınıflandırılıyor...".to_string();
            prog.started_at = Some(Instant::now());
            prog.last_elapsed_ms = 0;
        }
        let cloned = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("byproc-autotune".to_string())
            .spawn(move || {
                let summary = cloned.run_autotune_tracked(target_rule.as_deref());
                lock_string(&cloned.last_diagnosis).clone_from(&summary);
                cloned.diag.info(format!("Auto-Tune done: {summary}"));
            });
        if let Err(e) = spawned {
            let mut prog = self.lock_progress();
            prog.running = false;
            let msg = format!("Auto-Tune thread başlatılamadı: {e}");
            self.diag.error(&msg);
            return msg;
        }
        "Auto-Tune başlatıldı...".to_string()
    }

    /// Start Auto-Tune on a background thread if not already running so IPC
    /// callers (the native UI) never block and can poll live progress.
    pub fn start_autotune_async(self: &Arc<Self>) -> String {
        self.start_autotune_async_for(None)
    }

    /// Run classification + probe ladder now; applies and caches a winner.
    pub fn run_autotune_now(&self) -> String {
        {
            let mut prog = self.lock_progress();
            if prog.running {
                return "Auto-Tune zaten çalışıyor...".to_string();
            }
            prog.running = true;
            prog.step = 0;
            prog.total = crate::autotune::strategy_ladder().len();
            prog.current = "Bağlantı sınıflandırılıyor...".to_string();
            prog.started_at = Some(Instant::now());
            prog.last_elapsed_ms = 0;
        }
        let summary = self.run_autotune_tracked(None);
        lock_string(&self.last_diagnosis).clone_from(&summary);
        self.diag.info(format!("Auto-Tune done: {summary}"));
        summary
    }

    fn run_autotune_tracked(&self, target_rule: Option<&str>) -> String {
        let summary = self.run_autotune_inner(target_rule);
        let mut prog = self.lock_progress();
        prog.last_elapsed_ms = prog.started_at.map_or(0, |t| {
            u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
        });
        prog.running = false;
        prog.current = String::new();
        summary
    }

    fn resolve_autotune_targets(
        &self,
    ) -> Result<
        (
            std::net::IpAddr,
            Vec<crate::autotune::ProbeTarget>,
            Option<crate::autotune::ProbeTarget>,
        ),
        String,
    > {
        let resolve_host = |host: &str| -> Vec<std::net::IpAddr> {
            if self.dns_status().needs_recovery() {
                self.dns_resolver.resolve(host)
            } else {
                dns::system_resolve(host)
            }
        };
        let ips = resolve_host(crate::autotune::PROBE_TARGET_HOST);
        let Some(ip) = ips
            .iter()
            .copied()
            .find(std::net::IpAddr::is_ipv4)
            .or_else(|| ips.first().copied())
        else {
            return Err(format!(
                "auto-tune: could not resolve {}",
                crate::autotune::PROBE_TARGET_HOST
            ));
        };
        let mut confirm_targets = Vec::new();
        for host in crate::autotune::PROBE_CONFIRM_HOSTS {
            let host_ips = resolve_host(host);
            if let Some(target_ip) = host_ips
                .iter()
                .copied()
                .find(std::net::IpAddr::is_ipv4)
                .or_else(|| host_ips.first().copied())
            {
                confirm_targets.push(crate::autotune::ProbeTarget {
                    host,
                    ip: target_ip,
                });
            } else {
                self.diag
                    .warn(format!("auto-tune: could not resolve confirm host {host}"));
            }
        }
        let ipv6_target = ips
            .iter()
            .copied()
            .find(std::net::IpAddr::is_ipv6)
            .map(|v6| crate::autotune::ProbeTarget {
                host: crate::autotune::PROBE_TARGET_HOST,
                ip: v6,
            });
        Ok((ip, confirm_targets, ipv6_target))
    }

    fn record_autotune_event(&self, event: AutoTuneEvent) {
        match event {
            AutoTuneEvent::Diagnosed { detail, .. } => {
                self.diag.info(format!("Auto-Tune diagnosis: {detail}"));
            }
            AutoTuneEvent::Testing { step, total, name } => {
                let mut prog = self.lock_progress();
                prog.step = step;
                prog.total = total;
                prog.current = name.to_string();
            }
            AutoTuneEvent::CandidateDone {
                step,
                total,
                name,
                passed,
                detail,
            } => {
                let tag = if passed { "PASS" } else { "FAIL" };
                self.diag
                    .info(format!("[{step}/{total}] {name}: {tag} — {detail}"));
            }
            AutoTuneEvent::Ipv6Check { passed, detail } => {
                let tag = if passed { "PASS" } else { "INFO" };
                self.diag.info(format!("IPv6 check [{tag}]: {detail}"));
            }
        }
    }

    fn run_autotune_inner(&self, target_rule: Option<&str>) -> String {
        let table = {
            let backend = self.lock_backend();
            backend.flow_table()
        };
        let Some(table) = table else {
            let msg = "auto-tune unavailable: live WinDivert backend required".to_string();
            self.diag.warn(&msg);
            return msg;
        };
        let (ip, confirm_targets, ipv6_target) = match self.resolve_autotune_targets() {
            Ok(resolved) => resolved,
            Err(msg) => {
                self.diag.error(&msg);
                return msg;
            }
        };
        let confirm_desc = if confirm_targets.is_empty() {
            "-".to_string()
        } else {
            confirm_targets
                .iter()
                .map(|t| format!("{} ({})", t.host, t.ip))
                .collect::<Vec<_>>()
                .join(", ")
        };
        self.diag.info(format!(
            "Auto-Tune started: target={} ({ip}) confirm=[{confirm_desc}] ipv6={}",
            crate::autotune::PROBE_TARGET_HOST,
            ipv6_target
                .as_ref()
                .map_or_else(|| "none".to_string(), |t| t.ip.to_string())
        ));
        let outcome = crate::autotune::run_autotune_multi_with_progress(
            &table,
            ip,
            &confirm_targets,
            ipv6_target.as_ref(),
            |event| self.record_autotune_event(event),
        );
        match outcome.diagnosis {
            crate::autotune::Diagnosis::NoDpiNeeded => {
                "no DPI detected on discord.com (no profile needed)".to_string()
            }
            crate::autotune::Diagnosis::IpBlocked => {
                "discord.com IP blocked at TCP level (tunnel required; DPI desync cannot help)"
                    .to_string()
            }
            crate::autotune::Diagnosis::SniDpi => {
                match (outcome.winner_name, outcome.winner_profile) {
                    (Some(name), Some(mut profile)) => {
                        self.maybe_configure_quic_policy(ip, &mut profile);
                        self.maybe_configure_udp_fake(&mut profile);
                        if let Some(rule_id) = target_rule {
                            self.apply_profile_for_rule(rule_id, name, &profile);
                        } else {
                            self.apply_profile(name, &profile);
                            let fingerprint = crate::autotune::network_fingerprint();
                            self.network_cache.store(&fingerprint, name, &profile);
                        }
                        format!(
                            "SNI DPI blocked; winner {name} in {}ms (quic={:?}, udp_fake={}, tried: {})",
                            outcome.elapsed_ms,
                            profile.quic_policy,
                            profile.udp_fake.enabled,
                            outcome.tried.join(", ")
                        )
                    }
                    _ => format!(
                        "SNI DPI present; no ladder profile passed (tried: {})",
                        outcome.tried.join(", ")
                    ),
                }
            }
        }
    }

    fn maybe_configure_quic_policy(&self, ip: std::net::IpAddr, profile: &mut DpiProfile) {
        let reachable = crate::autotune::probe_quic_reachable(
            ip,
            crate::autotune::PROBE_PORT,
            std::time::Duration::from_millis(500),
        );
        // Under active SNI DPI, a GREASE Version Negotiation probe carries NO
        // SNI and can sail past middleboxes that still drop real QUIC Initials.
        // Log the observation for diagnostics, but keep DropInitial safe.
        profile.quic_policy = byproc_core::QuicPolicy::DropInitial;
        if reachable {
            self.diag.info(format!(
                "QUIC probe: VN reachable ({ip}:443) — keeping drop_initial under active SNI DPI"
            ));
        } else {
            self.diag.info(format!(
                "QUIC probe: BLOCKED/TIMEOUT ({ip}:443) -> quic_policy=drop_initial"
            ));
        }
    }

    fn maybe_configure_udp_fake(&self, profile: &mut DpiProfile) {
        let ips = if self.dns_status().needs_recovery() {
            self.dns_resolver.resolve(crate::autotune::STUN_PROBE_HOST)
        } else {
            dns::system_resolve(crate::autotune::STUN_PROBE_HOST)
        };
        let Some(stun_ip) = ips
            .iter()
            .copied()
            .find(std::net::IpAddr::is_ipv4)
            .or_else(|| ips.first().copied())
        else {
            self.diag
                .info("UDP/STUN check skipped (could not resolve STUN host); udp_fake off");
            return;
        };
        let ok = crate::autotune::probe_udp_stun(
            stun_ip,
            crate::autotune::STUN_PROBE_PORT,
            std::time::Duration::from_millis(700),
        );
        let outcome = if ok {
            crate::autotune::UdpStunOutcome::Reachable
        } else {
            crate::autotune::UdpStunOutcome::Blocked
        };
        crate::autotune::apply_udp_fake_decision(profile, outcome);
        if ok {
            self.diag.info(format!(
                "UDP/STUN check: PASS ({stun_ip}:{}) -> udp_fake off",
                crate::autotune::STUN_PROBE_PORT
            ));
        } else {
            self.diag.warn(format!(
                "UDP/STUN check: TIMEOUT ({stun_ip}:{}) -> enabling lightweight udp_fake (auto_ttl, first=2, repeats=2)",
                crate::autotune::STUN_PROBE_PORT
            ));
        }
    }

    /// Store the latest verified clean `DoH` IPs for mid-session DNS drift checks.
    pub fn set_known_clean_dns_ips(&self, ips: Vec<std::net::IpAddr>) {
        let mut slot = match self.known_clean_dns_ips.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *slot = ips;
    }

    /// One low-overhead Auto-Heal check: catches mid-session DNS poisoning and
    /// consecutive DPI profile failures without touching any unlisted app/game.
    pub fn run_autoheal_tick(&self, heal: &mut AutoHealState) {
        if !self.enabled.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if self.lock_progress().running {
            return;
        }
        let (dns_mode, active_profile) = {
            let cfg = self.read_config();
            let profile = cfg.rules.iter().find_map(|r| {
                if !r.enabled {
                    return None;
                }
                match &r.mode {
                    RouteMode::DpiBypass(p) => Some(p.clone()),
                    _ => None,
                }
            });
            (cfg.dns_mode, profile)
        };
        let Some(profile) = active_profile else {
            return;
        };
        // 1. Mid-session DNS poisoning detection (local OS cache check first).
        if dns_mode == byproc_core::DnsMode::Auto && self.dns_status() == DnsStatus::Clean {
            let known_clean = match self.known_clean_dns_ips.lock() {
                Ok(g) => g.clone(),
                Err(p) => p.into_inner().clone(),
            };
            let system_ips = dns::system_resolve(crate::autotune::PROBE_TARGET_HOST);
            if crate::autotune::should_recheck_dns(&system_ips, &known_clean) {
                let dns_diag =
                    dns::classify_dns_detail(crate::autotune::PROBE_TARGET_HOST, dns_mode);
                if dns_diag.status == DnsStatus::AutoDohActive {
                    self.diag.warn(format!(
                        "Auto-Heal: DNS poisoning detected mid-session -> {}",
                        dns_diag.format_log(crate::autotune::PROBE_TARGET_HOST)
                    ));
                    match self.dns_status.lock() {
                        Ok(mut g) => *g = dns_diag.status,
                        Err(p) => *p.into_inner() = dns_diag.status,
                    }
                    self.reconcile_capture();
                    let flushed = dns::flush_system_dns_cache();
                    self.diag
                        .info(format!("Auto-Heal: DNS cache flush ok={flushed}"));
                } else if !dns_diag.doh_ips.is_empty() {
                    self.set_known_clean_dns_ips(dns_diag.doh_ips);
                }
            }
        }
        // 2. Isolated single-socket DPI health probe (__probe__ flow only).
        let Some(table) = self.lock_backend().flow_table() else {
            return;
        };
        let ips = if self.dns_status().needs_recovery() {
            self.dns_resolver
                .resolve(crate::autotune::PROBE_TARGET_HOST)
        } else {
            dns::system_resolve(crate::autotune::PROBE_TARGET_HOST)
        };
        let Some(ip) = ips
            .iter()
            .copied()
            .find(std::net::IpAddr::is_ipv4)
            .or_else(|| ips.first().copied())
        else {
            return;
        };
        let detail =
            crate::autotune::probe_once_detail(&table, &profile, ip, crate::autotune::PROBE_PORT);
        let should_heal = if detail.passed() {
            heal.record_pass();
            false
        } else {
            heal.record_failure(Instant::now())
        };
        if should_heal {
            let current = lock_string(&self.active_profile_name).clone();
            self.diag.warn(format!(
                "Auto-Heal: profile '{current}' failed 2 consecutive probes ({}) -> re-running Auto-Tune",
                detail.format_short()
            ));
            let summary = self.run_autotune_now();
            info!(diagnosis = %summary, "auto-heal re-tune completed");
        }
    }

    /// Record a diagnostic line in the bounded ring buffer and `engine.log`.
    pub fn log_diag(&self, line: impl AsRef<str>) {
        self.diag.info(line);
    }

    /// Network-change handler (watcher thread): reclassify DNS, then apply
    /// the cached profile for the new fingerprint or re-tune from scratch.
    pub fn on_network_changed(&self) {
        let mode = self.read_config().dns_mode;
        let dns_diag = dns::classify_dns_detail(crate::autotune::PROBE_TARGET_HOST, mode);
        let status = dns_diag.status;
        let dns_line = dns_diag.format_log(crate::autotune::PROBE_TARGET_HOST);
        info!(%dns_line, "DNS path reclassified after network change");
        self.diag.info(dns_line);
        match self.dns_status.lock() {
            Ok(mut guard) => *guard = status,
            Err(poisoned) => *poisoned.into_inner() = status,
        }
        self.reconcile_capture();
        if status.needs_recovery() {
            let flushed = dns::flush_system_dns_cache();
            self.diag.info(format!(
                "DNS cache flush on {}: ok={flushed}",
                status.as_str()
            ));
        }
        let fingerprint = crate::autotune::network_fingerprint();
        if let Some(cached) = self.network_cache.load(&fingerprint) {
            self.apply_profile(&cached.name, &cached.profile);
            *lock_string(&self.last_diagnosis) =
                format!("network changed; cached profile {} applied", cached.name);
        } else {
            let summary = self.run_autotune_now();
            info!(diagnosis = %summary, "network changed; auto-tune completed");
        }
        self.reconcile_capture();
    }

    pub fn handle_request(self: &Arc<Self>, request: &Request) -> Response {
        match request {
            Request::GetStatus => {
                let config = self.read_config();
                // Single lock acquisition for all backend fields: temporaries
                // in a struct literal would otherwise self-deadlock (the first
                // lock guard lives until the end of the literal expression).
                let backend = self.lock_backend();
                let capture_active = backend.is_active();
                let capture_backend = backend.name().to_string();
                let unmatched_passthrough = backend.unmatched_passthrough();
                drop(backend);
                let active_profile_name = lock_string(&self.active_profile_name).clone();
                let dns_status = self.dns_status().as_str().to_string();
                let last_diagnosis = lock_string(&self.last_diagnosis).clone();
                Response::Status {
                    engine_running: self.enabled.load(std::sync::atomic::Ordering::SeqCst),
                    capture_active,
                    capture_backend,
                    unmatched_passthrough,
                    active_profile_name,
                    dns_status,
                    last_diagnosis,
                    rules_count: config.rules.len(),
                    active_rules_count: config.rules.iter().filter(|r| r.enabled).count(),
                    uptime_secs: self.started_at.elapsed().as_secs(),
                    version: PROTOCOL_VERSION.to_string(),
                    engine_version: env!("CARGO_PKG_VERSION").to_string(),
                }
            }
            Request::GetRules => Response::Rules {
                config: self.read_config().clone(),
            },
            Request::ToggleEngine { enabled } => {
                self.enabled
                    .store(*enabled, std::sync::atomic::Ordering::SeqCst);
                self.diag.info(if *enabled {
                    "engine resumed via IPC"
                } else {
                    "engine paused via IPC (WinDivert released)"
                });
                self.reconcile_capture();
                Response::Ack {
                    message: if *enabled {
                        "engine enabled".to_string()
                    } else {
                        "engine paused; capture released".to_string()
                    },
                }
            }
            Request::SetRules { config } => {
                if let Err(e) = validate_config(config) {
                    self.diag.warn(format!("SetRules rejected: {e}"));
                    Response::Error { message: e }
                } else if let Err(e) = atomic_write_config(&self.config_path, config) {
                    self.diag.error(format!("SetRules persist failed: {e}"));
                    Response::Error {
                        message: format!("failed to persist config: {e}"),
                    }
                } else {
                    {
                        let mut slot = match self.config.write() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        *slot = config.clone();
                    }
                    self.tracker.set_rules(config);
                    let prev_file_log = self.diag.file_enabled();
                    if prev_file_log != config.diagnostics_log {
                        if config.diagnostics_log {
                            self.diag.set_file_mode(FileLogMode::Enabled);
                            self.diag.info("diagnostic log file enabled (engine.log)");
                        } else {
                            self.diag.info("diagnostic log file disabled");
                            self.diag.set_file_mode(FileLogMode::Disabled);
                        }
                    }
                    self.diag
                        .info(format!("rules updated ({} rules)", config.rules.len()));
                    self.reconcile_capture();
                    Response::Ack {
                        message: format!("rules updated ({} rules)", config.rules.len()),
                    }
                }
            }
            Request::ListActiveProcesses { include_system } => Response::ActiveProcesses {
                apps: self.tracker.list_running_apps(*include_system),
            },
            Request::GetMetrics => self.build_metrics(),
            Request::GetLogs => self.build_logs_response(),
            Request::RunAutoTune => Response::Ack {
                message: self.start_autotune_async(),
            },
            Request::RunAutoTuneForRule { rule_id } => Response::Ack {
                message: self.start_autotune_async_for(Some(rule_id.clone())),
            },
            Request::Shutdown => {
                self.diag.info("shutdown requested via IPC");
                Response::Ack {
                    message: "shutting down".to_string(),
                }
            }
        }
    }

    fn build_logs_response(&self) -> Response {
        let (running, step, total, current, elapsed_ms) = {
            let prog = self.lock_progress();
            (
                prog.running,
                prog.step,
                prog.total,
                prog.current.clone(),
                prog.elapsed_ms(),
            )
        };
        Response::Logs {
            lines: self.diag.snapshot(),
            autotune_running: running,
            autotune_step: step,
            autotune_total: total,
            autotune_current: current,
            autotune_elapsed_ms: elapsed_ms,
        }
    }

    fn build_metrics(&self) -> Response {
        let config = self.read_config().clone();
        let matcher = RuleMatcher::from_config(&config);
        let sockets = self.tracker.socket_counts_by_pid();
        let mut per_rule: HashMap<String, byproc_core::RuleMetrics> = config
            .rules
            .iter()
            .map(|r| {
                (
                    r.id.clone(),
                    byproc_core::RuleMetrics {
                        rule_id: r.id.clone(),
                        active_processes: 0,
                        tcp_connections: 0,
                        udp_endpoints: 0,
                        active_flows: 0,
                        packets_modified: 0,
                        quic_dropped: 0,
                        udp_fakes_sent: 0,
                        send_failures: 0,
                    },
                )
            })
            .collect();
        for process in self.tracker.snapshot() {
            let ancestors = self.tracker.ancestors_of(process.pid);
            if let Some(rule) = matcher.match_process(&process, &ancestors) {
                if let Some(entry) = per_rule.get_mut(&rule.id) {
                    entry.active_processes += 1;
                    if let Some(counts) = sockets.get(&process.pid) {
                        entry.tcp_connections += counts.tcp;
                        entry.udp_endpoints += counts.udp;
                    }
                }
            }
        }
        // Capture-side counters (live with WinDivert, zero on mock).
        let (total_flows, total_modified, unmatched) = {
            let backend = self.lock_backend();
            let flows = backend.flow_counts();
            let counters = backend.rule_counters();
            merge_capture_counters(&mut per_rule, &flows, &counters);
            let total_flows: u64 = flows.values().map(|v| u64::try_from(*v).unwrap_or(0)).sum();
            let total_modified: u64 = counters.values().map(|(modified, _, _, _)| *modified).sum();
            let unmatched = backend.unmatched_passthrough();
            (total_flows, total_modified, unmatched)
        };
        Response::Metrics {
            per_rule: per_rule.into_values().collect(),
            bypassed_bytes: 0,
            packets_seen: unmatched + total_modified,
            active_flows: total_flows,
        }
    }
}

/// Fold capture-side counters into `per_rule`. Internal ids without a config
/// rule (e.g. the `__probe__` auto-tune flows) still surface as their own
/// entry so probe activity stays observable via `GetMetrics`.
fn merge_capture_counters(
    per_rule: &mut HashMap<String, byproc_core::RuleMetrics>,
    flows: &HashMap<String, usize>,
    counters: &HashMap<String, (u64, u64, u64, u64)>,
) {
    for entry in per_rule.values_mut() {
        entry.active_flows = flows.get(&entry.rule_id).copied().unwrap_or(0);
        if let Some((modified, quic, udp_fakes, failures)) = counters.get(&entry.rule_id) {
            entry.packets_modified = *modified;
            entry.quic_dropped = *quic;
            entry.udp_fakes_sent = *udp_fakes;
            entry.send_failures = *failures;
        }
    }
    for (rule_id, (modified, quic, udp_fakes, failures)) in counters {
        if per_rule.contains_key(rule_id) {
            continue;
        }
        per_rule.insert(
            rule_id.clone(),
            byproc_core::RuleMetrics {
                rule_id: rule_id.clone(),
                active_processes: 0,
                tcp_connections: 0,
                udp_endpoints: 0,
                active_flows: flows.get(rule_id).copied().unwrap_or(0),
                packets_modified: *modified,
                quic_dropped: *quic,
                udp_fakes_sent: *udp_fakes,
                send_failures: *failures,
            },
        );
    }
}

fn preload_cached_profile(config_path: &Path, config: &mut AppConfig) -> (String, bool) {
    let fingerprint = crate::autotune::network_fingerprint();
    let cache_path = match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("network_profiles.toml"),
        _ => PathBuf::from("network_profiles.toml"),
    };
    let profile_cache = ProfileCache::new(cache_path);
    if let Some(cached) = profile_cache.load(&fingerprint) {
        for rule in &mut config.rules {
            if let RouteMode::DpiBypass(current) = &mut rule.mode {
                *current = cached.profile.clone();
            }
        }
        info!(profile = %cached.name, "applied cached network profile");
        (cached.name, true)
    } else {
        (String::new(), false)
    }
}

/// Run the engine until a shutdown signal arrives (Ctrl+C, SCM stop, or an
/// IPC `Shutdown` request — all funnel into the same channel).
fn build_tracker_and_backend(
    opts: &EngineOptions,
    config: &AppConfig,
) -> (Arc<dyn ProcessTracker>, CaptureBackend) {
    #[cfg(windows)]
    let tracker: Arc<dyn ProcessTracker> = Arc::new(crate::tracker::WindowsProcessTracker::new(
        config.rules.clone(),
    ));
    #[cfg(unix)]
    let tracker: Arc<dyn ProcessTracker> = Arc::new(crate::proc_tracker::LinuxProcessTracker::new(
        config.rules.clone(),
    ));
    // --dry-run: mock capture. Live mode: WinDivert on Windows,
    // nftables+NFQUEUE on Linux (opened lazily by reconcile_capture).
    let backend = if opts.dry_run {
        CaptureBackend::mock(Arc::new(Mutex::new(MockPacketCapture::default())))
    } else {
        #[cfg(windows)]
        {
            CaptureBackend::windivert(opts.windivert_dir.clone(), Arc::clone(&tracker))
        }
        #[cfg(unix)]
        {
            CaptureBackend::nfqueue(Arc::clone(&tracker))
        }
    };
    (tracker, backend)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "options and the shutdown signal are consumed by the engine lifecycle"
)]
pub fn run_engine(
    opts: EngineOptions,
    signal: ShutdownSignal,
    shutdown_tx: Sender<()>,
) -> Result<(), Box<dyn Error>> {
    let config_path = resolve_config_path(opts.config.as_deref());
    let mut config = load_config_file(&config_path, opts.config.is_some())?;

    let enabled_count = config.rules.iter().filter(|r| r.enabled).count();
    info!(
        config_version = config.version,
        config_path = %config_path.display(),
        total_rules = config.rules.len(),
        enabled_rules = enabled_count,
        "config loaded"
    );
    for rule in config.rules.iter().filter(|r| r.enabled) {
        info!(
            rule_id = %rule.id,
            rule_name = %rule.name,
            mode = %rule.mode.kind(),
            include_children = rule.include_children,
            "enabled rule"
        );
    }

    // DNS path classification (zero-settings: compare-only in Auto mode).
    let dns_diag = dns::classify_dns_detail(crate::autotune::PROBE_TARGET_HOST, config.dns_mode);
    let dns_status = dns_diag.status;
    let initial_clean_ips = if dns_status == DnsStatus::Clean {
        dns_diag.doh_ips.clone()
    } else {
        Vec::new()
    };
    let dns_log_line = dns_diag.format_log(crate::autotune::PROBE_TARGET_HOST);
    info!(dns_status = %dns_status.as_str(), %dns_log_line, "DNS path classified");

    let (active_profile_name, cache_hit) = preload_cached_profile(&config_path, &mut config);

    if opts.install_ctrlc {
        install_ctrlc_handler(shutdown_tx.clone())?;
    }

    let (tracker, backend) = build_tracker_and_backend(&opts, &config);
    let state = Arc::new(EngineState::new(
        config_path,
        config,
        tracker,
        backend,
        shutdown_tx,
        dns_status,
        active_profile_name,
    ));
    state.set_known_clean_dns_ips(initial_clean_ips);
    state.log_diag(dns_log_line);
    state.reconcile_capture();
    if !opts.dry_run && dns_status.needs_recovery() {
        let flushed = dns::flush_system_dns_cache();
        state.log_diag(format!(
            "DNS cache flush on {}: ok={flushed}",
            dns_status.as_str()
        ));
    }

    let server = PipeServer::start(Arc::clone(&state), &opts.pipe_name)?;
    info!(
        pipe = %opts.pipe_name,
        dry_run = opts.dry_run,
        capture_active = state.capture_active(),
        "engine running; shut down via Ctrl+C, service stop, or IPC Shutdown"
    );

    // Network-change watcher + first-run auto-tune (live backend only).
    let _watcher = if opts.dry_run {
        None
    } else {
        let watch_state = Arc::clone(&state);
        NetworkWatcher::start(move || watch_state.on_network_changed())
    };
    if !opts.dry_run && !cache_hit {
        let tune_state = Arc::clone(&state);
        std::thread::spawn(move || {
            let summary = tune_state.run_autotune_now();
            info!(diagnosis = %summary, "startup auto-tune completed");
        });
    }
    let autoheal = if opts.dry_run {
        None
    } else {
        AutoHealGuard::start(Arc::clone(&state))
    };

    signal.wait();

    drop(autoheal);
    server.stop();
    state.release_capture();
    info!("shutdown complete: pipe closed, capture released, nothing left behind");
    Ok(())
}

const AUTOHEAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(45);

struct AutoHealGuard {
    stop: Arc<std::sync::atomic::AtomicBool>,
    wake_tx: Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AutoHealGuard {
    fn start(state: Arc<EngineState>) -> Option<Self> {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let (wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("byproc-autoheal".to_string())
            .spawn(move || {
                let mut heal = AutoHealState::default();
                while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                    match wake_rx.recv_timeout(AUTOHEAL_INTERVAL) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    state.run_autoheal_tick(&mut heal);
                }
            })
            .ok()?;
        Some(Self {
            stop,
            wake_tx,
            thread: Some(thread),
        })
    }
}

impl Drop for AutoHealGuard {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = self.wake_tx.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use byproc_core::RuleMetrics;
    use std::collections::HashMap;

    fn empty_metrics(rule_id: &str) -> RuleMetrics {
        RuleMetrics {
            rule_id: rule_id.to_string(),
            active_processes: 0,
            tcp_connections: 0,
            udp_endpoints: 0,
            active_flows: 0,
            packets_modified: 0,
            quic_dropped: 0,
            udp_fakes_sent: 0,
            send_failures: 0,
        }
    }

    #[test]
    fn merge_surfaces_internal_probe_counters() {
        let mut per_rule: HashMap<String, RuleMetrics> =
            HashMap::from([("discord".to_string(), empty_metrics("discord"))]);
        let flows: HashMap<String, usize> = HashMap::from([
            ("discord".to_string(), 3usize),
            ("__probe__".to_string(), 1usize),
        ]);
        let counters: HashMap<String, (u64, u64, u64, u64)> = HashMap::from([
            ("discord".to_string(), (7u64, 1u64, 2u64, 0u64)),
            ("__probe__".to_string(), (42u64, 0u64, 0u64, 1u64)),
        ]);
        merge_capture_counters(&mut per_rule, &flows, &counters);
        let discord = &per_rule["discord"];
        assert_eq!(discord.packets_modified, 7);
        assert_eq!(discord.active_flows, 3);
        let probe = per_rule.get("__probe__").expect("probe counters surface");
        assert_eq!(probe.rule_id, "__probe__");
        assert_eq!(probe.packets_modified, 42);
        assert_eq!(probe.send_failures, 1);
        assert_eq!(probe.active_flows, 1);
        assert_eq!(
            per_rule.len(),
            2,
            "config rule updated in place, probe added"
        );
    }

    #[test]
    fn set_rules_toggles_diagnostics_log_file_live() {
        let dir = std::env::temp_dir().join(format!("byproc-rt-diag-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_path = dir.join("config.toml");
        let log_path = dir.join("engine.log");
        let (tx, _rx) = std::sync::mpsc::channel();
        let tracker = Arc::new(crate::tracker::MockProcessTracker::new(
            Vec::new(),
            Vec::new(),
        ));
        let capture = CaptureBackend::mock(Arc::new(Mutex::new(MockPacketCapture::default())));
        let initial_cfg = AppConfig {
            diagnostics_log: false,
            ..AppConfig::default()
        };
        let state = Arc::new(EngineState::new(
            cfg_path,
            initial_cfg,
            tracker,
            capture,
            tx,
            DnsStatus::Off,
            String::new(),
        ));

        assert!(!state.diag.file_enabled());
        assert!(
            !log_path.exists(),
            "engine.log must not be created when diagnostics_log is false"
        );

        let on_cfg = AppConfig {
            diagnostics_log: true,
            ..AppConfig::default()
        };
        let resp = state.handle_request(&Request::SetRules { config: on_cfg });
        assert!(matches!(resp, Response::Ack { .. }));
        assert!(state.diag.file_enabled());
        let written = fs::read_to_string(&log_path).expect("engine.log created on enable");
        assert!(written.contains("diagnostic log file enabled"));

        let off_cfg = AppConfig {
            diagnostics_log: false,
            ..AppConfig::default()
        };
        let resp = state.handle_request(&Request::SetRules { config: off_cfg });
        assert!(matches!(resp, Response::Ack { .. }));
        assert!(!state.diag.file_enabled());
        let after = fs::read_to_string(&log_path).expect("engine.log still readable");
        assert!(after.contains("diagnostic log file disabled"));
        assert_eq!(
            after.matches("rules updated (0 rules)").count(),
            1,
            "disabling diagnostics_log must stop further disk writes"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
