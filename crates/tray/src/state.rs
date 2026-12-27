//! Pure UI state, rule formatting, diagnostics banner logic, and tiny
//! preference persistence (`%APPDATA%\Byproc\ui.toml`). No Win32 calls.

use byproc_core::{
    AppConfig, AppRule, DpiProfile, MatchCriteria, RouteMode, RuleMetrics, RunningApp,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Observed state of the `ByprocService` Windows service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceStateInfo {
    NotInstalled,
    Stopped { exe_path: String },
    Running { exe_path: String },
    Other { exe_path: String },
}

impl ServiceStateInfo {
    pub fn is_installed(&self) -> bool {
        !matches!(self, Self::NotInstalled)
    }

    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    pub fn installed_exe_path(&self) -> Option<&str> {
        match self {
            Self::NotInstalled => None,
            Self::Stopped { exe_path } | Self::Running { exe_path } | Self::Other { exe_path } => {
                if exe_path.is_empty() {
                    None
                } else {
                    Some(exe_path.as_str())
                }
            }
        }
    }
}

/// Observed state of the `WinDivert` kernel driver service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverConflict {
    None,
    /// Another tool's `WinDivert64.sys` (e.g. `SplitWire` / `GoodbyeDPI`) is registered/loaded.
    ForeignDriver {
        path: String,
    },
}

/// Local binary presence beside `Byproc.exe`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalFiles {
    pub engine_exe: Option<PathBuf>,
    pub windivert_dll: bool,
    pub windivert_sys: bool,
}

impl LocalFiles {
    pub fn is_ready(&self) -> bool {
        self.engine_exe.is_some() && self.windivert_dll && self.windivert_sys
    }

    pub fn missing_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.engine_exe.is_none() {
            out.push("byproc-engine.exe");
        }
        if !self.windivert_dll {
            out.push("WinDivert.dll");
        }
        if !self.windivert_sys {
            out.push("WinDivert64.sys");
        }
        out
    }
}

/// Minimal user preference persisted at `%APPDATA%\Byproc\ui.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UiPrefs {
    pub show_tray_icon: bool,
}

impl UiPrefs {
    pub fn default_path() -> PathBuf {
        std::env::var_os("APPDATA")
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
            .join("Byproc")
            .join("ui.toml")
    }

    pub fn parse(text: &str) -> Self {
        let mut prefs = Self::default();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("show_tray_icon") {
                if let Some(val) = rest.trim_start().strip_prefix('=') {
                    prefs.show_tray_icon = val.trim().eq_ignore_ascii_case("true");
                }
            }
        }
        prefs
    }

    pub fn format(self) -> String {
        format!("show_tray_icon = {}\n", self.show_tray_icon)
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|text| Self::parse(&text))
            .unwrap_or_default()
    }

    pub fn save(self, path: &Path) {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let _ = std::fs::write(path, self.format());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerTone {
    None,
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRowSummary {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub is_dpi: bool,
    pub include_children: bool,
    pub mode_tag: &'static str,
    pub criteria: String,
    pub packets_modified: u64,
    pub quic_dropped: u64,
    pub udp_fakes_sent: u64,
    pub send_failures: u64,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent UI snapshot flags mirrored from IPC Status and prefs"
)]
#[derive(Debug, Clone)]
pub struct UiState {
    pub connected: bool,
    pub paused: bool,
    pub capture_active: bool,
    pub capture_backend: String,
    pub active_profile_name: String,
    pub dns_status: String,
    pub last_diagnosis: String,
    pub total_modified: u64,
    pub total_quic_dropped: u64,
    pub total_send_failures: u64,
    pub active_rules: usize,
    pub config: AppConfig,
    pub rule_metrics: HashMap<String, RuleMetrics>,
    pub apps: Vec<RunningApp>,
    pub apps_loading: bool,
    pub service: ServiceStateInfo,
    pub driver_conflict: DriverConflict,
    pub local_files: LocalFiles,
    pub status_message: String,
    pub status_is_error: bool,
    pub show_tray_icon: bool,
    pub auto_scroll_logs: bool,
    pub install_done_notice: bool,
    pub log_lines: Vec<String>,
    pub autotune_running: bool,
    pub autotune_step: usize,
    pub autotune_total: usize,
    pub autotune_current: String,
    pub autotune_elapsed_ms: u64,
    pub ui_version: String,
    pub engine_version: String,
    pub version: u64,
    /// Monotonic counter bumped on optimistic local config edits so an in-flight
    /// poll snapshot from before the edit never snaps UI controls back.
    pub config_epoch: u64,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            connected: false,
            paused: true,
            capture_active: false,
            capture_backend: String::new(),
            active_profile_name: String::new(),
            dns_status: String::new(),
            last_diagnosis: String::new(),
            total_modified: 0,
            total_quic_dropped: 0,
            total_send_failures: 0,
            active_rules: 0,
            config: AppConfig::default(),
            rule_metrics: HashMap::new(),
            apps: Vec::new(),
            apps_loading: false,
            service: ServiceStateInfo::NotInstalled,
            driver_conflict: DriverConflict::None,
            local_files: LocalFiles::default(),
            status_message: String::new(),
            status_is_error: false,
            show_tray_icon: false,
            auto_scroll_logs: true,
            install_done_notice: false,
            log_lines: Vec::new(),
            autotune_running: false,
            autotune_step: 0,
            autotune_total: 20,
            autotune_current: String::new(),
            autotune_elapsed_ms: 0,
            ui_version: env!("CARGO_PKG_VERSION").to_string(),
            engine_version: String::new(),
            version: 0,
            config_epoch: 0,
        }
    }
}

impl UiState {
    /// Short one-line summary for tray tooltip and header line.
    pub fn status_text(&self) -> String {
        if !self.connected {
            return match &self.service {
                ServiceStateInfo::NotInstalled => "Hizmet kurulu değil".to_string(),
                ServiceStateInfo::Stopped { .. } => "Hizmet durdurulmuş".to_string(),
                ServiceStateInfo::Running { .. } => "Hizmete bağlanılıyor...".to_string(),
                ServiceStateInfo::Other { .. } => "Hizmet hazırlanıyor...".to_string(),
            };
        }
        if self.paused {
            return "Duraklatıldı (sürücü kapalı)".to_string();
        }
        let dns = match self.dns_status.as_str() {
            "clean" => "Temiz",
            "auto_doh_active" | "force_doh" => "DoH aktif",
            "off" => "Kapalı",
            _ => "—",
        };
        if self.active_profile_name.is_empty() {
            let backend = match self.capture_backend.as_str() {
                "windivert" => "WinDivert",
                "mock" => "Mock",
                _ => "Beklemede",
            };
            format!(
                "Çalışıyor ({backend}) • {} kural • DNS: {dns} • {} paket",
                self.active_rules, self.total_modified
            )
        } else {
            format!(
                "Çalışıyor (Sessiz) • {} • DNS: {dns} • {} paket",
                self.active_profile_name, self.total_modified
            )
        }
    }

    /// True when the installed `ByprocService` points at a different folder
    /// than the local `byproc-engine.exe`.
    pub fn service_path_mismatch(&self) -> bool {
        let (Some(installed), Some(local)) = (
            self.service.installed_exe_path(),
            self.local_files.engine_exe.as_ref(),
        ) else {
            return false;
        };
        let norm_installed = normalize_exe_from_cmdline(installed);
        let norm_local = local.to_string_lossy().to_ascii_lowercase();
        !norm_installed.is_empty() && norm_installed != norm_local
    }

    /// True when the running UI binary is newer than the installed `ByprocService`
    /// (including pre-v0.2.2 services that report an empty `engine_version`).
    pub fn update_available(&self) -> bool {
        if !self.connected || !self.service.is_installed() || !self.local_files.is_ready() {
            return false;
        }
        if self.engine_version.is_empty() {
            return true;
        }
        is_newer_version(&self.ui_version, &self.engine_version)
    }

    /// Clear live engine fields after disconnect so UI and support reports
    /// never display stale metrics, profile names, or versions.
    pub fn clear_disconnected(&mut self) {
        self.connected = false;
        self.paused = true;
        self.capture_active = false;
        self.capture_backend.clear();
        self.active_profile_name.clear();
        self.dns_status.clear();
        self.last_diagnosis.clear();
        self.total_modified = 0;
        self.total_quic_dropped = 0;
        self.total_send_failures = 0;
        self.active_rules = 0;
        self.rule_metrics.clear();
        self.autotune_running = false;
        self.autotune_step = 0;
        self.autotune_current.clear();
        self.autotune_elapsed_ms = 0;
        self.engine_version.clear();
        self.apps_loading = false;
    }

    /// Return the currently active `DpiProfile` (inherited by newly added rules).
    pub fn active_dpi_profile(&self) -> DpiProfile {
        self.config
            .rules
            .iter()
            .find_map(|r| match &r.mode {
                RouteMode::DpiBypass(p) => Some(p.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Short status label for the header status pill.
    pub fn status_pill_text(&self) -> String {
        if !self.connected {
            return match &self.service {
                ServiceStateInfo::NotInstalled => "Hizmet kurulu değil".to_string(),
                ServiceStateInfo::Stopped { .. } => "Hizmet durdurulmuş".to_string(),
                ServiceStateInfo::Running { .. } => "Bağlanıyor...".to_string(),
                ServiceStateInfo::Other { .. } => "Hazırlanıyor...".to_string(),
            };
        }
        if self.paused {
            return "Duraklatıldı".to_string();
        }
        if self.autotune_running {
            return "Auto-Tune çalışıyor".to_string();
        }
        if self.active_profile_name.is_empty() {
            return format!("Çalışıyor • {} kural", self.active_rules);
        }
        format!("Çalışıyor • {}", self.active_profile_name)
    }

    /// Human-readable DNS status text for the KPI card.
    pub fn dns_label(&self) -> (&'static str, &'static str) {
        if !self.connected {
            return ("—", "hizmet bağlantısı yok");
        }
        match self.dns_status.as_str() {
            "clean" => ("Temiz", "sistem DNS doğrulandı"),
            "auto_doh_active" => ("DoH Aktif", "otomatik DNS kurtarma"),
            "force_doh" => ("DoH Zorlu", "tüm DNS şifreli çözülüyor"),
            "off" => ("Kapalı", "DNS müdahalesi kapalı"),
            _ => ("Beklemede", "henüz sınıflandırılmadı"),
        }
    }

    /// Structured banner `(tone, text)` for the top notification strip.
    pub fn warning_banner(&self) -> (BannerTone, String) {
        if !self.local_files.is_ready() {
            let missing = self.local_files.missing_names().join(", ");
            return (
                BannerTone::Error,
                format!("Eksik dosya: {missing}. Bu dosyaları Byproc.exe ile aynı klasöre koyun."),
            );
        }
        if let DriverConflict::ForeignDriver { path } = &self.driver_conflict {
            return (
                BannerTone::Warning,
                format!(
                    "Farklı bir WinDivert yüklü ({path}). Sağdaki \"Çakışmayı Çöz\" ile temizleyin."
                ),
            );
        }
        if self.update_available() {
            let cur = if self.engine_version.is_empty() {
                "eski sürüm".to_string()
            } else {
                format!("v{}", self.engine_version)
            };
            return (
                BannerTone::Info,
                format!(
                    "Yeni sürüm hazır ({cur} → v{}). \"Hizmeti Güncelle\" düğmesine tıklayın.",
                    self.ui_version
                ),
            );
        }
        if self.service_path_mismatch() {
            return (
                BannerTone::Warning,
                "Byproc klasörü taşınmış. \"Hizmet Olarak Kur\" ile güncelleyin.".to_string(),
            );
        }
        if !self.status_message.is_empty() && self.status_is_error {
            return (BannerTone::Error, self.status_message.clone());
        }
        if self.install_done_notice
            && !self.autotune_running
            && !self.active_profile_name.is_empty()
        {
            return (
                BannerTone::Success,
                format!(
                    "Kurulum tamamlandı ({})! Bu Byproc.exe dosyasını güvenle kapatıp silebilirsiniz.",
                    self.active_profile_name
                ),
            );
        }
        if !self.status_message.is_empty() {
            return (BannerTone::Info, self.status_message.clone());
        }
        if !self.last_diagnosis.is_empty() && self.last_diagnosis.contains("IP blocked") {
            return (
                BannerTone::Warning,
                "DPI ile aşılamayan IP engeli algılandı (proxy/tünel gerekir).".to_string(),
            );
        }
        (BannerTone::None, String::new())
    }

    /// Actionable Turkish warning banner, or empty string when healthy.
    #[cfg(test)]
    pub fn warning_text(&self) -> String {
        self.warning_banner().1
    }

    /// Structured owner-draw rows for the rules list.
    pub fn rule_rows(&self) -> Vec<RuleRowSummary> {
        self.config
            .rules
            .iter()
            .map(|rule| {
                let criteria = match &rule.match_criteria {
                    MatchCriteria::ExactName { exe_name } => exe_name.clone(),
                    MatchCriteria::PathPrefix { prefix } => prefix.clone(),
                    MatchCriteria::Glob { pattern } => pattern.clone(),
                    MatchCriteria::Any { patterns } => format!("{} eşleşme deseni", patterns.len()),
                };
                let (mode_tag, is_dpi) = match &rule.mode {
                    RouteMode::DpiBypass(_) => ("DPI", true),
                    RouteMode::Socks5(_) => ("SOCKS5", false),
                    RouteMode::HttpProxy(_) => ("HTTP", false),
                    RouteMode::WireGuard(_) => ("WG", false),
                };
                let m = self.rule_metrics.get(&rule.id);
                RuleRowSummary {
                    id: rule.id.clone(),
                    name: rule.name.clone(),
                    enabled: rule.enabled,
                    is_dpi,
                    include_children: rule.include_children,
                    mode_tag,
                    criteria,
                    packets_modified: m.map_or(0, |v| v.packets_modified),
                    quic_dropped: m.map_or(0, |v| v.quic_dropped),
                    udp_fakes_sent: m.map_or(0, |v| v.udp_fakes_sent),
                    send_failures: m.map_or(0, |v| v.send_failures),
                }
            })
            .collect()
    }

    /// Human-readable line for one rule inside the native listbox.
    pub fn format_rule_line(&self, rule: &AppRule) -> String {
        let mark = if rule.enabled { "●" } else { "○" };
        let criteria = match &rule.match_criteria {
            MatchCriteria::ExactName { exe_name } => exe_name.clone(),
            MatchCriteria::PathPrefix { prefix } => prefix.clone(),
            MatchCriteria::Glob { pattern } => pattern.clone(),
            MatchCriteria::Any { patterns } => format!("{} desen", patterns.len()),
        };
        let mode = match &rule.mode {
            RouteMode::DpiBypass(_) => "DPI",
            RouteMode::Socks5(_) => "SOCKS5",
            RouteMode::HttpProxy(_) => "HTTP",
            RouteMode::WireGuard(_) => "WG",
        };
        let children = if rule.include_children { " +alt" } else { "" };
        let modified = self
            .rule_metrics
            .get(&rule.id)
            .map_or(0, |m| m.packets_modified);
        format!(
            "{mark} {}  [{mode}{children}]  ({criteria})  •  {modified} pkt",
            rule.name
        )
    }

    /// Live Auto-Tune progress line shown above the progress bar.
    pub fn autotune_status_line(&self) -> String {
        if self.autotune_running {
            let total = self.autotune_total.max(1);
            let cur = if self.autotune_current.is_empty() {
                "hazırlanıyor..."
            } else {
                self.autotune_current.as_str()
            };
            format!(
                "Auto-Tune taranıyor: [{}/{}] {cur} ({} ms)",
                self.autotune_step, total, self.autotune_elapsed_ms
            )
        } else if !self.last_diagnosis.is_empty() {
            format!("Auto-Tune: {}", self.last_diagnosis)
        } else if !self.active_profile_name.is_empty() {
            format!("Auto-Tune: Aktif profil — {}", self.active_profile_name)
        } else if !self.status_message.is_empty() {
            format!("Auto-Tune: {}", self.status_message)
        } else {
            "Auto-Tune: Hazır (profil bulmak için \"Auto-Tune Tara\" düğmesine basın)".to_string()
        }
    }

    /// Build a complete diagnostic bundle users can paste into GitHub/Discord.
    pub fn build_support_report(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "=== Byproc Destek Raporu ===");
        let _ = writeln!(
            out,
            "Sürüm: UI v{} | Motor {}",
            self.ui_version,
            if self.engine_version.is_empty() {
                "eski/bilinmiyor"
            } else {
                self.engine_version.as_str()
            }
        );
        let _ = writeln!(out, "Durum: {}", self.status_text());
        let _ = writeln!(
            out,
            "Bağlı: {} | Duraklatıldı: {} | Yakalama: {} ({})",
            self.connected, self.paused, self.capture_active, self.capture_backend
        );
        let _ = writeln!(out, "Hizmet: {:?}", self.service);
        let _ = writeln!(out, "Sürücü çakışması: {:?}", self.driver_conflict);
        let _ = writeln!(
            out,
            "Yerel dosyalar: engine={} dll={} sys={}",
            self.local_files.engine_exe.is_some(),
            self.local_files.windivert_dll,
            self.local_files.windivert_sys
        );
        let _ = writeln!(out, "Aktif profil: {}", self.active_profile_name);
        let _ = writeln!(out, "DNS durumu: {}", self.dns_status);
        let _ = writeln!(out, "Son tanı: {}", self.last_diagnosis);
        let _ = writeln!(
            out,
            "Dosya günlüğü (engine.log): {}",
            if self.config.diagnostics_log {
                "açık"
            } else {
                "kapalı"
            }
        );
        let _ = writeln!(
            out,
            "Sayaçlar: modified={} quic_dropped={} send_failures={}",
            self.total_modified, self.total_quic_dropped, self.total_send_failures
        );
        let _ = writeln!(out, "Kurallar ({}):", self.config.rules.len());
        for rule in &self.config.rules {
            let _ = writeln!(out, "  {}", self.format_rule_line(rule));
        }
        let _ = writeln!(
            out,
            "=== Motor Günlüğü ({} satır) ===",
            self.log_lines.len()
        );
        if self.log_lines.is_empty() {
            let _ = writeln!(out, "(kayıt yok — hizmet çalışmıyor olabilir)");
        } else {
            for line in &self.log_lines {
                let _ = writeln!(out, "{line}");
            }
        }
        sanitize_report_paths(&out)
    }

    /// Replace runtime fields; bumps `version` and returns true if anything visible changed.
    pub fn merge_poll(&mut self, other: &Self) -> bool {
        let adopt_config = other.config_epoch == self.config_epoch;
        let changed = self.connected != other.connected
            || self.paused != other.paused
            || self.capture_active != other.capture_active
            || self.capture_backend != other.capture_backend
            || self.active_profile_name != other.active_profile_name
            || self.dns_status != other.dns_status
            || self.last_diagnosis != other.last_diagnosis
            || self.total_modified != other.total_modified
            || self.total_quic_dropped != other.total_quic_dropped
            || self.total_send_failures != other.total_send_failures
            || (adopt_config
                && (self.active_rules != other.active_rules || self.config != other.config))
            || self.rule_metrics != other.rule_metrics
            || self.service != other.service
            || self.driver_conflict != other.driver_conflict
            || self.local_files != other.local_files
            || self.log_lines != other.log_lines
            || self.autotune_running != other.autotune_running
            || self.autotune_step != other.autotune_step
            || self.autotune_total != other.autotune_total
            || self.autotune_current != other.autotune_current
            || self.autotune_elapsed_ms != other.autotune_elapsed_ms
            || self.engine_version != other.engine_version
            || self.status_message != other.status_message
            || self.status_is_error != other.status_is_error
            || self.apps != other.apps;
        if changed {
            self.connected = other.connected;
            self.paused = other.paused;
            self.capture_active = other.capture_active;
            self.capture_backend.clone_from(&other.capture_backend);
            self.active_profile_name
                .clone_from(&other.active_profile_name);
            self.dns_status.clone_from(&other.dns_status);
            self.last_diagnosis.clone_from(&other.last_diagnosis);
            self.total_modified = other.total_modified;
            self.total_quic_dropped = other.total_quic_dropped;
            self.total_send_failures = other.total_send_failures;
            if adopt_config {
                self.active_rules = other.active_rules;
                self.config = other.config.clone();
            }
            self.rule_metrics.clone_from(&other.rule_metrics);
            self.service = other.service.clone();
            self.driver_conflict = other.driver_conflict.clone();
            self.local_files = other.local_files.clone();
            self.log_lines.clone_from(&other.log_lines);
            self.autotune_running = other.autotune_running;
            self.autotune_step = other.autotune_step;
            self.autotune_total = other.autotune_total;
            self.autotune_current.clone_from(&other.autotune_current);
            self.autotune_elapsed_ms = other.autotune_elapsed_ms;
            self.engine_version.clone_from(&other.engine_version);
            self.status_message.clone_from(&other.status_message);
            self.status_is_error = other.status_is_error;
            if !other.apps.is_empty() {
                self.apps.clone_from(&other.apps);
            }
            self.version += 1;
        }
        changed
    }
}

/// Parse a dotted `major.minor.patch` version (ignoring any leading `v`).
fn parse_semver(v: &str) -> Option<(u32, u32, u32)> {
    let trimmed = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .split(['-', '+'])
        .next()
        .unwrap_or("0")
        .parse::<u32>()
        .ok()?;
    Some((major, minor, patch))
}

/// True when `local` is strictly newer than `installed`.
pub fn is_newer_version(local: &str, installed: &str) -> bool {
    match (parse_semver(local), parse_semver(installed)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// Extract the lowercase executable path from an SCM `BinaryPathName`
/// (handles quoted paths with arguments like `"C:\foo bar\a.exe" --service`).
pub fn normalize_exe_from_cmdline(cmdline: &str) -> String {
    let trimmed = cmdline.trim();
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest)
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    };
    exe.to_ascii_lowercase()
}

pub fn slugify(exe_name: &str) -> String {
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

pub fn unique_rule_id(base: &str, existing: &[AppRule]) -> String {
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

/// One-click ready rule preset for popular desktop applications.
#[derive(Debug, Clone)]
pub struct AppPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub display_name: &'static str,
    pub include_children: bool,
    pub criteria: fn() -> MatchCriteria,
}

fn discord_criteria() -> MatchCriteria {
    MatchCriteria::Any {
        patterns: vec![
            MatchCriteria::Glob {
                pattern: r"**\Discord\app-*\Discord.exe".to_string(),
            },
            MatchCriteria::Glob {
                pattern: r"**\Discord\Update.exe".to_string(),
            },
        ],
    }
}

fn roblox_criteria() -> MatchCriteria {
    MatchCriteria::Any {
        patterns: vec![
            MatchCriteria::Glob {
                pattern: r"**\Roblox\Versions\*\RobloxPlayerBeta.exe".to_string(),
            },
            MatchCriteria::Glob {
                pattern: r"**\Roblox\Versions\*\RobloxPlayerLauncher.exe".to_string(),
            },
        ],
    }
}

fn steam_criteria() -> MatchCriteria {
    MatchCriteria::ExactName {
        exe_name: "steam.exe".to_string(),
    }
}

fn brave_criteria() -> MatchCriteria {
    MatchCriteria::ExactName {
        exe_name: "brave.exe".to_string(),
    }
}

fn chrome_criteria() -> MatchCriteria {
    MatchCriteria::ExactName {
        exe_name: "chrome.exe".to_string(),
    }
}

fn spotify_criteria() -> MatchCriteria {
    MatchCriteria::ExactName {
        exe_name: "Spotify.exe".to_string(),
    }
}

fn telegram_criteria() -> MatchCriteria {
    MatchCriteria::ExactName {
        exe_name: "Telegram.exe".to_string(),
    }
}

/// Curated one-click application presets shown in the "Hızlı Ekle ▾" menu.
pub fn quick_presets() -> Vec<AppPreset> {
    vec![
        AppPreset {
            id: "discord",
            label: "Discord (app + Update.exe)",
            display_name: "Discord",
            include_children: true,
            criteria: discord_criteria,
        },
        AppPreset {
            id: "roblox",
            label: "Roblox (Player + Launcher)",
            display_name: "Roblox",
            include_children: true,
            criteria: roblox_criteria,
        },
        AppPreset {
            id: "steam",
            label: "Steam (steam.exe)",
            display_name: "Steam",
            include_children: true,
            criteria: steam_criteria,
        },
        AppPreset {
            id: "brave",
            label: "Brave Tarayıcı (brave.exe)",
            display_name: "Brave",
            include_children: false,
            criteria: brave_criteria,
        },
        AppPreset {
            id: "chrome",
            label: "Google Chrome (chrome.exe)",
            display_name: "Chrome",
            include_children: false,
            criteria: chrome_criteria,
        },
        AppPreset {
            id: "spotify",
            label: "Spotify (Spotify.exe)",
            display_name: "Spotify",
            include_children: false,
            criteria: spotify_criteria,
        },
        AppPreset {
            id: "telegram",
            label: "Telegram (Telegram.exe)",
            display_name: "Telegram",
            include_children: false,
            criteria: telegram_criteria,
        },
    ]
}

/// Add `preset` to `config` if not already present, inheriting the currently
/// active `DpiProfile` (from any existing `DpiBypass` rule) so Auto-Tune
/// results apply immediately to newly added apps.
pub fn apply_preset_rule(config: &mut AppConfig, preset: &AppPreset) -> bool {
    if config.rules.iter().any(|r| r.id == preset.id) {
        return false;
    }
    let inherited_profile = config
        .rules
        .iter()
        .find_map(|r| match &r.mode {
            RouteMode::DpiBypass(p) => Some(p.clone()),
            _ => None,
        })
        .unwrap_or_default();
    config.rules.push(AppRule {
        id: preset.id.to_string(),
        name: preset.display_name.to_string(),
        enabled: true,
        match_criteria: (preset.criteria)(),
        include_children: preset.include_children,
        mode: RouteMode::DpiBypass(inherited_profile),
    });
    true
}

/// Build a new enabled `DpiBypass` rule for an executable name, inheriting
/// `inherited_profile` so Auto-Tune winners apply immediately to new rules.
pub fn make_exe_rule_with_profile(
    exe_name: String,
    existing: &[AppRule],
    inherited_profile: DpiProfile,
) -> AppRule {
    let base = slugify(&exe_name);
    let id = unique_rule_id(&base, existing);
    let display = exe_name
        .strip_suffix(".exe")
        .or_else(|| exe_name.strip_suffix(".EXE"))
        .unwrap_or(&exe_name)
        .to_string();
    AppRule {
        id,
        name: display,
        enabled: true,
        match_criteria: MatchCriteria::ExactName { exe_name },
        include_children: false,
        mode: RouteMode::DpiBypass(inherited_profile),
    }
}

/// Build a new enabled `DpiBypass` rule with a default profile.
#[cfg(test)]
pub fn make_exe_rule(exe_name: String, existing: &[AppRule]) -> AppRule {
    make_exe_rule_with_profile(exe_name, existing, DpiProfile::default())
}

/// Toggle `include_children` on the specified rule; returns true if found.
pub fn toggle_rule_children(config: &mut AppConfig, rule_id: &str) -> bool {
    if let Some(rule) = config.rules.iter_mut().find(|r| r.id == rule_id) {
        rule.include_children = !rule.include_children;
        true
    } else {
        false
    }
}

/// Replace OS home-directory usernames (`C:\Users\<name>\`, `/home/<name>/`)
/// in exported support reports so users can share diagnostics publicly without
/// exposing their local account name.
pub fn sanitize_report_paths(text: &str) -> String {
    let mut out = text.to_string();
    for (prefix, sep) in [(r"c:\users\", '\\'), ("/home/", '/')] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = find_ascii_ci(rest, prefix) {
            rebuilt.push_str(&rest[..pos + prefix.len()]);
            let after = &rest[pos + prefix.len()..];
            if let Some(end) =
                after.find(|c: char| c == sep || c.is_whitespace() || c == '"' || c == '\'')
            {
                let segment = &after[..end];
                if segment.is_empty() || segment == "<kullanici>" {
                    rebuilt.push_str(segment);
                } else {
                    rebuilt.push_str("<kullanici>");
                }
                rest = &after[end..];
            } else {
                rest = after;
                break;
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }
    out
}

fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return None;
    }
    hb.windows(nb.len()).position(|w| {
        w.iter()
            .zip(nb.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_prefs_roundtrip() {
        assert!(!UiPrefs::default().show_tray_icon);
        assert!(UiPrefs::parse("show_tray_icon = true\n").show_tray_icon);
        assert!(!UiPrefs::parse("show_tray_icon = false\n").show_tray_icon);
        assert_eq!(
            UiPrefs::parse(
                &UiPrefs {
                    show_tray_icon: true
                }
                .format()
            ),
            UiPrefs {
                show_tray_icon: true
            }
        );
    }

    #[test]
    fn normalize_cmdline_handles_quotes_and_spaces() {
        assert_eq!(
            normalize_exe_from_cmdline(r#""C:\My Apps\byproc-engine.exe" --service"#),
            r"c:\my apps\byproc-engine.exe"
        );
        assert_eq!(
            normalize_exe_from_cmdline(r"C:\Byproc\byproc-engine.exe --service"),
            r"c:\byproc\byproc-engine.exe"
        );
    }

    #[test]
    fn warnings_prioritize_missing_files_then_driver_conflict_then_moved_path() {
        let mut s = UiState::default();
        assert!(s.warning_text().contains("Eksik dosya"));

        s.local_files = LocalFiles {
            engine_exe: Some(PathBuf::from(r"C:\New\byproc-engine.exe")),
            windivert_dll: true,
            windivert_sys: true,
        };
        assert!(s.warning_text().is_empty());

        s.service = ServiceStateInfo::Running {
            exe_path: r#""C:\Old\byproc-engine.exe" --service"#.to_string(),
        };
        assert!(s.service_path_mismatch());
        assert!(s.warning_text().contains("taşınmış"));

        s.driver_conflict = DriverConflict::ForeignDriver {
            path: r"C:\SplitWire\WinDivert64.sys".to_string(),
        };
        assert!(s.warning_text().contains("Farklı bir WinDivert"));
        assert_eq!(s.warning_banner().0, BannerTone::Warning);
    }

    #[test]
    fn clear_disconnected_resets_stale_fields_and_exe_rule_inherits_profile() {
        let mut s = UiState {
            connected: true,
            paused: false,
            capture_active: true,
            active_profile_name: "tr-disorder-seqovl".to_string(),
            dns_status: "force_doh".to_string(),
            engine_version: "0.2.5".to_string(),
            total_modified: 42,
            ..UiState::default()
        };
        s.clear_disconnected();
        assert!(!s.connected);
        assert!(s.paused);
        assert!(s.active_profile_name.is_empty());
        assert!(s.engine_version.is_empty());
        assert_eq!(s.total_modified, 0);

        let prof = DpiProfile {
            seqovl: Some(1),
            reverse_order: true,
            ..DpiProfile::default()
        };
        let rule = make_exe_rule_with_profile("Brave.exe".to_string(), &[], prof.clone());
        assert_eq!(rule.mode, RouteMode::DpiBypass(prof));

        let mut cfg = AppConfig::new(vec![rule]);
        assert!(!cfg.rules[0].include_children);
        assert!(toggle_rule_children(&mut cfg, "brave"));
        assert!(cfg.rules[0].include_children);

        // merge_poll must propagate cleared status_message / status_is_error.
        let mut cur = UiState {
            status_message: "Auto-Tune başlatıldı...".to_string(),
            status_is_error: true,
            ..UiState::default()
        };
        let fresh = UiState {
            status_message: String::new(),
            status_is_error: false,
            ..UiState::default()
        };
        assert!(cur.merge_poll(&fresh));
        assert!(cur.status_message.is_empty());
        assert!(!cur.status_is_error);
    }

    #[test]
    fn slugify_and_unique_rule_id() {
        assert_eq!(slugify("Discord.exe"), "discord");
        assert_eq!(slugify("My App!.EXE"), "my-app");
        let rules = vec![make_exe_rule("Discord.exe".to_string(), &[])];
        assert_eq!(rules[0].id, "discord");
        assert_eq!(rules[0].name, "Discord");
        assert_eq!(unique_rule_id("discord", &rules), "discord-2");
    }

    #[test]
    fn status_text_reflects_service_and_engine_state() {
        let mut s = UiState::default();
        assert_eq!(s.status_text(), "Hizmet kurulu değil");
        s.service = ServiceStateInfo::Stopped {
            exe_path: String::new(),
        };
        assert_eq!(s.status_text(), "Hizmet durdurulmuş");
        s.connected = true;
        s.paused = true;
        assert!(s.status_text().contains("Duraklatıldı"));
        s.paused = false;
        s.active_profile_name = "tr-disorder-seqovl".to_string();
        s.dns_status = "clean".to_string();
        s.total_modified = 12;
        assert!(s.status_text().contains("Sessiz"));
        assert!(s.status_text().contains("tr-disorder-seqovl"));
        assert!(s.status_text().contains("12 paket"));
    }

    #[test]
    fn format_rule_line_includes_metrics_and_flags() {
        let mut s = UiState::default();
        let rule = AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::ExactName {
                exe_name: "Discord.exe".to_string(),
            },
            include_children: true,
            mode: RouteMode::default(),
        };
        s.rule_metrics.insert(
            "discord".to_string(),
            RuleMetrics {
                rule_id: "discord".to_string(),
                active_processes: 2,
                tcp_connections: 1,
                udp_endpoints: 0,
                active_flows: 1,
                packets_modified: 9,
                quic_dropped: 0,
                udp_fakes_sent: 0,
                send_failures: 0,
            },
        );
        let line = s.format_rule_line(&rule);
        assert!(line.contains("Discord"));
        assert!(line.contains("DPI +alt"));
        assert!(line.contains("9 pkt"));
    }

    #[test]
    fn autotune_status_and_support_report_include_details() {
        let mut s = UiState {
            autotune_running: true,
            autotune_step: 4,
            autotune_total: 14,
            autotune_current: "tr-goodbyedpi-5".to_string(),
            autotune_elapsed_ms: 510,
            ..UiState::default()
        };
        let line = s.autotune_status_line();
        assert!(line.contains("[4/14]"));
        assert!(line.contains("tr-goodbyedpi-5"));
        assert!(line.contains("510 ms"));

        s.autotune_running = false;
        s.active_profile_name = "tr-disorder-seqovl".to_string();
        s.log_lines
            .push("[13:40:00Z] [INFO] test log line".to_string());
        let report = s.build_support_report();
        assert!(report.contains("Byproc Destek Raporu"));
        assert!(report.contains("tr-disorder-seqovl"));
        assert!(report.contains("test log line"));
    }

    #[test]
    fn version_comparison_and_update_available() {
        assert!(is_newer_version("0.2.2", "0.2.1"));
        assert!(is_newer_version("1.0.0", "0.9.9"));
        assert!(!is_newer_version("0.2.2", "0.2.2"));
        assert!(!is_newer_version("0.2.1", "0.2.2"));
        assert!(!is_newer_version("bad", "0.2.1"));

        let mut s = UiState {
            connected: true,
            ui_version: "0.2.2".to_string(),
            engine_version: "0.2.1".to_string(),
            service: ServiceStateInfo::Running {
                exe_path: r"C:\Program Files\Byproc\byproc-engine.exe --service".to_string(),
            },
            local_files: LocalFiles {
                engine_exe: Some(PathBuf::from(r"C:\Program Files\Byproc\byproc-engine.exe")),
                windivert_dll: true,
                windivert_sys: true,
            },
            ..UiState::default()
        };
        assert!(s.update_available());
        assert!(s.warning_text().contains("Hizmeti Güncelle"));

        // Empty engine_version from pre-v0.2.2 service also prompts update.
        s.engine_version.clear();
        assert!(s.update_available());

        // Matching version clears update prompt.
        s.engine_version = "0.2.2".to_string();
        assert!(!s.update_available());
        assert!(!s.warning_text().contains("Hizmeti Güncelle"));
    }

    #[test]
    fn merge_poll_preserves_optimistic_config_when_epoch_advanced() {
        let mut cur = UiState {
            connected: true,
            config_epoch: 2,
            config: AppConfig {
                diagnostics_log: true,
                ..AppConfig::default()
            },
            ..UiState::default()
        };
        let stale_poll = UiState {
            connected: true,
            config_epoch: 1,
            config: AppConfig {
                diagnostics_log: false,
                ..AppConfig::default()
            },
            ..UiState::default()
        };
        let _ = cur.merge_poll(&stale_poll);
        assert!(
            cur.config.diagnostics_log,
            "stale poll from earlier epoch must not revert optimistic toggle"
        );

        let fresh_poll = UiState {
            connected: true,
            config_epoch: 2,
            config: AppConfig {
                diagnostics_log: false,
                ..AppConfig::default()
            },
            ..UiState::default()
        };
        assert!(cur.merge_poll(&fresh_poll));
        assert!(!cur.config.diagnostics_log);
    }

    #[test]
    fn error_banner_takes_priority_over_install_done_notice() {
        let s = UiState {
            connected: true,
            service: ServiceStateInfo::Running {
                exe_path: r#""C:\Program Files\Byproc\byproc-engine.exe" --service"#.to_string(),
            },
            local_files: LocalFiles {
                engine_exe: Some(PathBuf::from(r"C:\Program Files\Byproc\byproc-engine.exe")),
                windivert_dll: true,
                windivert_sys: true,
            },
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            active_profile_name: "tr-disorder-seqovl".to_string(),
            install_done_notice: true,
            status_message: "Kural güncellenemedi: disk dolu".to_string(),
            status_is_error: true,
            ..UiState::default()
        };
        let (tone, text) = s.warning_banner();
        assert_eq!(tone, BannerTone::Error);
        assert!(text.contains("Kural güncellenemedi"));
    }

    #[test]
    fn support_report_masks_user_paths_and_shows_log_toggle() {
        let mut s = UiState::default();
        s.config.diagnostics_log = false;
        s.log_lines
            .push(r"loading C:\Users\Ahmet\AppData\Roaming\Byproc\config.toml".to_string());
        s.log_lines
            .push("reading /home/ahmet/.config/byproc/config.toml".to_string());

        let report = s.build_support_report();
        assert!(report.contains("Dosya günlüğü (engine.log): kapalı"));
        assert!(!report.contains(r"C:\Users\Ahmet\"));
        assert!(report.contains(r"C:\Users\<kullanici>\AppData"));
        assert!(!report.contains("/home/ahmet/"));
        assert!(report.contains("/home/<kullanici>/.config"));

        s.config.diagnostics_log = true;
        let report_on = s.build_support_report();
        assert!(report_on.contains("Dosya günlüğü (engine.log): açık"));
    }

    #[test]
    fn quick_presets_add_without_duplicates_and_inherit_profile() {
        let presets = quick_presets();
        assert!(presets.len() >= 6);
        let custom = DpiProfile {
            seqovl: Some(1),
            reverse_order: true,
            ..DpiProfile::default()
        };
        let mut cfg = AppConfig::new(vec![AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: discord_criteria(),
            include_children: true,
            mode: RouteMode::DpiBypass(custom.clone()),
        }]);
        // Duplicate preset rejected.
        assert!(!apply_preset_rule(&mut cfg, &presets[0]));
        // Roblox preset added and inherits active DPI profile.
        let roblox = presets.iter().find(|p| p.id == "roblox").expect("roblox");
        assert!(apply_preset_rule(&mut cfg, roblox));
        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[1].mode, RouteMode::DpiBypass(custom));
    }
}
