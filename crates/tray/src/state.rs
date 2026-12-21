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
    pub service: ServiceStateInfo,
    pub driver_conflict: DriverConflict,
    pub local_files: LocalFiles,
    pub status_message: String,
    pub show_tray_icon: bool,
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
            service: ServiceStateInfo::NotInstalled,
            driver_conflict: DriverConflict::None,
            local_files: LocalFiles::default(),
            status_message: String::new(),
            show_tray_icon: false,
            install_done_notice: false,
            log_lines: Vec::new(),
            autotune_running: false,
            autotune_step: 0,
            autotune_total: 19,
            autotune_current: String::new(),
            autotune_elapsed_ms: 0,
            ui_version: env!("CARGO_PKG_VERSION").to_string(),
            engine_version: String::new(),
            version: 0,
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

    /// Actionable Turkish warning banner, or empty string when healthy.
    pub fn warning_text(&self) -> String {
        if !self.local_files.is_ready() {
            let missing = self.local_files.missing_names().join(", ");
            return format!(
                "Uyarı: Eksik dosya ({missing}). Bu dosyaları Byproc.exe ile aynı klasöre koyun."
            );
        }
        if let DriverConflict::ForeignDriver { path } = &self.driver_conflict {
            return format!(
                "Uyarı: Farklı bir WinDivert yüklü ({path}). \"Çakışmayı Çöz\" ile temizleyin."
            );
        }
        if self.update_available() {
            let cur = if self.engine_version.is_empty() {
                "eski sürüm".to_string()
            } else {
                format!("v{}", self.engine_version)
            };
            return format!(
                "Güncelleme mevcut ({cur} → v{}). \"Hizmeti Güncelle\" düğmesine tıklayın.",
                self.ui_version
            );
        }
        if self.service_path_mismatch() {
            return "Uyarı: Byproc klasörü taşınmış. \"Hizmet Olarak Kur\" ile güncelleyin."
                .to_string();
        }
        if self.install_done_notice
            && !self.autotune_running
            && !self.active_profile_name.is_empty()
        {
            return format!(
                "Kurulum tamamlandı ({})! Bu Byproc.exe dosyasını güvenle kapatıp silebilirsiniz.",
                self.active_profile_name
            );
        }
        if !self.status_message.is_empty() {
            return self.status_message.clone();
        }
        if !self.last_diagnosis.is_empty() && self.last_diagnosis.contains("IP blocked") {
            return "Not: DPI ile aşılamayan IP engeli algılandı (proxy/tünel gerekir)."
                .to_string();
        }
        String::new()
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
        out
    }

    /// Replace runtime fields; bumps `version` and returns true if anything visible changed.
    pub fn merge_poll(&mut self, other: &Self) -> bool {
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
            || self.active_rules != other.active_rules
            || self.config != other.config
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
            self.active_rules = other.active_rules;
            self.config = other.config.clone();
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

/// Build a new enabled `DpiBypass` rule for an executable name.
pub fn make_exe_rule(exe_name: String, existing: &[AppRule]) -> AppRule {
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
        mode: RouteMode::DpiBypass(DpiProfile::default()),
    }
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
