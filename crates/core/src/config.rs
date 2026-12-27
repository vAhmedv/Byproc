//! User configuration schema (TOML).
//!
//! Serde wire format is part of the public contract: changing a `type` tag,
//! a field name, or enum variant spelling requires bumping
//! [`AppConfig::SCHEMA_VERSION`], updating `config.example.toml`, and adding
//! roundtrip tests (see AGENTS.md).

use crate::error::Result;
use serde::{Deserialize, Serialize};

/// Root configuration document (`byproc.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Schema version of this document. See [`AppConfig::SCHEMA_VERSION`].
    #[serde(default = "default_schema_version")]
    pub version: u32,
    /// DNS recovery mode (Phase 3). `Auto` = detect poisoning at startup and
    /// only then enable in-engine `DoH` recovery; `Off` never; `ForceDoh`
    /// always. System DNS settings are never modified either way.
    #[serde(default)]
    pub dns_mode: DnsMode,
    /// Opt-in/out local diagnostic log file (`engine.log`). Defaults to `true`
    /// so troubleshooting data is available immediately; users can disable it
    /// from the UI or config file at any time.
    #[serde(default = "default_true")]
    pub diagnostics_log: bool,
    /// Ordered rules. Evaluation order is document order: the first enabled
    /// rule that matches a process wins (see `RuleMatcher`).
    #[serde(default)]
    pub rules: Vec<AppRule>,
}

impl AppConfig {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn new(rules: Vec<AppRule>) -> Self {
        Self {
            version: Self::SCHEMA_VERSION,
            dns_mode: DnsMode::default(),
            diagnostics_log: true,
            rules,
        }
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        Ok(toml::from_str(s)?)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        Ok(toml::to_string(self)?)
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: Self::SCHEMA_VERSION,
            dns_mode: DnsMode::default(),
            diagnostics_log: true,
            rules: Vec::new(),
        }
    }
}

/// DNS-poisoning recovery mode (zero system-settings changes; packet-level
/// `DoH` recovery inside the engine only when needed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Detect poisoning at startup/network change; recover only if hijacked.
    #[default]
    Auto,
    /// Never engage DNS recovery.
    Off,
    /// Always resolve via in-engine `DoH` (packet-level redirect).
    ForceDoh,
}

fn default_schema_version() -> u32 {
    AppConfig::SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

/// A single per-application routing rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppRule {
    pub id: String,
    pub name: String,
    /// Disabled rules never match and never confer child inheritance.
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_criteria: MatchCriteria,
    /// When true, child processes of a matching process inherit this rule.
    #[serde(default)]
    pub include_children: bool,
    pub mode: RouteMode,
}

/// How a process is recognized. Exactly one criterion per rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MatchCriteria {
    /// Exact executable file name, case-insensitive (e.g. `"Discord.exe"`).
    ExactName { exe_name: String },
    /// Directory prefix of the full executable path, case-insensitive.
    /// Resistant to update-versioned subfolders such as
    /// `%LocalAppData%\Discord\app-1.0.123\Discord.exe`.
    PathPrefix { prefix: String },
    /// Glob matched against the full executable path (and, when the pattern
    /// contains no path separator, against the executable name).
    /// `*` = any run of non-separator characters, `**` = any run of
    /// characters including separators, `?` = one non-separator character.
    Glob { pattern: String },
    /// Matches when **any** nested criterion matches (e.g. one rule covering
    /// both `app-*\Discord.exe` and Squirrel's `Update.exe`).
    Any { patterns: Vec<MatchCriteria> },
}

/// What happens to traffic of processes matched by a rule.
///
/// Extensible by design: new variants are added here without touching the
/// matcher or the IPC layer. Variants are adjacently tagged
/// (`{ type = "...", config = { ... } }`) so each mode carries its own
/// strongly-typed config struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "config", rename_all = "snake_case")]
pub enum RouteMode {
    DpiBypass(DpiProfile),
    Socks5(ProxyConfig),
    HttpProxy(ProxyConfig),
    /// Spelled `wireguard` on the wire (serde would otherwise derive
    /// `wire_guard` from the variant name).
    #[serde(rename = "wireguard")]
    WireGuard(WgConfig),
}

impl RouteMode {
    /// Stable machine-readable kind name (logging, tray UI, metrics).
    pub fn kind(&self) -> &'static str {
        match self {
            RouteMode::DpiBypass(_) => "dpi_bypass",
            RouteMode::Socks5(_) => "socks5",
            RouteMode::HttpProxy(_) => "http_proxy",
            RouteMode::WireGuard(_) => "wireguard",
        }
    }
}

impl Default for RouteMode {
    fn default() -> Self {
        RouteMode::DpiBypass(DpiProfile::default())
    }
}

/// How a `ClientHello` (or HTTP request) packet is segmented. New-style
/// explicit mode; `None` in the profile falls back to the legacy SNI-offset
/// behavior (`split_offset` / `sni_split_size`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitMode {
    /// Split at byte `n` of the TCP payload (zapret `split-pos`).
    PayloadOffset(usize),
    /// Split at byte `n` of the SNI hostname (`GoodbyeDPI` `-e` style).
    SniOffset(usize),
    /// Split at multiple payload offsets (zapret `multisplit`).
    MultiSplit(Vec<usize>),
}

/// Decoy fake-segment strategy. `None` in the profile falls back to the
/// legacy `fake_ttl` / `wrong_checksum` combination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FakeMode {
    /// TTL derived from the observed server distance (SYN-ACK TTL):
    /// `fake_ttl = clamp(distance - delta, min_ttl, max_ttl)`.
    AutoTtl {
        #[serde(default = "default_one_u8")]
        delta: u8,
        #[serde(default = "default_min_ttl")]
        min_ttl: u8,
        #[serde(default = "default_max_ttl")]
        max_ttl: u8,
    },
    /// Fixed low TTL for the decoy segment.
    FixedTtl(u8),
    /// Decoy with sequence number shifted by `offset` (zapret `badseq`).
    WrongSeq { offset: i32 },
    /// Decoy with deliberately incorrect TCP checksum. The injector sets
    /// `TCPChecksum`/`IPChecksum` address flags and skips recalculation
    /// so NIC offload cannot silently repair it.
    WrongChecksum,
}

/// Per-process UDP fake treatment (Discord voice/STUN protection):
/// only the first `first_packets` packets of a matched UDP flow get a
/// small decoy datagram injected before them; the stream itself is then
/// left completely alone (no ongoing jitter).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpFakeConfig {
    #[serde(default)]
    pub enabled: bool,
    /// TTL for decoy UDP datagrams. `None` = no TTL spoofing (plain fake).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ttl: Option<u8>,
    /// Derive decoy TTL from observed server distance (auto-ttl defaults).
    #[serde(default)]
    pub auto_ttl: bool,
    /// Only the first N packets of each matched UDP flow get fakes.
    #[serde(default = "default_two_u8")]
    pub first_packets: u8,
    /// Decoy datagrams sent per treated packet.
    #[serde(default = "default_two_u8")]
    pub fake_repeats: u8,
}

impl Default for UdpFakeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fake_ttl: None,
            auto_ttl: false,
            first_packets: default_two_u8(),
            fake_repeats: default_two_u8(),
        }
    }
}

fn default_one_u8() -> u8 {
    1
}

fn default_two_u8() -> u8 {
    2
}

fn default_min_ttl() -> u8 {
    3
}

fn default_max_ttl() -> u8 {
    15
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "serde default functions must return the field type (Option<usize>)"
)]
fn default_max_payload() -> Option<usize> {
    Some(4096)
}

/// DPI-bypass (TLS fragmentation / desync) tuning profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent profile toggles; each maps to one engine behavior switch"
)]
pub struct DpiProfile {
    /// Split the TLS `ClientHello` SNI into two TCP segments (default on).
    #[serde(default = "default_true")]
    pub split_sni: bool,
    /// Byte offset inside the SNI hostname where segment 1 ends.
    /// `None` falls back to `sni_split_size`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_offset: Option<u16>,
    /// Legacy split position (bytes into the SNI hostname where segment 1
    /// ends). Kept for config compatibility; `split_offset` wins when set.
    #[serde(default = "default_sni_split_size")]
    pub sni_split_size: u16,
    /// Explicit segmentation strategy (Phase 3). `None` = legacy SNI offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_mode: Option<SplitMode>,
    /// Overlapping sequence shift for later segments (zapret `seqovl`):
    /// segment N>1 starts `seqovl` bytes before the previous segment's end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seqovl: Option<usize>,
    /// TTL of injected fake packets, when used. `None` = no TTL-spoofed fake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ttl: Option<u8>,
    /// Also corrupt the fake segment's TCP checksum (and skip recalculation
    /// for it). Combined with `fake_ttl` either signal enables the fake.
    #[serde(default)]
    pub wrong_checksum: bool,
    /// Add a TCP MD5-signature option (kind 19, 18 bytes + 2 NOP pad) to
    /// decoy fake segments (zapret `md5sig`/`tcp_md5` fooling). Orthogonal
    /// to `fake_mode`; also enables the fake on its own.
    #[serde(default)]
    pub md5sig: bool,
    /// Target TLS record byte size for the benign decoy `ClientHello` via
    /// TLS `padding` extension (`0x0015`), e.g. `Some(517)` to match standard
    /// browser/`GoodbyeDPI` fake payload sizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_padding: Option<usize>,
    /// Shift the TCP Timestamp option (`kind 8`, `TSval`) backward on decoy
    /// fake segments when the original packet carries a TS option.
    #[serde(default)]
    pub badts: bool,
    /// Inject decoy fake segment(s) between the split segments rather than
    /// before them (zapret `fakedsplit`/`fakeddisorder` placement).
    #[serde(default)]
    pub fake_in_middle: bool,
    /// Reserved for stateful full-flow TLS record fragmentation (defeats DPIs
    /// that reassemble TCP streams but fail to reassemble multiple TLS records).
    /// Intentionally inactive in the stateless handshake-only path to prevent
    /// TCP sequence desync across subsequent packets.
    #[serde(default)]
    pub tlsrec: bool,
    /// Shift the TCP ACK number backward on decoy fake segments (`badack`
    /// fooling) so strict stacks ignore the decoy while stateless DPI parses it.
    #[serde(default)]
    pub badack: bool,
    /// Optional reduced TCP receive window advertised on the outbound
    /// `ClientHello` segments (`wsize`). `None` preserves the OS window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsize: Option<u16>,
    /// Rewrite HTTP `Host:` header casing to `hOsT:` on port 80 requests
    /// (valid RFC 9110 case-insensitive header name).
    #[serde(default)]
    pub hostcase: bool,
    /// Explicit fake strategy (Phase 3). `None` = legacy ttl/checksum combo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_mode: Option<FakeMode>,
    /// How many decoy fake segments to inject per treated packet (1..=8).
    #[serde(default = "default_one_u8")]
    pub fake_repeats: u8,
    /// Send segment 2 before segment 1. (`out_of_order` is the legacy alias.)
    #[serde(default, alias = "out_of_order")]
    pub reverse_order: bool,
    /// Split the HTTP `Host:` header value into two TCP segments (port 80).
    #[serde(default)]
    pub split_http_host: bool,
    /// Skip transforms for TCP payloads larger than this (`GoodbyeDPI`
    /// `--max-payload`); `None` = no limit.
    #[serde(default = "default_max_payload")]
    pub max_payload: Option<usize>,
    /// What to do with QUIC (UDP/443) traffic of matched processes.
    #[serde(default)]
    pub quic_policy: QuicPolicy,
    /// Voice/STUN UDP fake treatment for matched processes.
    #[serde(default)]
    pub udp_fake: UdpFakeConfig,
}

impl DpiProfile {
    /// Effective split point (bytes into the SNI hostname / Host value).
    pub fn effective_split_offset(&self) -> usize {
        match self.split_offset {
            Some(offset) => usize::from(offset),
            None => usize::from(self.sni_split_size),
        }
    }

    /// Whether a decoy fake segment should be emitted with the real segments.
    pub fn fake_enabled(&self) -> bool {
        self.fake_mode.is_some()
            || self.fake_ttl.is_some()
            || self.wrong_checksum
            || self.md5sig
            || self.badts
            || self.badack
    }
}

impl Default for DpiProfile {
    fn default() -> Self {
        Self {
            split_sni: true,
            split_offset: None,
            sni_split_size: default_sni_split_size(),
            split_mode: None,
            seqovl: None,
            fake_ttl: None,
            wrong_checksum: false,
            md5sig: false,
            fake_padding: None,
            badts: false,
            fake_in_middle: false,
            tlsrec: false,
            badack: false,
            wsize: None,
            hostcase: false,
            fake_mode: None,
            fake_repeats: default_one_u8(),
            reverse_order: false,
            split_http_host: false,
            max_payload: default_max_payload(),
            quic_policy: QuicPolicy::default(),
            udp_fake: UdpFakeConfig::default(),
        }
    }
}

fn default_sni_split_size() -> u16 {
    2
}

/// QUIC/UDP handling policy for matched processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuicPolicy {
    /// Leave UDP traffic untouched (safest default).
    #[default]
    PassThrough,
    /// Drop UDP/443 so clients fall back to TCP/TLS.
    Block,
    /// Drop only QUIC Initial packets (long header, large payload) on
    /// UDP/443 so the client falls back to TCP/TLS without a stall.
    DropInitial,
}

/// SOCKS5 / HTTP proxy endpoint. Credentials are optional; note that a
/// plaintext TOML file is not a secret store (see ARCHITECTURE.md) — a
/// credential-store integration is planned for the backend phase.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// `WireGuard` backend reference. Private keys never live in this file: the
/// backend points at an existing `WireGuard` `.conf` instead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WgConfig {
    pub config_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_TOML: &str = r#"
version = 1

[[rules]]
id = "discord"
name = "Discord"
enabled = true
include_children = true
match_criteria = { type = "glob", pattern = '**\Discord\app-*\Discord.exe' }
mode = { type = "dpi_bypass", config = { sni_split_size = 1, fake_ttl = 3, out_of_order = true, quic_policy = "block" } }

[[rules]]
id = "tool"
name = "Tool"
match_criteria = { type = "path_prefix", prefix = 'C:\Apps\Tool\' }
mode = { type = "socks5", config = { host = "127.0.0.1", port = 1080 } }

[[rules]]
id = "game-vpn"
name = "Game VPN"
enabled = false
match_criteria = { type = "exact_name", exe_name = "Game.exe" }
mode = { type = "wireguard", config = { config_path = 'C:\ProgramData\byproc\wg0.conf' } }
"#;

    #[test]
    fn example_toml_parses_all_modes() {
        let cfg = AppConfig::from_toml_str(EXAMPLE_TOML).expect("example TOML must parse");
        assert_eq!(cfg.version, AppConfig::SCHEMA_VERSION);
        assert_eq!(cfg.rules.len(), 3);

        let discord = &cfg.rules[0];
        assert_eq!(discord.id, "discord");
        assert!(discord.enabled);
        assert!(discord.include_children);
        assert_eq!(
            discord.match_criteria,
            MatchCriteria::Glob {
                pattern: r"**\Discord\app-*\Discord.exe".to_string()
            }
        );
        assert_eq!(
            discord.mode,
            RouteMode::DpiBypass(DpiProfile {
                split_sni: true,
                split_offset: None,
                sni_split_size: 1,
                split_mode: None,
                seqovl: None,
                fake_ttl: Some(3),
                wrong_checksum: false,
                md5sig: false,
                fake_padding: None,
                badts: false,
                fake_in_middle: false,
                tlsrec: false,
                badack: false,
                wsize: None,
                hostcase: false,
                fake_mode: None,
                fake_repeats: 1,
                reverse_order: true, // legacy `out_of_order` alias in TOML above
                split_http_host: false,
                max_payload: Some(4096),
                quic_policy: QuicPolicy::Block,
                udp_fake: UdpFakeConfig::default(),
            })
        );

        let tool = &cfg.rules[1];
        assert_eq!(
            tool.mode,
            RouteMode::Socks5(ProxyConfig {
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: None,
                password: None,
            })
        );

        let wg = &cfg.rules[2];
        assert!(!wg.enabled);
        assert_eq!(
            wg.mode,
            RouteMode::WireGuard(WgConfig {
                config_path: r"C:\ProgramData\byproc\wg0.conf".to_string(),
                interface_name: None,
            })
        );
    }

    #[test]
    fn defaults_are_applied() {
        let toml = r#"
[[rules]]
id = "minimal"
name = "Minimal"
match_criteria = { type = "exact_name", exe_name = "Minimal.exe" }
mode = { type = "dpi_bypass", config = {} }
"#;
        let cfg = AppConfig::from_toml_str(toml).expect("minimal TOML must parse");
        let rule = &cfg.rules[0];
        assert!(rule.enabled, "enabled defaults to true");
        assert!(!rule.include_children, "include_children defaults to false");
        assert_eq!(rule.mode, RouteMode::DpiBypass(DpiProfile::default()));
        assert_eq!(
            DpiProfile::default(),
            DpiProfile {
                split_sni: true,
                split_offset: None,
                sni_split_size: 2,
                split_mode: None,
                seqovl: None,
                fake_ttl: None,
                wrong_checksum: false,
                md5sig: false,
                fake_padding: None,
                badts: false,
                fake_in_middle: false,
                tlsrec: false,
                badack: false,
                wsize: None,
                hostcase: false,
                fake_mode: None,
                fake_repeats: 1,
                reverse_order: false,
                split_http_host: false,
                max_payload: Some(4096),
                quic_policy: QuicPolicy::PassThrough,
                udp_fake: UdpFakeConfig::default(),
            }
        );
        assert_eq!(DpiProfile::default().effective_split_offset(), 2);
        assert!(!DpiProfile::default().fake_enabled());
    }

    #[test]
    fn toml_roundtrip_preserves_everything() {
        let cfg = AppConfig::from_toml_str(EXAMPLE_TOML).expect("example must parse");
        let serialized = cfg.to_toml_string().expect("config must serialize");
        let reparsed = AppConfig::from_toml_str(&serialized).expect("serialized form must parse");
        assert_eq!(cfg, reparsed);
    }

    #[test]
    fn any_criteria_and_phase3_profile_fields_parse() {
        let toml = r#"
dns_mode = "force_doh"

[[rules]]
id = "discord"
name = "Discord"
include_children = true
match_criteria = { type = "any", patterns = [{ type = "glob", pattern = '**\Discord\app-*\Discord.exe' }, { type = "glob", pattern = '**\Discord\Update.exe' }] }

[rules.mode]
type = "dpi_bypass"

[rules.mode.config]
seqovl = 1
fake_repeats = 6
max_payload = 1200
quic_policy = "drop_initial"

[rules.mode.config.split_mode]
payload_offset = 1

[rules.mode.config.fake_mode.auto_ttl]
delta = 1
min_ttl = 3
max_ttl = 15

[rules.mode.config.udp_fake]
enabled = true
auto_ttl = true
first_packets = 2
fake_repeats = 4

[[rules]]
id = "multi"
name = "Multi"
match_criteria = { type = "exact_name", exe_name = "Multi.exe" }
mode = { type = "dpi_bypass", config = { split_mode = { multi_split = [1, 2, 5] }, fake_mode = "wrong_checksum" } }
"#;
        let cfg = AppConfig::from_toml_str(toml).expect("phase3 TOML must parse");
        assert_eq!(cfg.dns_mode, DnsMode::ForceDoh);
        let discord = &cfg.rules[0];
        assert_eq!(
            discord.match_criteria,
            MatchCriteria::Any {
                patterns: vec![
                    MatchCriteria::Glob {
                        pattern: r"**\Discord\app-*\Discord.exe".to_string()
                    },
                    MatchCriteria::Glob {
                        pattern: r"**\Discord\Update.exe".to_string()
                    },
                ],
            }
        );
        let RouteMode::DpiBypass(profile) = &discord.mode else {
            panic!("expected dpi_bypass");
        };
        assert_eq!(profile.split_mode, Some(SplitMode::PayloadOffset(1)));
        assert_eq!(profile.seqovl, Some(1));
        assert_eq!(
            profile.fake_mode,
            Some(FakeMode::AutoTtl {
                delta: 1,
                min_ttl: 3,
                max_ttl: 15,
            })
        );
        assert_eq!(profile.fake_repeats, 6);
        assert_eq!(profile.max_payload, Some(1200));
        assert!(profile.udp_fake.enabled);
        assert!(profile.udp_fake.auto_ttl);
        assert_eq!(profile.udp_fake.first_packets, 2);
        assert_eq!(profile.udp_fake.fake_repeats, 4);

        let RouteMode::DpiBypass(multi) = &cfg.rules[1].mode else {
            panic!("expected dpi_bypass");
        };
        assert_eq!(multi.split_mode, Some(SplitMode::MultiSplit(vec![1, 2, 5])));
        assert_eq!(multi.fake_mode, Some(FakeMode::WrongChecksum));

        // Roundtrip preserves the new shapes.
        let serialized = cfg.to_toml_string().expect("serialize");
        let reparsed = AppConfig::from_toml_str(&serialized).expect("reparse");
        assert_eq!(cfg, reparsed);

        // Defaults: dns_mode = Auto when absent.
        assert_eq!(AppConfig::default().dns_mode, DnsMode::Auto);
    }

    #[test]
    fn md5sig_field_parses_and_roundtrips() {
        let toml = r#"
[[rules]]
id = "discord"
name = "Discord"
match_criteria = { type = "exact_name", exe_name = "Discord.exe" }
mode = { type = "dpi_bypass", config = { fake_ttl = 3, md5sig = true, quic_policy = "drop_initial" } }
"#;
        let cfg = AppConfig::from_toml_str(toml).expect("md5sig TOML must parse");
        let RouteMode::DpiBypass(profile) = &cfg.rules[0].mode else {
            panic!("expected dpi_bypass");
        };
        assert!(profile.md5sig);
        assert_eq!(profile.fake_ttl, Some(3));
        assert!(profile.fake_enabled());
        let serialized = cfg.to_toml_string().expect("serialize");
        let reparsed = AppConfig::from_toml_str(&serialized).expect("reparse");
        assert_eq!(cfg, reparsed);
    }

    #[test]
    fn padding_badts_and_fake_in_middle_parse_and_roundtrip() {
        let toml = r#"
[[rules]]
id = "discord"
name = "Discord"
match_criteria = { type = "exact_name", exe_name = "Discord.exe" }
mode = { type = "dpi_bypass", config = { fake_ttl = 3, fake_padding = 517, badts = true, fake_in_middle = true, reverse_order = true } }
"#;
        let cfg = AppConfig::from_toml_str(toml).expect("new DPI TOML must parse");
        let RouteMode::DpiBypass(profile) = &cfg.rules[0].mode else {
            panic!("expected dpi_bypass");
        };
        assert_eq!(profile.fake_padding, Some(517));
        assert!(profile.badts);
        assert!(profile.fake_in_middle);
        assert!(profile.reverse_order);
        assert!(profile.fake_enabled());
        let serialized = cfg.to_toml_string().expect("serialize");
        let reparsed = AppConfig::from_toml_str(&serialized).expect("reparse");
        assert_eq!(cfg, reparsed);
    }

    #[test]
    fn tlsrec_badack_wsize_and_hostcase_parse_and_roundtrip() {
        let toml = r#"
[[rules]]
id = "browser"
name = "Browser"
match_criteria = { type = "exact_name", exe_name = "brave.exe" }
mode = { type = "dpi_bypass", config = { tlsrec = true, badack = true, wsize = 1, hostcase = true, split_http_host = true } }
"#;
        let cfg = AppConfig::from_toml_str(toml).expect("v0.2.5 DPI TOML must parse");
        let RouteMode::DpiBypass(profile) = &cfg.rules[0].mode else {
            panic!("expected dpi_bypass");
        };
        assert!(profile.tlsrec);
        assert!(profile.badack);
        assert_eq!(profile.wsize, Some(1));
        assert!(profile.hostcase);
        assert!(profile.split_http_host);
        assert!(profile.fake_enabled());
        let serialized = cfg.to_toml_string().expect("serialize");
        let reparsed = AppConfig::from_toml_str(&serialized).expect("reparse");
        assert_eq!(cfg, reparsed);
    }

    #[test]
    fn diagnostics_log_defaults_on_and_roundtrips() {
        let minimal = AppConfig::from_toml_str("version = 1\n").expect("minimal config");
        assert!(minimal.diagnostics_log);

        let disabled_toml = "version = 1\ndiagnostics_log = false\n";
        let cfg = AppConfig::from_toml_str(disabled_toml).expect("disabled config");
        assert!(!cfg.diagnostics_log);
        let serialized = cfg.to_toml_string().expect("serialize");
        let reparsed = AppConfig::from_toml_str(&serialized).expect("reparse");
        assert_eq!(cfg, reparsed);
        assert!(!reparsed.diagnostics_log);
    }

    #[test]
    fn route_mode_kind_strings_are_stable() {
        assert_eq!(RouteMode::default().kind(), "dpi_bypass");
        assert_eq!(
            RouteMode::HttpProxy(ProxyConfig {
                host: "127.0.0.1".into(),
                port: 8080,
                username: None,
                password: None,
            })
            .kind(),
            "http_proxy"
        );
        assert_eq!(
            RouteMode::WireGuard(WgConfig {
                config_path: "wg.conf".into(),
                interface_name: None,
            })
            .kind(),
            "wireguard"
        );
    }
}
