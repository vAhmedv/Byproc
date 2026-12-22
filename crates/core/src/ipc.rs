//! Engine <-> tray IPC protocol.
//!
//! Transport: Windows Named Pipe [`ENGINE_PIPE_NAME`], one JSON object per
//! line (JSON-lines framing), protected by a strict per-line size limit on
//! the server side. Each envelope carries an `id` so responses can be
//! correlated with requests.
//!
//! Protocol 1.1 (Phase 1): adds `GetRules`, richer `Status` (capture
//! state, uptime), per-rule `Metrics`, and grouped `RunningApp` entries in
//! `ActiveProcesses`.

use crate::config::AppConfig;
use crate::error::Result;
use serde::{Deserialize, Serialize};

/// IPC endpoint of the privileged engine (`\\.\pipe\byproc-ipc` on Windows,
/// `/run/byproc/byproc.sock` on Unix/Linux). The unprivileged UI/CLI connects
/// here; the engine service listens with restricted ACL/permissions.
#[cfg(windows)]
pub const ENGINE_PIPE_NAME: &str = r"\\.\pipe\byproc-ipc";
#[cfg(unix)]
pub const ENGINE_PIPE_NAME: &str = "/run/byproc/byproc.sock";

/// Protocol version. Bump when the wire format changes incompatibly.
/// 1.2 (Phase 2): `Status` gains capture backend + passthrough counter;
/// `RuleMetrics` gains flow/modified/quic counters.
/// 1.3 (Phase 3): `RunAutoTune` request; `Status` gains active profile,
/// DNS status and last diagnosis; `RuleMetrics` gains UDP-fake and
/// send-failure counters.
/// 1.4 (Phase 5): `GetLogs` request + `Logs` response carrying bounded
/// diagnostic lines and live Auto-Tune progress fields.
pub const PROTOCOL_VERSION: &str = "1.4";

/// One deduplicated running application, as reported to the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningApp {
    pub exe_name: String,
    /// Full path when known; empty for protected processes we could only
    /// identify by exe name.
    pub exe_path: String,
    /// All live pids for this application (Electron apps spawn many).
    pub pids: Vec<u32>,
    /// Id of the enabled rule currently governing this app, if any.
    pub matched_rule_id: Option<String>,
    /// True when *any* rule (enabled or disabled) already targets this app;
    /// the tray must not offer "add rule" for these.
    pub has_rule: bool,
}

/// Per-rule live counters for `GetMetrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetrics {
    pub rule_id: String,
    pub active_processes: usize,
    pub tcp_connections: usize,
    pub udp_endpoints: usize,
    /// Flows of this rule currently registered in the capture flow table.
    #[serde(default)]
    pub active_flows: usize,
    /// Real segments injected by DPI transforms for this rule.
    #[serde(default)]
    pub packets_modified: u64,
    /// QUIC Initial packets dropped for this rule.
    #[serde(default)]
    pub quic_dropped: u64,
    /// Decoy UDP datagrams injected for voice/STUN protection.
    #[serde(default)]
    pub udp_fakes_sent: u64,
    /// Failed `WinDivertSend` calls attributed to this rule.
    #[serde(default)]
    pub send_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub id: u64,
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpcResponse {
    pub id: u64,
    pub response: Response,
}

/// Requests the tray can send to the engine. Adjacently tagged:
/// `{"type":"toggle_engine","payload":{"enabled":true}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum Request {
    GetStatus,
    GetRules,
    ToggleEngine { enabled: bool },
    SetRules { config: AppConfig },
    ListActiveProcesses { include_system: bool },
    GetMetrics,
    GetLogs,
    RunAutoTune,
    RunAutoTuneForRule { rule_id: String },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum Response {
    Status {
        /// Engine master switch is on (false = paused via `ToggleEngine`).
        engine_running: bool,
        /// Capture handle currently acquired (false = fully released,
        /// zero driver footprint).
        capture_active: bool,
        /// Active capture backend: `"mock"` (`--dry-run`) or `"windivert"`.
        capture_backend: String,
        /// Packets the NETWORK layer passed through unmatched so far.
        unmatched_passthrough: u64,
        /// Auto-tune winner profile name (empty = none found/applied yet).
        active_profile_name: String,
        /// DNS recovery state: `clean`, `auto_doh_active`, `force_doh`, `off`.
        dns_status: String,
        /// Human-readable summary of the last classification/auto-tune run.
        last_diagnosis: String,
        rules_count: usize,
        active_rules_count: usize,
        uptime_secs: u64,
        version: String,
        /// Engine binary semver (e.g. `"0.2.2"`); empty for pre-v0.2.2 services.
        #[serde(default)]
        engine_version: String,
    },
    Rules {
        config: AppConfig,
    },
    Ack {
        message: String,
    },
    ActiveProcesses {
        apps: Vec<RunningApp>,
    },
    Metrics {
        per_rule: Vec<RuleMetrics>,
        bypassed_bytes: u64,
        packets_seen: u64,
        active_flows: u64,
    },
    Logs {
        lines: Vec<String>,
        autotune_running: bool,
        autotune_step: usize,
        autotune_total: usize,
        autotune_current: String,
        autotune_elapsed_ms: u64,
    },
    Error {
        message: String,
    },
}

pub fn encode_request(req: &IpcRequest) -> Result<String> {
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    Ok(line)
}

pub fn decode_request(line: &str) -> Result<IpcRequest> {
    Ok(serde_json::from_str(line.trim())?)
}

pub fn encode_response(resp: &IpcResponse) -> Result<String> {
    let mut line = serde_json::to_string(resp)?;
    line.push('\n');
    Ok(line)
}

pub fn decode_response(line: &str) -> Result<IpcResponse> {
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    fn sample_config() -> AppConfig {
        AppConfig::from_toml_str(
            "[[rules]]\nid=\"x\"\nname=\"X\"\n\
             match_criteria={type=\"exact_name\",exe_name=\"X.exe\"}\n\
             mode={type=\"dpi_bypass\",config={}}\n",
        )
        .expect("sample config must parse")
    }

    #[test]
    fn request_json_lines_roundtrip() {
        let requests = vec![
            Request::GetStatus,
            Request::GetRules,
            Request::ToggleEngine { enabled: true },
            Request::ToggleEngine { enabled: false },
            Request::SetRules {
                config: sample_config(),
            },
            Request::ListActiveProcesses {
                include_system: false,
            },
            Request::ListActiveProcesses {
                include_system: true,
            },
            Request::GetMetrics,
            Request::GetLogs,
            Request::RunAutoTune,
            Request::RunAutoTuneForRule {
                rule_id: "discord".to_string(),
            },
            Request::Shutdown,
        ];
        for (i, request) in requests.into_iter().enumerate() {
            let envelope = IpcRequest {
                id: u64::try_from(i).expect("test index fits in u64") + 1,
                request,
            };
            let line = encode_request(&envelope).expect("encode must succeed");
            assert!(line.ends_with('\n'), "framing is one object per line");
            assert_eq!(line.matches('\n').count(), 1, "exactly one line");
            let decoded = decode_request(&line).expect("decode must succeed");
            assert_eq!(envelope, decoded);
        }
    }

    #[test]
    fn response_json_lines_roundtrip() {
        let responses = vec![
            Response::Status {
                engine_running: true,
                capture_active: true,
                capture_backend: "windivert".to_string(),
                unmatched_passthrough: 9,
                active_profile_name: "tr-zapret-badseq".to_string(),
                dns_status: "clean".to_string(),
                last_diagnosis: "SNI DPI blocked; winner tr-zapret-badseq in 812ms".to_string(),
                rules_count: 3,
                active_rules_count: 2,
                uptime_secs: 42,
                version: PROTOCOL_VERSION.to_string(),
                engine_version: "0.2.2".to_string(),
            },
            Response::Rules {
                config: sample_config(),
            },
            Response::Ack {
                message: "rules updated".to_string(),
            },
            Response::ActiveProcesses {
                apps: vec![RunningApp {
                    exe_name: "Discord.exe".to_string(),
                    exe_path: r"C:\Discord\Discord.exe".to_string(),
                    pids: vec![42, 43],
                    matched_rule_id: Some("discord".to_string()),
                    has_rule: true,
                }],
            },
            Response::Metrics {
                per_rule: vec![RuleMetrics {
                    rule_id: "discord".to_string(),
                    active_processes: 2,
                    tcp_connections: 5,
                    udp_endpoints: 1,
                    active_flows: 3,
                    packets_modified: 11,
                    quic_dropped: 2,
                    udp_fakes_sent: 7,
                    send_failures: 1,
                }],
                bypassed_bytes: 1024,
                packets_seen: 7,
                active_flows: 1,
            },
            Response::Logs {
                lines: vec!["[13:40:00] [INFO] test".to_string()],
                autotune_running: true,
                autotune_step: 3,
                autotune_total: 14,
                autotune_current: "tr-goodbyedpi-5".to_string(),
                autotune_elapsed_ms: 412,
            },
            Response::Error {
                message: "boom".to_string(),
            },
        ];
        for (i, response) in responses.into_iter().enumerate() {
            let envelope = IpcResponse {
                id: u64::try_from(i).expect("test index fits in u64") + 1,
                response,
            };
            let line = encode_response(&envelope).expect("encode must succeed");
            let decoded = decode_response(&line).expect("decode must succeed");
            assert_eq!(envelope, decoded);
        }
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode_request("{not json").is_err());
        assert!(decode_response("").is_err());
    }
}
