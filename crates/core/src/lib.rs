//! byproc-core — shared contracts for the byproc split-tunnel tool.
//!
//! This crate is intentionally pure Rust: no Windows APIs, no drivers, no
//! async runtime, no administrator rights required. It defines the config
//! schema ([`config`]), the process rule matcher ([`matcher`]), and the
//! engine<->tray IPC protocol ([`ipc`]) so every other crate — and every
//! unit test — can depend on plain data and pure functions.
//!
//! Architectural invariants live in AGENTS.md / ARCHITECTURE.md at the
//! repository root. The short version: only listed applications (and their
//! opted-in children) are ever touched; system network settings are never
//! modified; engine handles are RAII-owned so a crash cannot leave the
//! machine's networking in a broken state.

pub mod config;
pub mod dpi;
pub mod error;
pub mod ipc;
pub mod matcher;

pub use config::{
    AppConfig, AppRule, DnsMode, DpiProfile, FakeMode, MatchCriteria, ProxyConfig, QuicPolicy,
    RouteMode, SplitMode, UdpFakeConfig, WgConfig,
};
pub use dpi::{
    extract_flow_key, find_sni_span, process_packet, process_packet_with_distance,
    summarize_packet, FlowKey, OutPacket, PacketAction, PacketSummary,
};
pub use error::{Error, Result};
pub use ipc::{
    decode_request, decode_response, encode_request, encode_response, IpcRequest, IpcResponse,
    Request, Response, RuleMetrics, RunningApp, ENGINE_PIPE_NAME, PROTOCOL_VERSION,
};
pub use matcher::{ProcessSnapshot, RuleMatcher};
