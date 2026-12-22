//! Automatic ISP profiling (Phase 3): block classification, isolated
//! probe ladder, network-change watcher, and per-network profile cache.
//!
//! Isolation invariant: probes run on engine-owned sockets whose flows are
//! pre-seeded into the capture `FlowTable` under the reserved
//! `__probe__` rule id. Games and every other application observe zero
//! change; the probe entry is removed when the probe ends.

use crate::flow::FlowTable;
use byproc_core::dpi::{build_client_hello_payload, server_distance, FlowKey};
use byproc_core::{DpiProfile, FakeMode, QuicPolicy, SplitMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::sync::mpsc::{channel, Sender};
#[cfg(windows)]
use std::sync::Arc;
use std::time::{Duration, Instant};
#[cfg(windows)]
use tracing::{debug, info};
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetIpForwardTable, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE,
};

pub const PROBE_RULE_ID: &str = "__probe__";
pub const PROBE_TARGET_HOST: &str = "discord.com";
pub const PROBE_CONFIRM_HOSTS: [&str; 3] = [
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "updates.discord.com",
];
pub const PROBE_PORT: u16 = 443;
pub const STUN_PROBE_HOST: &str = "stun.cloudflare.com";
pub const STUN_PROBE_PORT: u16 = 3478;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Resolved hostname + IP pair used for multi-target and IPv6 confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    pub host: &'static str,
    pub ip: IpAddr,
}

/// `MIB_IPFORWARDROW` is 10 u32 fields (40 bytes) on all supported targets.
#[cfg(windows)]
const MIB_FORWARD_ROW_LEN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnosis {
    NoDpiNeeded,
    SniDpi,
    IpBlocked,
}

impl Diagnosis {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoDpiNeeded => "no_dpi",
            Self::SniDpi => "sni_dpi",
            Self::IpBlocked => "ip_blocked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AutoTuneOutcome {
    pub diagnosis: Diagnosis,
    pub winner_name: Option<&'static str>,
    pub winner_profile: Option<DpiProfile>,
    pub elapsed_ms: u128,
    pub tried: Vec<&'static str>,
}

/// Detailed result of one probe connection for live Auto-Tune diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeDetail {
    ServerHello { ms: u64 },
    Rst { ms: u64 },
    TlsAlert { code: u8, ms: u64 },
    Timeout { ms: u64 },
    ConnectError { message: String },
    WriteError { message: String },
    UnexpectedBytes { len: usize, ms: u64 },
}

impl ProbeDetail {
    pub fn passed(&self) -> bool {
        matches!(self, Self::ServerHello { .. })
    }

    pub fn format_short(&self) -> String {
        match self {
            Self::ServerHello { ms } => format!("PASS ServerHello ({ms} ms)"),
            Self::Rst { ms } => format!("RST ({ms} ms)"),
            Self::TlsAlert { code, ms } => format!("TLS alert 0x{code:02x} ({ms} ms)"),
            Self::Timeout { ms } => format!("TIMEOUT ({ms} ms)"),
            Self::ConnectError { message } => format!("bağlantı hatası: {message}"),
            Self::WriteError { message } => format!("gönderim hatası: {message}"),
            Self::UnexpectedBytes { len, ms } => format!("beklenmeyen yanıt ({len} B, {ms} ms)"),
        }
    }
}

/// Live progress event emitted by [`run_autotune_with_progress`].
#[derive(Debug, Clone)]
pub enum AutoTuneEvent {
    Diagnosed {
        diagnosis: Diagnosis,
        detail: String,
    },
    Testing {
        step: usize,
        total: usize,
        name: &'static str,
    },
    CandidateDone {
        step: usize,
        total: usize,
        name: &'static str,
        passed: bool,
        detail: String,
    },
    Ipv6Check {
        passed: bool,
        detail: String,
    },
}

/// Classify the path to `ip:port`: SYN probe, then one raw `ClientHello`.
/// `ServerHello` back => `NoDpiNeeded`; RST/timeout after hello => `SniDpi`;
/// SYN itself failing => `IpBlocked`.
pub fn classify_target(ip: IpAddr, port: u16) -> Diagnosis {
    let addr = SocketAddr::new(ip, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(2000)) else {
        return Diagnosis::IpBlocked;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
    let hello = build_client_hello_payload(PROBE_TARGET_HOST);
    if stream.write_all(&hello).is_err() {
        return Diagnosis::SniDpi;
    }
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(n) if n >= 6 => {
            if looks_like_server_hello(&buf[..n]) {
                Diagnosis::NoDpiNeeded
            } else {
                Diagnosis::SniDpi
            }
        }
        _ => Diagnosis::SniDpi,
    }
}

fn looks_like_server_hello(bytes: &[u8]) -> bool {
    bytes.len() >= 6 && bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[5] == 0x02
}

fn base_profile() -> DpiProfile {
    DpiProfile {
        split_sni: true,
        quic_policy: QuicPolicy::DropInitial,
        ..DpiProfile::default()
    }
}

fn fixed_ttl_profile(ttl: u8) -> DpiProfile {
    let mut profile = base_profile();
    profile.split_mode = Some(SplitMode::PayloadOffset(2));
    profile.fake_mode = Some(FakeMode::FixedTtl(ttl));
    profile.fake_repeats = 4;
    profile
}

fn md5sig_profile(fake_mode: Option<FakeMode>, fake_ttl: Option<u8>, seq_pos: usize) -> DpiProfile {
    let mut profile = base_profile();
    profile.split_mode = Some(SplitMode::PayloadOffset(seq_pos));
    profile.reverse_order = seq_pos == 1;
    profile.seqovl = (seq_pos == 1).then_some(1);
    profile.fake_ttl = fake_ttl;
    profile.fake_mode = fake_mode;
    profile.md5sig = true;
    profile.fake_repeats = 2;
    profile
}

/// Ordered candidate ladder, lightest first (TR-ISP evidence based).
pub fn strategy_ladder() -> Vec<(&'static str, DpiProfile)> {
    let mut disorder = base_profile();
    disorder.split_mode = Some(SplitMode::PayloadOffset(2));
    disorder.reverse_order = true;
    disorder.seqovl = Some(1);

    let mut badseq = base_profile();
    badseq.split_mode = Some(SplitMode::PayloadOffset(1));
    badseq.fake_mode = Some(FakeMode::WrongSeq { offset: -10000 });
    badseq.fake_repeats = 6;

    // Matches captured GoodbyeDPI -5 wire behavior: auto-ttl [1-4-10].
    let mut auto = base_profile();
    auto.split_mode = Some(SplitMode::PayloadOffset(2));
    auto.reverse_order = true;
    auto.fake_mode = Some(FakeMode::AutoTtl {
        delta: 1,
        min_ttl: 3,
        max_ttl: 10,
    });

    // Combined AutoTtl + seqovl split at payload offset 1.
    let mut combo = base_profile();
    combo.split_mode = Some(SplitMode::PayloadOffset(1));
    combo.fake_mode = Some(FakeMode::AutoTtl {
        delta: 1,
        min_ttl: 3,
        max_ttl: 10,
    });
    combo.fake_repeats = 4;
    combo.seqovl = Some(1);

    // Multi-point split with lossless seqovl (works across varied middleboxes).
    let mut multisplit = base_profile();
    multisplit.split_mode = Some(SplitMode::MultiSplit(vec![1, 40]));
    multisplit.seqovl = Some(1);

    // Fake-in-middle reverse disorder (zapret fakeddisorder style).
    let mut fakeddisorder = fixed_ttl_profile(3);
    fakeddisorder.reverse_order = true;
    fakeddisorder.fake_in_middle = true;
    fakeddisorder.fake_repeats = 2;

    // Realistic-size (~517 B) padded benign fake ClientHello.
    let mut padded517 = fixed_ttl_profile(3);
    padded517.reverse_order = true;
    padded517.fake_padding = Some(517);
    padded517.fake_repeats = 2;

    // Corrupted TCP Timestamp option (kind 8) decoy fake.
    let mut badts = fixed_ttl_profile(3);
    badts.reverse_order = true;
    badts.badts = true;
    badts.fake_repeats = 2;

    // Corrupted TCP ACK decoy fake (badack fooling).
    let mut badack = fixed_ttl_profile(3);
    badack.reverse_order = true;
    badack.badack = true;
    badack.fake_repeats = 2;

    let mut wrong_cksum = base_profile();
    wrong_cksum.split_mode = Some(SplitMode::PayloadOffset(2));
    wrong_cksum.reverse_order = true;
    wrong_cksum.fake_mode = Some(FakeMode::WrongChecksum);

    let mut clean = base_profile();
    clean.split_mode = Some(SplitMode::SniOffset(2));

    vec![
        ("tr-disorder-seqovl", disorder),
        ("tr-zapret-badseq", badseq),
        ("tr-goodbyedpi-5", auto),
        ("tr-combo-badseq-autottl", combo),
        ("tr-multisplit-1-40", multisplit),
        ("tr-fakeddisorder-ttl3", fakeddisorder),
        ("tr-padded-fake-517", padded517),
        ("tr-badts-ttl3", badts),
        ("tr-badack-ttl3", badack),
        ("tr-fake-ttl-5", fixed_ttl_profile(5)),
        ("tr-fake-ttl-8", fixed_ttl_profile(8)),
        ("tr-fake-ttl-3", fixed_ttl_profile(3)),
        ("tr-fake-ttl-4", fixed_ttl_profile(4)),
        ("tr-fake-ttl-2", fixed_ttl_profile(2)),
        ("tr-md5sig", md5sig_profile(None, None, 2)),
        (
            "tr-md5sig-ttl3",
            md5sig_profile(Some(FakeMode::FixedTtl(3)), None, 2),
        ),
        (
            "tr-md5sig-badseq",
            md5sig_profile(Some(FakeMode::WrongSeq { offset: -10000 }), None, 1),
        ),
        (
            "tr-md5sig-ttl3-badseq",
            md5sig_profile(Some(FakeMode::WrongSeq { offset: -10000 }), Some(3), 1),
        ),
        ("tr-wrong-chksum", wrong_cksum),
        ("clean-sni-split", clean),
    ]
}

fn probe_twice_detail_with_ttl(
    table: &FlowTable,
    candidate: &DpiProfile,
    ip: IpAddr,
    port: u16,
) -> (bool, String, Option<u8>) {
    let (first, ttl1) = probe_once_host_with_ttl(table, candidate, PROBE_TARGET_HOST, ip, port);
    if !first.passed() {
        return (false, first.format_short(), ttl1);
    }
    let (second, ttl2) = probe_once_host_with_ttl(table, candidate, PROBE_TARGET_HOST, ip, port);
    let ttl = ttl1.or(ttl2);
    if !second.passed() {
        return (false, format!("2. deneme: {}", second.format_short()), ttl);
    }
    (true, format!("2/2 {}", second.format_short()), ttl)
}

fn probe_once_host_with_ttl(
    table: &FlowTable,
    candidate: &DpiProfile,
    host: &str,
    ip: IpAddr,
    port: u16,
) -> (ProbeDetail, Option<u8>) {
    let addr = SocketAddr::new(ip, port);
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
        Ok(s) => s,
        Err(e) => {
            return (
                ProbeDetail::ConnectError {
                    message: e.to_string(),
                },
                None,
            );
        }
    };
    let Ok(local) = stream.local_addr() else {
        return (
            ProbeDetail::ConnectError {
                message: "local_addr failed".to_string(),
            },
            None,
        );
    };
    let key = FlowKey {
        protocol: 6,
        local_ip: local.ip(),
        local_port: local.port(),
        remote_ip: ip,
        remote_port: port,
    };
    table.insert(key.clone(), PROBE_RULE_ID.to_string(), candidate.clone());
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let hello = build_client_hello_payload(host);
    let sent_at = Instant::now();
    let detail = if let Err(e) = stream.write_all(&hello) {
        ProbeDetail::WriteError {
            message: e.to_string(),
        }
    } else {
        let mut buf = [0u8; 2048];
        match stream.read(&mut buf) {
            Ok(n) if n >= 6 && looks_like_server_hello(&buf[..n]) => ProbeDetail::ServerHello {
                ms: u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            Ok(n) if n >= 7 && buf[0] == 0x15 => ProbeDetail::TlsAlert {
                code: buf[6],
                ms: u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            Ok(0) => ProbeDetail::Rst {
                ms: u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            Ok(n) => ProbeDetail::UnexpectedBytes {
                len: n,
                ms: u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => ProbeDetail::Rst {
                ms: u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                ProbeDetail::Timeout {
                    ms: u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
                }
            }
            Err(e) => ProbeDetail::ConnectError {
                message: e.to_string(),
            },
        }
    };
    let ttl = table
        .get(&key)
        .and_then(|e| u8::try_from(e.server_ttl.load(Ordering::Relaxed)).ok())
        .filter(|&t| t > 0);
    table.remove(&key);
    drop(stream);
    (detail, ttl)
}

/// One isolated probe attempt against an explicit SNI hostname and endpoint.
pub fn probe_once_host(
    table: &FlowTable,
    candidate: &DpiProfile,
    host: &str,
    ip: IpAddr,
    port: u16,
) -> ProbeDetail {
    probe_once_host_with_ttl(table, candidate, host, ip, port).0
}

/// One isolated probe attempt returning a detailed outcome.
pub fn probe_once_detail(
    table: &FlowTable,
    candidate: &DpiProfile,
    ip: IpAddr,
    port: u16,
) -> ProbeDetail {
    probe_once_host(table, candidate, PROBE_TARGET_HOST, ip, port)
}

/// One isolated probe attempt with `candidate` pre-seeded in the flow table.
pub fn probe_once(table: &FlowTable, candidate: &DpiProfile, ip: IpAddr, port: u16) -> bool {
    probe_once_detail(table, candidate, ip, port).passed()
}

fn confirm_targets_with<F>(confirm_targets: &[ProbeTarget], mut probe_fn: F) -> (bool, String)
where
    F: FnMut(&ProbeTarget) -> ProbeDetail,
{
    let mut parts = Vec::with_capacity(confirm_targets.len());
    for target in confirm_targets {
        let detail = probe_fn(target);
        let short = detail.format_short();
        if !detail.passed() {
            return (false, format!("{}: {short}", target.host));
        }
        parts.push(format!("{}: {short}", target.host));
    }
    (true, parts.join(" | "))
}

fn probe_twice_detail(
    table: &FlowTable,
    candidate: &DpiProfile,
    ip: IpAddr,
    port: u16,
) -> (bool, String) {
    let first = probe_once_detail(table, candidate, ip, port);
    if !first.passed() {
        return (false, first.format_short());
    }
    let second = probe_once_detail(table, candidate, ip, port);
    if !second.passed() {
        return (false, format!("2. deneme: {}", second.format_short()));
    }
    (true, format!("2/2 {}", second.format_short()))
}

fn try_smart_ttl_calibration<F>(
    table: &FlowTable,
    primary_ip: IpAddr,
    confirm_targets: &[ProbeTarget],
    observed_ttl: u8,
    total: usize,
    on_event: &mut F,
) -> Option<(&'static str, DpiProfile)>
where
    F: FnMut(AutoTuneEvent),
{
    for cand_ttl in smart_ttl_candidates(observed_ttl) {
        on_event(AutoTuneEvent::Testing {
            step: total,
            total,
            name: "smart-ttl-calibrated",
        });
        let candidate = fixed_ttl_profile(cand_ttl);
        let (ok, _) = probe_twice_detail(table, &candidate, primary_ip, PROBE_PORT);
        if !ok {
            continue;
        }
        let confirm_ok = confirm_targets.is_empty()
            || confirm_targets_with(confirm_targets, |target| {
                probe_once_host(table, &candidate, target.host, target.ip, PROBE_PORT)
            })
            .0;
        if confirm_ok {
            on_event(AutoTuneEvent::CandidateDone {
                step: total,
                total,
                name: "smart-ttl-calibrated",
                passed: true,
                detail: format!("calibrated fixed_ttl={cand_ttl} (syn-ack ttl={observed_ttl})"),
            });
            return Some(("smart-ttl-calibrated", candidate));
        }
    }
    None
}

/// Full auto-tune run with multi-target confirmation and optional IPv6 check.
pub fn run_autotune_multi_with_progress<F>(
    table: &FlowTable,
    primary_ip: IpAddr,
    confirm_targets: &[ProbeTarget],
    ipv6_target: Option<&ProbeTarget>,
    mut on_event: F,
) -> AutoTuneOutcome
where
    F: FnMut(AutoTuneEvent),
{
    let started = Instant::now();
    let diagnosis = classify_target(primary_ip, PROBE_PORT);
    on_event(AutoTuneEvent::Diagnosed {
        diagnosis,
        detail: format!("{primary_ip}:{PROBE_PORT} -> {}", diagnosis.as_str()),
    });
    let mut tried: Vec<&'static str> = Vec::new();
    let mut winner: Option<(&'static str, DpiProfile)> = None;
    let mut observed_ttl: Option<u8> = None;
    if diagnosis == Diagnosis::SniDpi {
        let ladder = strategy_ladder();
        let total = ladder.len();
        for (idx, (name, candidate)) in ladder.into_iter().enumerate() {
            let step = idx + 1;
            tried.push(name);
            on_event(AutoTuneEvent::Testing { step, total, name });
            let (primary_ok, primary_detail, probe_ttl) =
                probe_twice_detail_with_ttl(table, &candidate, primary_ip, PROBE_PORT);
            if observed_ttl.is_none() {
                observed_ttl = probe_ttl;
            }
            if !primary_ok {
                on_event(AutoTuneEvent::CandidateDone {
                    step,
                    total,
                    name,
                    passed: false,
                    detail: primary_detail,
                });
                continue;
            }
            if confirm_targets.is_empty() {
                on_event(AutoTuneEvent::CandidateDone {
                    step,
                    total,
                    name,
                    passed: true,
                    detail: primary_detail,
                });
                winner = Some((name, candidate));
                break;
            }
            let (confirm_ok, confirm_detail) = confirm_targets_with(confirm_targets, |target| {
                probe_once_host(table, &candidate, target.host, target.ip, PROBE_PORT)
            });
            let detail = format!("{PROBE_TARGET_HOST} {primary_detail} | {confirm_detail}");
            on_event(AutoTuneEvent::CandidateDone {
                step,
                total,
                name,
                passed: confirm_ok,
                detail,
            });
            if confirm_ok {
                winner = Some((name, candidate));
                break;
            }
        }
        // Smart TTL calibration fallback: if the static ladder found no winner
        // and we observed a server SYN-ACK TTL, sweep untried TTLs below distance.
        if winner.is_none() {
            if let Some(ttl) = observed_ttl {
                if let Some(calibrated) = try_smart_ttl_calibration(
                    table,
                    primary_ip,
                    confirm_targets,
                    ttl,
                    total,
                    &mut on_event,
                ) {
                    tried.push(calibrated.0);
                    winner = Some(calibrated);
                }
            }
        }
    }
    if let (Some((_, ref profile)), Some(v6)) = (&winner, ipv6_target) {
        let detail = probe_once_host(table, profile, v6.host, v6.ip, PROBE_PORT);
        on_event(AutoTuneEvent::Ipv6Check {
            passed: detail.passed(),
            detail: format!("{} [{}]: {}", v6.host, v6.ip, detail.format_short()),
        });
    }
    AutoTuneOutcome {
        diagnosis,
        winner_name: winner.as_ref().map(|(name, _)| *name),
        winner_profile: winner.map(|(_, profile)| profile),
        elapsed_ms: started.elapsed().as_millis(),
        tried,
    }
}

/// Full auto-tune run emitting step-by-step diagnostics via `on_event`.
pub fn run_autotune_with_progress<F>(table: &FlowTable, ip: IpAddr, on_event: F) -> AutoTuneOutcome
where
    F: FnMut(AutoTuneEvent),
{
    run_autotune_multi_with_progress(table, ip, &[], None, on_event)
}

/// Full auto-tune run: classify, then walk the ladder until a candidate
/// passes two consecutive probes.
pub fn run_autotune(table: &FlowTable, ip: IpAddr) -> AutoTuneOutcome {
    run_autotune_with_progress(table, ip, |_| {})
}

// ---------------------------------------------------------------------------
// Network fingerprint + profile cache
// ---------------------------------------------------------------------------

/// Stable-enough local network fingerprint: default-route gateway + its
/// interface index (changes across fiber/hotspot/VPN switches). Empty on
/// lookup failure; callers then simply skip cache use for that run.
pub fn network_fingerprint() -> String {
    match default_gateway() {
        Some((gateway, if_index)) => format!("gw={gateway};if={if_index}"),
        None => String::new(),
    }
}

#[cfg(windows)]
fn default_gateway() -> Option<(IpAddr, u32)> {
    let mut size: u32 = 0;
    // SAFETY: sizing call with null table and size pointer (documented).
    let rc = unsafe { GetIpForwardTable(std::ptr::null_mut(), std::ptr::addr_of_mut!(size), 0) };
    if size == 0 || (rc != 0 && rc != 122) {
        return None;
    }
    let mut buffer = vec![0u8; usize::try_from(size).unwrap_or(0)];
    // SAFETY: buffer sized by the first call; count prefix + 40-byte rows.
    let rc = unsafe {
        GetIpForwardTable(
            buffer
                .as_mut_ptr()
                .cast::<std::ffi::c_void>()
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARDTABLE>(),
            std::ptr::addr_of_mut!(size),
            0,
        )
    };
    if rc != 0 || buffer.len() < 4 {
        return None;
    }
    let count = usize::try_from(u32::from_le_bytes([
        buffer[0], buffer[1], buffer[2], buffer[3],
    ]))
    .unwrap_or(0);
    for i in 0..count {
        let off = 4 + i * MIB_FORWARD_ROW_LEN;
        let Some(row) = buffer.get(off..off + MIB_FORWARD_ROW_LEN) else {
            break;
        };
        let dest_zero = row[0..8].iter().all(|&b| b == 0);
        if dest_zero {
            let gateway = IpAddr::from([row[12], row[13], row[14], row[15]]);
            let if_index = u32::from_le_bytes([row[16], row[17], row[18], row[19]]);
            return Some((gateway, if_index));
        }
    }
    None
}

#[cfg(unix)]
fn default_gateway() -> Option<(IpAddr, u32)> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for (idx, line) in text.lines().skip(1).enumerate() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.get(1) != Some(&"00000000") {
            continue;
        }
        let gw_hex = cols.get(2)?;
        let gw_val = u32::from_str_radix(gw_hex, 16).ok()?;
        let gateway = IpAddr::V4(std::net::Ipv4Addr::from(gw_val.to_be()));
        let if_idx = u32::try_from(idx + 1).unwrap_or(1);
        return Some((gateway, if_idx));
    }
    None
}

fn fingerprint_key(fingerprint: &str) -> String {
    // FNV-1a 64-bit: stable, dependency-free cache key.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in fingerprint.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    format!("{hash:016x}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedProfile {
    pub name: String,
    pub profile: DpiProfile,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    #[serde(default)]
    entries: HashMap<String, CachedProfile>,
}

/// Per-network winning-profile cache (`network_profiles.toml`).
#[derive(Debug)]
pub struct ProfileCache {
    path: PathBuf,
}

impl ProfileCache {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self, fingerprint: &str) -> Option<CachedProfile> {
        if fingerprint.is_empty() {
            return None;
        }
        let text = std::fs::read_to_string(&self.path).ok()?;
        let cache: CacheFile = toml::from_str(&text).ok()?;
        cache.entries.get(&fingerprint_key(fingerprint)).cloned()
    }

    pub fn store(&self, fingerprint: &str, name: &str, profile: &DpiProfile) {
        if fingerprint.is_empty() {
            return;
        }
        let mut cache: CacheFile = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default();
        cache.entries.insert(
            fingerprint_key(fingerprint),
            CachedProfile {
                name: name.to_string(),
                profile: profile.clone(),
            },
        );
        let Ok(text) = toml::to_string(&cache) else {
            return;
        };
        if let Err(e) = crate::runtime::atomic_write_text(&self.path, &text) {
            tracing::warn!(error = %e, "failed to persist network profile cache");
        }
    }
}

// ---------------------------------------------------------------------------
// Network-change watcher (NotifyIpInterfaceChange, zero polling)
// ---------------------------------------------------------------------------

#[cfg(windows)]
unsafe extern "system" fn notify_callback(
    ctx: *const std::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _ty: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        // SAFETY: ctx points to a leaked Sender<()> created by start();
        // it lives for the process lifetime.
        let tx = unsafe { &*ctx.cast::<Sender<()>>() };
        let _ = tx.send(());
    }
}

#[cfg(windows)]
#[derive(Debug)]
pub struct NetworkWatcher {
    thread: Option<std::thread::JoinHandle<()>>,
    wake_tx: Sender<()>,
    notify_handle: usize,
    running: Arc<AtomicBool>,
}

#[cfg(windows)]
impl NetworkWatcher {
    /// Register for interface-change notifications and spawn the watcher
    /// thread. `on_change` runs (debounced) only when the fingerprint
    /// actually changes. Returns `None` if registration fails.
    pub fn start<F>(mut on_change: F) -> Option<Self>
    where
        F: FnMut() + Send + 'static,
    {
        let (tx, rx) = channel::<()>();
        let ctx: *const std::ffi::c_void = {
            let leaked: &'static mut Sender<()> = Box::leak(Box::new(tx.clone()));
            std::ptr::from_ref(leaked).cast::<std::ffi::c_void>()
        };
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: callback + context stay valid (leaked sender, static fn);
        // handle out-param points to a live local.
        let rc = unsafe {
            NotifyIpInterfaceChange(
                0,
                Some(notify_callback),
                ctx,
                false,
                std::ptr::addr_of_mut!(handle),
            )
        };
        if rc != 0 || handle.is_null() {
            debug!(
                rc,
                "NotifyIpInterfaceChange registration failed; watcher disabled"
            );
            return None;
        }
        let running = Arc::new(AtomicBool::new(true));
        let thread_running = Arc::clone(&running);
        let thread = std::thread::Builder::new()
            .name("byproc-network-watch".to_string())
            .spawn(move || {
                let mut last = network_fingerprint();
                while thread_running.load(Ordering::Relaxed) {
                    match rx.recv() {
                        Ok(()) => {}
                        Err(_) => break,
                    }
                    // Debounce burst notifications (Wi-Fi roam chatter).
                    std::thread::sleep(Duration::from_millis(700));
                    while rx.try_recv().is_ok() {}
                    if !thread_running.load(Ordering::Relaxed) {
                        break;
                    }
                    let current = network_fingerprint();
                    if current != last && !current.is_empty() {
                        info!(old = %last, new = %current, "network fingerprint changed");
                        last = current;
                        on_change();
                    }
                }
            })
            .ok()?;
        Some(Self {
            thread: Some(thread),
            wake_tx: tx,
            notify_handle: handle.expose_provenance(),
            running,
        })
    }
}

#[cfg(windows)]
impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        let handle: HANDLE = std::ptr::with_exposed_provenance_mut(self.notify_handle);
        if !handle.is_null() {
            // SAFETY: handle from NotifyIpInterfaceChange; cancelled from
            // this thread (never the callback thread) per MSDN guidance.
            unsafe {
                CancelMibChangeNotify2(handle);
            }
        }
        let _ = self.wake_tx.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(unix)]
#[derive(Debug)]
pub struct NetworkWatcher {
    thread: Option<std::thread::JoinHandle<()>>,
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(unix)]
impl NetworkWatcher {
    /// Watch `NETLINK_ROUTE` link, address, and route events with zero busy polling.
    /// `on_change` runs (debounced 700 ms) only when the default-route fingerprint changes.
    pub fn start<F>(mut on_change: F) -> Option<Self>
    where
        F: FnMut() + Send + 'static,
    {
        const RTMGRP_LINK: u32 = 1;
        const RTMGRP_IPV4_IFADDR: u32 = 0x10;
        const RTMGRP_IPV4_ROUTE: u32 = 0x40;

        // SAFETY: standard AF_NETLINK NETLINK_ROUTE datagram socket.
        let raw_fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
        if raw_fd < 0 {
            return None;
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 250_000,
        };
        // SAFETY: raw_fd is live; short recv timeout lets Drop join promptly.
        unsafe {
            libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                u32::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16),
            );
        }
        // SAFETY: sockaddr_nl is POD; zeroed is valid before setting fields.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
        addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE;
        // SAFETY: addr is initialized and live for bind().
        let bound = unsafe {
            libc::bind(
                raw_fd,
                (&raw const addr).cast(),
                u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
            )
        };
        if bound < 0 {
            // SAFETY: raw_fd opened above; close on bind failure.
            unsafe {
                libc::close(raw_fd);
            }
            return None;
        }
        let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let thread_running = std::sync::Arc::clone(&running);
        let thread = std::thread::Builder::new()
            .name("byproc-netlink-watch".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                let mut last = network_fingerprint();
                while thread_running.load(Ordering::Relaxed) {
                    // SAFETY: raw_fd is owned by this thread until exit.
                    let n = unsafe { libc::recv(raw_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n <= 0 {
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(700));
                    if !thread_running.load(Ordering::Relaxed) {
                        break;
                    }
                    let current = network_fingerprint();
                    if current != last && !current.is_empty() {
                        tracing::info!(old = %last, new = %current, "network fingerprint changed");
                        last = current;
                        on_change();
                    }
                }
                // SAFETY: raw_fd owned exclusively by this watcher thread.
                unsafe {
                    libc::close(raw_fd);
                }
            })
            .ok();
        if thread.is_none() {
            // SAFETY: thread failed to spawn; release raw_fd immediately.
            unsafe {
                libc::close(raw_fd);
            }
            return None;
        }
        Some(Self { thread, running })
    }
}

#[cfg(unix)]
impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Compute extra fixed-TTL calibration candidates strictly below the observed
/// server hop distance (skipping TTLs already covered by the static ladder).
pub fn smart_ttl_candidates(observed_server_ttl: u8) -> Vec<u8> {
    let dist = server_distance(observed_server_ttl);
    let max_ttl = dist.saturating_sub(1).min(15);
    let mut out = Vec::new();
    for ttl in 1..=max_ttl {
        if !matches!(ttl, 2 | 3 | 4 | 5 | 8) {
            out.push(ttl);
        }
    }
    out
}

/// Build a 1200-byte RFC 9000 QUIC Version Negotiation trigger packet (long
/// header with reserved GREASE version `0x0A0A0A0A`). Compliant UDP/443 QUIC
/// servers answer immediately with a Version Negotiation packet (`ver = 0`).
pub fn build_quic_vn_probe() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC0; // Long header, fixed bit clear/set ok for VN trigger
    pkt[1..5].copy_from_slice(&[0x0A, 0x0A, 0x0A, 0x0A]);
    pkt[5] = 8; // DCID len
    pkt[6..14].copy_from_slice(&[0x42, 0x59, 0x50, 0x52, 0x4F, 0x43, 0x01, 0x02]);
    pkt[14] = 0; // SCID len
    pkt
}

/// True when `bytes` is an RFC 9000 QUIC Version Negotiation packet
/// (long header bit set + version field `0x00000000`).
pub fn is_quic_vn_response(bytes: &[u8]) -> bool {
    bytes.len() >= 7 && (bytes[0] & 0x80) != 0 && bytes[1..5] == [0, 0, 0, 0]
}

/// Probe whether UDP/443 QUIC reaches `ip:443` without DPI blocking.
pub fn probe_quic_reachable(ip: IpAddr, port: u16, timeout: Duration) -> bool {
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(socket) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let req = build_quic_vn_probe();
    if socket.send_to(&req, SocketAddr::new(ip, port)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(socket.recv_from(&mut buf), Ok((n, _)) if is_quic_vn_response(&buf[..n]))
}

/// Outcome of the optional QUIC reachability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicProbeOutcome {
    Reachable,
    Blocked,
}

/// Choose `QuicPolicy::PassThrough` when QUIC works cleanly (faster), or
/// `QuicPolicy::DropInitial` when UDP/443 appears blocked/throttled.
pub fn apply_quic_policy_decision(profile: &mut DpiProfile, outcome: QuicProbeOutcome) {
    profile.quic_policy = match outcome {
        QuicProbeOutcome::Reachable => QuicPolicy::PassThrough,
        QuicProbeOutcome::Blocked => QuicPolicy::DropInitial,
    };
}

/// Result of the optional UDP/STUN reachability check during Auto-Tune.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpStunOutcome {
    Reachable,
    Blocked,
}

/// Build a minimal 20-byte RFC 5389 STUN Binding Request.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x00;
    pkt[1] = 0x01; // Binding Request
    pkt[2] = 0x00;
    pkt[3] = 0x00; // message length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// True when `bytes` is a valid RFC 5389 STUN Binding Success Response
/// (`0x0101`) matching `tx_id`.
pub fn is_valid_stun_binding_response(bytes: &[u8], tx_id: &[u8; 12]) -> bool {
    bytes.len() >= 20
        && bytes[0] == 0x01
        && bytes[1] == 0x01
        && bytes[4..8] == STUN_MAGIC_COOKIE
        && &bytes[8..20] == tx_id
}

/// Probe whether raw UDP/STUN passes cleanly to `ip:port`.
pub fn probe_udp_stun(ip: IpAddr, port: u16, timeout: Duration) -> bool {
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(socket) = UdpSocket::bind(bind_addr) else {
        return true; // fail open: cannot test locally
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let tx_id = [
        0x42, 0x59, 0x50, 0x52, 0x4F, 0x43, 0x53, 0x54, 0x55, 0x4E, 0x01, 0x02,
    ];
    let req = build_stun_binding_request(tx_id);
    let target = SocketAddr::new(ip, port);
    if socket.send_to(&req, target).is_err() {
        return true; // fail open if local send fails
    }
    let mut buf = [0u8; 128];
    matches!(socket.recv_from(&mut buf), Ok((n, _)) if is_valid_stun_binding_response(&buf[..n], &tx_id))
}

/// Enable lightweight voice/STUN `udp_fake` (first 2 packets only) when
/// raw UDP/STUN fails; leave it off when UDP passes cleanly.
pub fn apply_udp_fake_decision(profile: &mut DpiProfile, stun_outcome: UdpStunOutcome) {
    match stun_outcome {
        UdpStunOutcome::Reachable => {
            profile.udp_fake.enabled = false;
        }
        UdpStunOutcome::Blocked => {
            profile.udp_fake.enabled = true;
            profile.udp_fake.auto_ttl = true;
            profile.udp_fake.first_packets = 2;
            profile.udp_fake.fake_repeats = 2;
        }
    }
}

/// Pure state machine for runtime Auto-Heal: requires two consecutive
/// failed health probes and respects a cooldown before re-running Auto-Tune.
#[derive(Debug, Clone, Default)]
pub struct AutoHealState {
    consecutive_failures: u8,
    last_heal_at: Option<Instant>,
}

impl AutoHealState {
    pub const FAILURE_THRESHOLD: u8 = 2;
    pub const COOLDOWN: Duration = Duration::from_secs(300);

    /// Record a successful health probe (resets the failure counter).
    pub fn record_pass(&mut self) {
        self.consecutive_failures = 0;
    }

    /// Record a failed health probe. Returns `true` iff Auto-Tune should be
    /// re-run now (threshold reached and cooldown elapsed).
    pub fn record_failure(&mut self, now: Instant) -> bool {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures < Self::FAILURE_THRESHOLD {
            return false;
        }
        if let Some(last) = self.last_heal_at {
            if now.duration_since(last) < Self::COOLDOWN {
                return false;
            }
        }
        self.consecutive_failures = 0;
        self.last_heal_at = Some(now);
        true
    }
}

/// True when a running engine currently marked `clean` should re-verify DNS
/// against `DoH` (i.e. system resolver started returning an IP outside the
/// last known clean set, such as an ISP hijack address appearing mid-session).
pub fn should_recheck_dns(system_ips: &[IpAddr], known_clean_ips: &[IpAddr]) -> bool {
    if known_clean_ips.is_empty() {
        return false;
    }
    system_ips.is_empty() || system_ips.iter().any(|ip| !known_clean_ips.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as IoRead;
    use std::net::TcpListener;
    use std::thread;

    fn test_profile() -> DpiProfile {
        DpiProfile::default()
    }

    #[test]
    fn ladder_shape_lightest_first() {
        let ladder = strategy_ladder();
        assert_eq!(ladder.len(), 20);
        assert_eq!(ladder[0].0, "tr-disorder-seqovl");
        assert_eq!(ladder[19].0, "clean-sni-split");
        assert_eq!(ladder[1].0, "tr-zapret-badseq");
    }

    #[test]
    fn smart_ttl_and_quic_probe_decisions() {
        // SYN-ACK TTL 40 -> distance 24 -> capped at 15, excluding static 2,3,4,5,8.
        let cands = smart_ttl_candidates(40);
        assert!(cands.contains(&1));
        assert!(cands.contains(&6));
        assert!(cands.contains(&15));
        assert!(!cands.contains(&3));
        assert!(!cands.contains(&8));

        // QUIC VN trigger and responder test over loopback.
        let probe = build_quic_vn_probe();
        assert_eq!(probe.len(), 1200);
        assert!(!is_quic_vn_response(&probe));
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind quic");
        let port = server.local_addr().expect("addr").port();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1500];
            if let Ok((_n, from)) = server.recv_from(&mut buf) {
                let vn = [0x80u8, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
                let _ = server.send_to(&vn, from);
            }
        });
        assert!(probe_quic_reachable(
            IpAddr::from([127, 0, 0, 1]),
            port,
            Duration::from_millis(300)
        ));
        let _ = handle.join();

        let mut p = DpiProfile::default();
        apply_quic_policy_decision(&mut p, QuicProbeOutcome::Reachable);
        assert_eq!(p.quic_policy, QuicPolicy::PassThrough);
        apply_quic_policy_decision(&mut p, QuicProbeOutcome::Blocked);
        assert_eq!(p.quic_policy, QuicPolicy::DropInitial);
    }

    #[test]
    fn confirm_targets_rejects_when_secondary_host_fails() {
        let targets = vec![
            ProbeTarget {
                host: "gateway.discord.gg",
                ip: IpAddr::from([162, 159, 135, 232]),
            },
            ProbeTarget {
                host: "cdn.discordapp.com",
                ip: IpAddr::from([162, 159, 130, 233]),
            },
        ];
        let (ok_fail, detail_fail) = confirm_targets_with(&targets, |target| {
            if target.host == "gateway.discord.gg" {
                ProbeDetail::ServerHello { ms: 20 }
            } else {
                ProbeDetail::Rst { ms: 3 }
            }
        });
        assert!(!ok_fail);
        assert!(detail_fail.contains("cdn.discordapp.com"));
        assert!(detail_fail.contains("RST"));

        let (ok_pass, detail_pass) =
            confirm_targets_with(&targets, |_| ProbeDetail::ServerHello { ms: 15 });
        assert!(ok_pass);
        assert!(detail_pass.contains("gateway.discord.gg"));
        assert!(detail_pass.contains("cdn.discordapp.com"));
    }

    #[test]
    fn ladder_includes_new_dpi_strategies() {
        let ladder = strategy_ladder();
        let find = |want: &str| -> DpiProfile {
            for (name, profile) in &ladder {
                if *name == want {
                    return profile.clone();
                }
            }
            panic!("ladder missing {want}");
        };
        assert_eq!(
            find("tr-multisplit-1-40").split_mode,
            Some(SplitMode::MultiSplit(vec![1, 40]))
        );
        let fakeddisorder = find("tr-fakeddisorder-ttl3");
        assert!(fakeddisorder.fake_in_middle);
        assert!(fakeddisorder.reverse_order);
        assert_eq!(find("tr-padded-fake-517").fake_padding, Some(517));
        assert!(find("tr-badts-ttl3").badts);
        let combo_md5 = find("tr-md5sig-ttl3-badseq");
        assert!(combo_md5.md5sig);
        assert_eq!(combo_md5.fake_ttl, Some(3));
        assert_eq!(
            combo_md5.fake_mode,
            Some(FakeMode::WrongSeq { offset: -10000 })
        );
    }

    #[test]
    fn ladder_includes_low_ttl_and_md5sig_candidates() {
        let ladder = strategy_ladder();
        let find = |want: &str| -> DpiProfile {
            for (name, profile) in &ladder {
                if *name == want {
                    return profile.clone();
                }
            }
            panic!("ladder missing {want}");
        };
        // Superonline/GoodbyeDPI-Turkey presets use fixed low TTLs 3/4 (and 2).
        assert_eq!(find("tr-fake-ttl-3").fake_mode, Some(FakeMode::FixedTtl(3)));
        assert_eq!(find("tr-fake-ttl-4").fake_mode, Some(FakeMode::FixedTtl(4)));
        assert_eq!(find("tr-fake-ttl-2").fake_mode, Some(FakeMode::FixedTtl(2)));
        // GoodbyeDPI -5 wire capture caps auto-ttl at 10.
        assert_eq!(
            find("tr-goodbyedpi-5").fake_mode,
            Some(FakeMode::AutoTtl {
                delta: 1,
                min_ttl: 3,
                max_ttl: 10,
            })
        );
        // SplitWire Superonline preset: fake with md5sig fooling (TCP option 19).
        assert!(find("tr-md5sig").md5sig);
        let md5_ttl3 = find("tr-md5sig-ttl3");
        assert!(md5_ttl3.md5sig);
        assert_eq!(md5_ttl3.fake_mode, Some(FakeMode::FixedTtl(3)));
        // zapret config: fake tcp_md5 + tcp_seq=-10000 + multidisorder.
        let md5_badseq = find("tr-md5sig-badseq");
        assert!(md5_badseq.md5sig);
        assert_eq!(
            md5_badseq.fake_mode,
            Some(FakeMode::WrongSeq { offset: -10000 })
        );
        assert!(md5_badseq.reverse_order);
    }

    #[test]
    fn fingerprint_is_nonempty_on_this_machine() {
        let fp = network_fingerprint();
        assert!(!fp.is_empty(), "default gateway must resolve: {fp:?}");
        assert!(fp.starts_with("gw="));
    }

    #[test]
    fn classify_no_dpi_when_server_hello_arrives() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
            // Minimal TLS record claiming ServerHello handshake type.
            let _ = stream.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00, 0x00]);
        });
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert_eq!(classify_target(ip, port), Diagnosis::NoDpiNeeded);
        let _ = server.join();
    }

    #[test]
    fn classify_sni_dpi_when_peer_resets_after_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
            // Abrupt close right after ClientHello (RST-like outcome).
            drop(stream);
        });
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert_eq!(classify_target(ip, port), Diagnosis::SniDpi);
        let _ = server.join();
    }

    #[test]
    fn classify_ip_blocked_when_port_closed() {
        // Bind then release a port so connects are refused fast.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert_eq!(classify_target(ip, port), Diagnosis::IpBlocked);
    }

    #[test]
    fn probe_once_succeeds_against_hello_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00]);
        });
        let table = FlowTable::default();
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert!(probe_once(&table, &test_profile(), ip, port));
        assert!(table.get_by_local_port(6, 0).is_none());
        let _ = server.join();
    }

    #[test]
    fn profile_cache_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("byproc-autotune-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cache = ProfileCache::new(dir.join("network_profiles.toml"));
        assert!(cache.load("gw=192.168.1.1;if=7").is_none());
        cache.store("gw=192.168.1.1;if=7", "tr-zapret-badseq", &test_profile());
        let loaded = cache
            .load("gw=192.168.1.1;if=7")
            .expect("stored profile loads");
        assert_eq!(loaded.name, "tr-zapret-badseq");
        assert_eq!(loaded.profile, test_profile());
        assert!(cache.load("gw=10.0.0.1;if=3").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_heal_requires_two_failures_and_respects_cooldown() {
        let mut heal = AutoHealState::default();
        let t0 = Instant::now();
        assert!(!heal.record_failure(t0), "first failure must not trigger");
        heal.record_pass();
        assert!(!heal.record_failure(t0 + Duration::from_secs(20)));
        assert!(
            heal.record_failure(t0 + Duration::from_secs(30)),
            "second consecutive failure triggers heal"
        );
        // Inside 5-minute cooldown: must not re-trigger.
        assert!(!heal.record_failure(t0 + Duration::from_secs(60)));
        assert!(!heal.record_failure(t0 + Duration::from_secs(70)));
        // After cooldown expires: triggers again on 2nd failure.
        let after = t0 + AutoHealState::COOLDOWN + Duration::from_secs(40);
        assert!(heal.record_failure(after));
    }

    #[test]
    fn dns_recheck_triggers_on_new_poisoned_ip() {
        let clean = [
            IpAddr::from([162, 159, 135, 232]),
            IpAddr::from([162, 159, 136, 232]),
        ];
        assert!(!should_recheck_dns(&clean[..1], &clean));
        assert!(should_recheck_dns(
            &[IpAddr::from([195, 175, 254, 2])],
            &clean
        ));
        assert!(should_recheck_dns(&[], &clean));
        assert!(!should_recheck_dns(
            &[IpAddr::from([195, 175, 254, 2])],
            &[]
        ));
    }

    #[test]
    fn stun_probe_and_udp_fake_decision() {
        let tx_id = [1u8; 12];
        let req = build_stun_binding_request(tx_id);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE);
        assert!(!is_valid_stun_binding_response(&req, &tx_id));

        let mut ok_resp = req;
        ok_resp[0] = 0x01;
        ok_resp[1] = 0x01;
        assert!(is_valid_stun_binding_response(&ok_resp, &tx_id));
        assert!(!is_valid_stun_binding_response(&ok_resp, &[2u8; 12]));

        // Live loopback STUN responder -> Reachable.
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind stun");
        let port = server.local_addr().expect("addr").port();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = server.recv_from(&mut buf) {
                if n >= 20 {
                    let mut resp = [0u8; 20];
                    resp[0] = 0x01;
                    resp[1] = 0x01;
                    resp[4..20].copy_from_slice(&buf[4..20]);
                    let _ = server.send_to(&resp, from);
                }
            }
        });
        assert!(probe_udp_stun(
            IpAddr::from([127, 0, 0, 1]),
            port,
            Duration::from_millis(300)
        ));
        let _ = handle.join();

        // Apply decision cleanly.
        let mut p = DpiProfile::default();
        apply_udp_fake_decision(&mut p, UdpStunOutcome::Blocked);
        assert!(p.udp_fake.enabled);
        assert!(p.udp_fake.auto_ttl);
        assert_eq!(p.udp_fake.first_packets, 2);
        apply_udp_fake_decision(&mut p, UdpStunOutcome::Reachable);
        assert!(!p.udp_fake.enabled);
    }
}
