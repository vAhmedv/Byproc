//! Zero-settings DNS recovery (Phase 3).
//!
//! Principle: never touch the system resolver, adapter DNS settings, or
//! hosts file. At engine start (and on network change) the system answer
//! for a known name is compared against an encrypted `DoH` answer obtained
//! through the OS-built-in `WinHTTP` API (no TLS crates). Only when
//! poisoning is detected (`AutoDohActive`) or forced (`ForceDoh`) does the
//! capture pipeline divert UDP/53 queries and answer them itself from
//! `DoH`; stopping the engine removes the diversion instantly (handles
//! closed, driver gone, system back to its previous behavior).

#[cfg(windows)]
use crate::diag::DiagLog;
#[cfg(windows)]
use crate::windivert::{send_packet, WinDivertDll, WindivertAddress};
use byproc_core::dpi::{extract_flow_key, udp_payload};
use byproc_core::DnsMode;
use std::collections::HashMap;
#[cfg(windows)]
use std::ffi::c_void;
use std::net::{IpAddr, ToSocketAddrs};
#[cfg(windows)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
#[cfg(windows)]
use tracing::{info, warn};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_FLAG_SECURE,
};

/// Runtime DNS-recovery state, surfaced via IPC `Status.dns_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStatus {
    Clean,
    AutoDohActive,
    ForceDoh,
    Off,
}

impl DnsStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::AutoDohActive => "auto_doh_active",
            Self::ForceDoh => "force_doh",
            Self::Off => "off",
        }
    }

    /// Whether the NETWORK filter needs the UDP/53 divert branch.
    pub fn needs_recovery(&self) -> bool {
        matches!(self, Self::AutoDohActive | Self::ForceDoh)
    }
}

/// One diverted DNS query handed from the NETWORK thread to the worker.
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct DnsJob {
    pub packet: Vec<u8>,
    pub addr: WindivertAddress,
}

const DNS_PORT: u16 = 53;
const CACHE_TTL: Duration = Duration::from_secs(120);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);
#[cfg(windows)]
const DOH_TIMEOUT_MS: i32 = 1500;

/// DNS record type constants used for per-type `DoH` queries and cache keys.
pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_HTTPS: u16 = 65;

/// Ordered encrypted `DoH` fallback providers (RFC 8484 POST `/dns-query`).
/// IPv4 providers are tried first; IPv6 literals act as last-resort backups.
pub const DOH_PROVIDERS: [&str; 6] = [
    "1.1.1.1",
    "9.9.9.9",
    "8.8.8.8",
    "1.0.0.1",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
];

/// True when `qtype` should be resolved over `DoH` when recovery is active.
pub fn is_intercepted_qtype(qtype: u16) -> bool {
    matches!(qtype, QTYPE_A | QTYPE_AAAA | QTYPE_HTTPS)
}

/// True when `bytes` is a syntactically valid DNS response (`QR = 1`).
pub fn is_valid_dns_response(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && (bytes[2] & 0x80) != 0
}

/// Copy a DNS response wire message while restoring the client's query ID.
pub fn rewrite_dns_id(wire: &[u8], query_id: u16) -> Option<Vec<u8>> {
    if !is_valid_dns_response(wire) {
        return None;
    }
    let mut out = wire.to_vec();
    let [hi, lo] = query_id.to_be_bytes();
    out[0] = hi;
    out[1] = lo;
    Some(out)
}

pub(crate) fn dns_rcode_and_ancount(wire: &[u8]) -> (u8, u16) {
    if wire.len() < 12 {
        return (0, 0);
    }
    (wire[3] & 0x0F, be_u16(wire, 6).unwrap_or(0))
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let hi = *bytes.get(offset)?;
    let lo = *bytes.get(offset + 1)?;
    Some(u16::from_be_bytes([hi, lo]))
}

/// Build a DNS query wire message (A + AAAA-ready single question).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut wire = Vec::with_capacity(12 + name.len() + 4);
    wire.extend(id.to_be_bytes());
    wire.extend(0x0100u16.to_be_bytes()); // RD=1
    wire.extend(1u16.to_be_bytes()); // QDCOUNT
    wire.extend(0u16.to_be_bytes()); // ANCOUNT
    wire.extend(0u16.to_be_bytes()); // NSCOUNT
    wire.extend(0u16.to_be_bytes()); // ARCOUNT
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        wire.push(u8::try_from(label.len()).unwrap_or(63));
        wire.extend(label.as_bytes());
    }
    wire.push(0);
    wire.extend(qtype.to_be_bytes());
    wire.extend(1u16.to_be_bytes()); // IN
    wire
}

fn skip_name(bytes: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumped = false;
    let mut guard = 0usize;
    loop {
        guard += 1;
        if guard > 128 {
            return None;
        }
        let len = usize::from(*bytes.get(offset)?);
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: name ends, we stop after the pointer.
            if jumped {
                return Some(offset);
            }
            return Some(offset + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        offset += 1 + len;
        jumped = true;
        if offset >= bytes.len() {
            return None;
        }
    }
}

/// Parse the question section: `(id, qname, qtype)`.
pub fn parse_question(bytes: &[u8]) -> Option<(u16, String, u16)> {
    let id = be_u16(bytes, 0)?;
    let qtype = {
        let qd_end = skip_name(bytes, 12)?;
        be_u16(bytes, qd_end)?
    };
    let mut name = String::new();
    let mut offset = 12usize;
    loop {
        let len = usize::from(*bytes.get(offset)?);
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let label = bytes.get(offset + 1..offset + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        offset += 1 + len;
    }
    Some((id, name, qtype))
}

/// Collect A/AAAA answers from a DNS response message.
pub fn parse_answers(bytes: &[u8]) -> Vec<IpAddr> {
    let mut answers = Vec::new();
    let (Some(qdcount), Some(ancount)) = (be_u16(bytes, 4), be_u16(bytes, 6)) else {
        return answers;
    };
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_name(bytes, offset) else {
            return answers;
        };
        offset = next + 4;
    }
    for _ in 0..ancount {
        let Some(name_end) = skip_name(bytes, offset) else {
            return answers;
        };
        let Some(rr_type) = be_u16(bytes, name_end) else {
            return answers;
        };
        let Some(rdlen) = be_u16(bytes, name_end + 8) else {
            return answers;
        };
        let rdata_start = name_end + 10;
        let Some(rdata) = bytes.get(rdata_start..rdata_start + usize::from(rdlen)) else {
            return answers;
        };
        match (rr_type, rdata.len()) {
            (1, 4) => answers.push(IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]])),
            (28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                answers.push(IpAddr::from(octets));
            }
            _ => {}
        }
        offset = rdata_start + usize::from(rdlen);
    }
    answers
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsClass {
    Clean,
    Hijacked,
}

/// Compare system-resolver answers against `DoH` answers. Any overlap means
/// clean; disjoint/empty/private-only system answers mean hijacked.
pub fn classify_answers(system: &[IpAddr], doh: &[IpAddr]) -> DnsClass {
    if doh.is_empty() {
        // Cannot verify — do not disrupt (fail open).
        return DnsClass::Clean;
    }
    if system.iter().any(|ip| doh.contains(ip)) {
        return DnsClass::Clean;
    }
    DnsClass::Hijacked
}

/// Resolve through the OS resolver (whatever it currently is).
pub fn system_resolve(name: &str) -> Vec<IpAddr> {
    let target = format!("{name}:443");
    match target.to_socket_addrs() {
        Ok(addrs) => {
            let mut ips: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                let ip = addr.ip();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            ips
        }
        Err(_) => Vec::new(),
    }
}

/// Result of a single `DoH` lookup including winning provider metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohResult {
    pub ips: Vec<IpAddr>,
    pub provider: Option<&'static str>,
    pub elapsed_ms: u64,
}

/// Detailed outcome of [`classify_dns_detail`] for diagnostics logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsDiagnosis {
    pub status: DnsStatus,
    pub mode: DnsMode,
    pub system_ips: Vec<IpAddr>,
    pub doh_ips: Vec<IpAddr>,
    pub provider: Option<&'static str>,
    pub elapsed_ms: u64,
}

impl DnsDiagnosis {
    /// Format a compact single-line diagnostic summary for `engine.log`.
    pub fn format_log(&self, host: &str) -> String {
        let provider = self.provider.unwrap_or("-");
        let fmt_ips = |ips: &[IpAddr]| -> String {
            if ips.is_empty() {
                return "-".to_string();
            }
            ips.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "DNS check: host={host} mode={:?} status={} provider={provider} elapsed={}ms system=[{}] doh=[{}]",
            self.mode,
            self.status.as_str(),
            self.elapsed_ms,
            fmt_ips(&self.system_ips),
            fmt_ips(&self.doh_ips),
        )
    }
}

/// Classify the live DNS path for `name` under `mode` with full diagnostics.
pub fn classify_dns_detail(name: &str, mode: DnsMode) -> DnsDiagnosis {
    match mode {
        DnsMode::Off => DnsDiagnosis {
            status: DnsStatus::Off,
            mode,
            system_ips: Vec::new(),
            doh_ips: Vec::new(),
            provider: None,
            elapsed_ms: 0,
        },
        DnsMode::ForceDoh => {
            let doh = doh_resolve_qtype(name, QTYPE_A);
            DnsDiagnosis {
                status: DnsStatus::ForceDoh,
                mode,
                system_ips: Vec::new(),
                doh_ips: doh.ips,
                provider: doh.provider,
                elapsed_ms: doh.elapsed_ms,
            }
        }
        DnsMode::Auto => {
            let started = Instant::now();
            let mut doh = doh_resolve_qtype(name, QTYPE_A);
            if doh.ips.is_empty() {
                doh = doh_resolve_qtype(name, QTYPE_AAAA);
            }
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if doh.ips.is_empty() {
                return DnsDiagnosis {
                    status: DnsStatus::Clean,
                    mode,
                    system_ips: Vec::new(),
                    doh_ips: Vec::new(),
                    provider: None,
                    elapsed_ms,
                };
            }
            let system = system_resolve(name);
            let status = match classify_answers(&system, &doh.ips) {
                DnsClass::Clean => DnsStatus::Clean,
                DnsClass::Hijacked => DnsStatus::AutoDohActive,
            };
            DnsDiagnosis {
                status,
                mode,
                system_ips: system,
                doh_ips: doh.ips,
                provider: doh.provider,
                elapsed_ms,
            }
        }
    }
}

/// Classify the live DNS path for `name` under `mode`.
pub fn classify_dns(name: &str, mode: DnsMode) -> (DnsStatus, Vec<IpAddr>) {
    let diag = classify_dns_detail(name, mode);
    (diag.status, diag.doh_ips)
}

/// True when `packet` is an outbound UDP/53 DNS query we can answer.
pub fn is_dns_query_packet(packet: &[u8]) -> bool {
    let Some(key) = extract_flow_key(packet) else {
        return false;
    };
    if key.protocol != 17 || key.remote_port != DNS_PORT {
        return false;
    }
    udp_payload(packet).is_some_and(|p| parse_question(p).is_some())
}

// ---------------------------------------------------------------------------
// Response construction (pure)
// ---------------------------------------------------------------------------

fn sum_words(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        match chunk {
            [hi, lo] => sum += u32::from(u16::from_be_bytes([*hi, *lo])),
            [last] => sum += u32::from(*last) << 8,
            _ => {}
        }
    }
    sum
}

fn fold_checksum(sum: u32) -> u16 {
    let mut folded = sum;
    while folded >> 16 != 0 {
        folded = (folded & 0xFFFF) + (folded >> 16);
    }
    !u16::try_from(folded).unwrap_or(u16::MAX)
}

fn fix_ip_header_checksum(packet: &mut [u8]) {
    if packet.first().map(|b| b >> 4) == Some(4) && packet.len() >= 20 {
        packet[10] = 0;
        packet[11] = 0;
        let header_len = usize::from(packet[0] & 0x0F) * 4;
        if header_len >= 20 && header_len <= packet.len() {
            let cksum = fold_checksum(sum_words(&packet[..header_len]));
            packet[10..12].copy_from_slice(&cksum.to_be_bytes());
        }
    }
}

fn pseudo_sum(src: IpAddr, dst: IpAddr, protocol: u8, transport_len: usize) -> u32 {
    let mut sum = 0u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum += sum_words(&s.octets());
            sum += sum_words(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum += sum_words(&s.octets());
            sum += sum_words(&d.octets());
        }
        _ => {}
    }
    sum += u32::from(protocol);
    sum += u32::try_from(transport_len).unwrap_or(u32::MAX);
    sum
}

fn filter_answers_for_qtype(answers: &[IpAddr], qtype: u16) -> Vec<IpAddr> {
    match qtype {
        QTYPE_A => answers.iter().copied().filter(IpAddr::is_ipv4).collect(),
        QTYPE_AAAA => answers.iter().copied().filter(IpAddr::is_ipv6).collect(),
        _ => Vec::new(),
    }
}

/// Build a full DNS response payload (header + question + qtype-matched answers).
pub fn build_response_payload(query: &[u8], answers: &[IpAddr]) -> Option<Vec<u8>> {
    let id = be_u16(query, 0)?;
    let qd_end = skip_name(query, 12)?;
    let qtype = be_u16(query, qd_end)?;
    let question_end = qd_end.checked_add(4)?;
    query.get(..question_end)?;
    let filtered = filter_answers_for_qtype(answers, qtype);
    let mut payload = Vec::new();
    payload.extend(id.to_be_bytes());
    payload.extend(0x8180u16.to_be_bytes()); // QR=1 RD=1 RA=1, no error
    payload.extend(1u16.to_be_bytes());
    let ancount = u16::try_from(filtered.len().min(usize::from(u16::MAX))).unwrap_or(u16::MAX);
    payload.extend(ancount.to_be_bytes());
    payload.extend(0u16.to_be_bytes());
    payload.extend(0u16.to_be_bytes());
    payload.extend(&query[12..question_end]);
    for ip in filtered.iter().take(usize::from(ancount)) {
        payload.extend([0xC0, 0x0C]); // name pointer to question
        match ip {
            IpAddr::V4(v4) => {
                payload.extend(QTYPE_A.to_be_bytes());
                payload.extend(1u16.to_be_bytes());
                payload.extend(60u32.to_be_bytes());
                payload.extend(4u16.to_be_bytes());
                payload.extend(v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.extend(QTYPE_AAAA.to_be_bytes());
                payload.extend(1u16.to_be_bytes());
                payload.extend(60u32.to_be_bytes());
                payload.extend(16u16.to_be_bytes());
                payload.extend(v6.octets());
            }
        }
    }
    Some(payload)
}

/// Build the full inbound IP/UDP response packet wrapping an arbitrary DNS
/// response wire payload (including `NODATA`/`NXDOMAIN`/`HTTPS` replies).
pub fn build_packet_with_payload(query_packet: &[u8], response_payload: &[u8]) -> Option<Vec<u8>> {
    let key = extract_flow_key(query_packet)?;
    if key.protocol != 17 {
        return None;
    }
    let version = *query_packet.first()? >> 4;
    let header_len = match version {
        4 => usize::from(query_packet[0] & 0x0F) * 4,
        6 => 40,
        _ => return None,
    };
    let mut packet = query_packet[..header_len].to_vec();
    // Swap source/destination addresses.
    match version {
        4 => {
            packet[12..16].copy_from_slice(&key.remote_ip.octets_v4());
            packet[16..20].copy_from_slice(&key.local_ip.octets_v4());
        }
        _ => {
            if let (IpAddr::V6(src), IpAddr::V6(dst)) = (key.remote_ip, key.local_ip) {
                packet[8..24].copy_from_slice(&src.octets());
                packet[24..40].copy_from_slice(&dst.octets());
            } else {
                return None;
            }
        }
    }
    // UDP header: swapped ports, new length, checksum computed below.
    let udp_len = u16::try_from(8 + response_payload.len()).ok()?;
    let mut udp = Vec::with_capacity(8 + response_payload.len());
    udp.extend(key.remote_port.to_be_bytes());
    udp.extend(key.local_port.to_be_bytes());
    udp.extend(udp_len.to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(response_payload);
    packet.extend(&udp);
    // Lengths + checksums.
    if version == 4 {
        let total = u16::try_from(packet.len()).unwrap_or(u16::MAX);
        packet[2..4].copy_from_slice(&total.to_be_bytes());
    } else {
        let payload_len = u16::try_from(packet.len() - 40).unwrap_or(u16::MAX);
        packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
    }
    let mut sum = pseudo_sum(key.remote_ip, key.local_ip, 17, 8 + response_payload.len());
    sum += sum_words(&packet[header_len..]);
    let mut cksum = fold_checksum(sum);
    if cksum == 0 {
        cksum = 0xFFFF;
    }
    packet[header_len + 6..header_len + 8].copy_from_slice(&cksum.to_be_bytes());
    fix_ip_header_checksum(&mut packet);
    Some(packet)
}

/// Build the full inbound IP/UDP response packet for a diverted query.
pub fn build_response_packet(query_packet: &[u8], answers: &[IpAddr]) -> Option<Vec<u8>> {
    let dns_payload = udp_payload(query_packet)?;
    let response_payload = build_response_payload(dns_payload, answers)?;
    build_packet_with_payload(query_packet, &response_payload)
}

trait IpOctets {
    fn octets_v4(&self) -> [u8; 4];
}

impl IpOctets for IpAddr {
    fn octets_v4(&self) -> [u8; 4] {
        match self {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => [0, 0, 0, 0],
        }
    }
}

// ---------------------------------------------------------------------------
// Resolver (cache + injectable DoH) and WinHTTP transport
// ---------------------------------------------------------------------------

type DohFn = Arc<dyn Fn(&str, u16) -> Vec<IpAddr> + Send + Sync>;
type DohWireFn = Arc<dyn Fn(&str, u16) -> Option<(Vec<u8>, &'static str)> + Send + Sync>;
type DnsCache = HashMap<(String, u16), (Vec<IpAddr>, Instant)>;
type DnsWireCache = HashMap<(String, u16), (Vec<u8>, &'static str, Instant)>;

pub struct DnsResolver {
    cache: Mutex<DnsCache>,
    wire_cache: Mutex<DnsWireCache>,
    doh: DohFn,
    doh_wire: Option<DohWireFn>,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver").finish_non_exhaustive()
    }
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsResolver {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            wire_cache: Mutex::new(HashMap::new()),
            doh: Arc::new(|name, qtype| doh_resolve_qtype(name, qtype).ips),
            doh_wire: Some(Arc::new(doh_exchange_wire)),
        }
    }

    pub fn with_doh(doh: DohFn) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            wire_cache: Mutex::new(HashMap::new()),
            doh,
            doh_wire: None,
        }
    }

    pub fn with_doh_wire(doh_wire: DohWireFn) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            wire_cache: Mutex::new(HashMap::new()),
            doh: Arc::new(|_, _| Vec::new()),
            doh_wire: Some(doh_wire),
        }
    }

    /// Resolve a specific record type (`QTYPE_A` or `QTYPE_AAAA`), cached by `(name, qtype)`.
    pub fn resolve_qtype(&self, name: &str, qtype: u16) -> Vec<IpAddr> {
        if qtype != QTYPE_A && qtype != QTYPE_AAAA {
            return Vec::new();
        }
        let key = (name.trim_end_matches('.').to_lowercase(), qtype);
        {
            let cache = match self.cache.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if let Some((ips, at)) = cache.get(&key) {
                if at.elapsed() < CACHE_TTL {
                    return ips.clone();
                }
            }
        }
        let ips = filter_answers_for_qtype(&(self.doh)(&key.0, qtype), qtype);
        if !ips.is_empty() {
            let mut cache = match self.cache.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            cache.insert(key, (ips.clone(), Instant::now()));
        }
        ips
    }

    /// Resolve a DNS query (`A`, `AAAA`, or `HTTPS`) into a full DNS wire
    /// response, caching valid `NODATA`/`NXDOMAIN` replies so missing `AAAA`
    /// records are NEVER leaked to a poisoned ISP resolver.
    pub fn resolve_wire(&self, name: &str, qtype: u16) -> Option<(Vec<u8>, &'static str)> {
        if !is_intercepted_qtype(qtype) {
            return None;
        }
        let key = (name.trim_end_matches('.').to_lowercase(), qtype);
        {
            let cache = match self.wire_cache.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if let Some((wire, provider, at)) = cache.get(&key) {
                let (rcode, ancount) = dns_rcode_and_ancount(wire);
                let ttl = if ancount == 0 || rcode != 0 {
                    NEGATIVE_CACHE_TTL
                } else {
                    CACHE_TTL
                };
                if at.elapsed() < ttl {
                    return Some((wire.clone(), *provider));
                }
            }
        }
        let result = if let Some(doh_wire) = &self.doh_wire {
            doh_wire(&key.0, qtype)
        } else {
            let ips = filter_answers_for_qtype(&(self.doh)(&key.0, qtype), qtype);
            let dummy_q = build_query(0, &key.0, qtype);
            build_response_payload(&dummy_q, &ips).map(|wire| (wire, "test"))
        };
        if let Some((ref wire, provider)) = result {
            if is_valid_dns_response(wire) {
                let mut cache = match self.wire_cache.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                cache.insert(key, (wire.clone(), provider, Instant::now()));
            }
        }
        result
    }

    /// Resolve IPv4 (`A`) addresses for `name`.
    pub fn resolve(&self, name: &str) -> Vec<IpAddr> {
        self.resolve_qtype(name, QTYPE_A)
    }
}

static QUERY_ID_COUNTER: AtomicU16 = AtomicU16::new(0x2A00);

fn next_query_id() -> u16 {
    QUERY_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Exchange a DNS query over `DoH` and return the first syntactically valid
/// DNS response wire message (including `NOERROR NODATA` and `NXDOMAIN`).
/// Only retries the next provider on transport/format failure.
pub fn doh_exchange_wire(name: &str, qtype: u16) -> Option<(Vec<u8>, &'static str)> {
    if !is_intercepted_qtype(qtype) {
        return None;
    }
    for server in DOH_PROVIDERS {
        let wire = build_query(next_query_id(), name, qtype);
        if let Some(response) = doh_post(server, &wire) {
            if is_valid_dns_response(&response) {
                return Some((response, server));
            }
        }
    }
    None
}

/// Resolve a single `qtype` via encrypted `DoH` fallback list using `WinHTTP`.
pub fn doh_resolve_qtype(name: &str, qtype: u16) -> DohResult {
    let started = Instant::now();
    if qtype != QTYPE_A && qtype != QTYPE_AAAA {
        return DohResult {
            ips: Vec::new(),
            provider: None,
            elapsed_ms: 0,
        };
    }
    if let Some((response, server)) = doh_exchange_wire(name, qtype) {
        let answers = filter_answers_for_qtype(&parse_answers(&response), qtype);
        return DohResult {
            ips: answers,
            provider: Some(server),
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
    }
    DohResult {
        ips: Vec::new(),
        provider: None,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Flush the volatile Windows in-memory DNS client cache without altering
/// Registry, adapter DNS, `hosts`, or routes. Called only when `AutoDoh` or
/// `ForceDoh` activates so stale poisoned entries cached prior to startup
/// (such as TTNET's `195.175.254.2` / `2a01:358:4014:a00::3`) are discarded.
#[cfg(windows)]
pub fn flush_system_dns_cache() -> bool {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    type FnFlush = unsafe extern "system" fn() -> i32;
    let dll_name = wide_nul("dnsapi.dll");
    // SAFETY: NUL-terminated system DLL name.
    let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
    if module.is_null() {
        return false;
    }
    // SAFETY: valid module handle; symbol name is NUL-terminated ASCII.
    let proc = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) };
    let ok = match proc {
        Some(f) => {
            // SAFETY: DnsFlushResolverCache takes no args and returns BOOL (i32).
            let flush: FnFlush = unsafe { std::mem::transmute(f) };
            // SAFETY: valid function pointer in loaded dnsapi.dll.
            unsafe { flush() != 0 }
        }
        None => false,
    };
    // SAFETY: module was loaded by LoadLibraryW above.
    unsafe {
        FreeLibrary(module);
    }
    ok
}

#[cfg(unix)]
pub fn flush_system_dns_cache() -> bool {
    false
}

/// Resolve IPv4 (`A`) records via encrypted `DoH` (`1.1.1.1` -> `9.9.9.9` -> `8.8.8.8` -> `1.0.0.1`).
pub fn doh_resolve(name: &str) -> Vec<IpAddr> {
    doh_resolve_qtype(name, QTYPE_A).ips
}

#[cfg(windows)]
struct WinHttpHandle(*mut c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle came from a WinHTTP open call and is owned here.
            unsafe {
                WinHttpCloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

#[cfg(windows)]
fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(unix)]
fn doh_post(server_ip: &str, wire: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let url = if server_ip.contains(':') && !server_ip.starts_with('[') {
        format!("https://[{server_ip}]/dns-query")
    } else {
        format!("https://{server_ip}/dns-query")
    };
    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--fail",
            "--max-time",
            "2",
            "--connect-timeout",
            "2",
            "-H",
            "Content-Type: application/dns-message",
            "-H",
            "Accept: application/dns-message",
            "--data-binary",
            "@-",
            &url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(wire).ok()?;
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() || output.stdout.is_empty() {
        return None;
    }
    Some(output.stdout)
}

#[cfg(windows)]
fn doh_post(server_ip: &str, wire: &[u8]) -> Option<Vec<u8>> {
    let agent = wide_nul("Byproc/1.0");
    // SAFETY: agent is NUL-terminated; nulls select no explicit proxy.
    let session_raw = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if session_raw.is_null() {
        return None;
    }
    let session = WinHttpHandle(session_raw);
    // SAFETY: session handle is live.
    unsafe {
        WinHttpSetTimeouts(
            session.0,
            DOH_TIMEOUT_MS,
            DOH_TIMEOUT_MS,
            DOH_TIMEOUT_MS,
            DOH_TIMEOUT_MS,
        );
    }
    let server_host = if server_ip.contains(':') && !server_ip.starts_with('[') {
        format!("[{server_ip}]")
    } else {
        server_ip.to_string()
    };
    let server_wide = wide_nul(&server_host);
    // SAFETY: session live; server name NUL-terminated.
    let connect_raw = unsafe { WinHttpConnect(session.0, server_wide.as_ptr(), 443, 0) };
    if connect_raw.is_null() {
        return None;
    }
    let connect = WinHttpHandle(connect_raw);
    let verb = wide_nul("POST");
    let object = wide_nul("/dns-query");
    // SAFETY: connect live; strings NUL-terminated; SECURE flag for HTTPS.
    let request_raw = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            object.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if request_raw.is_null() {
        return None;
    }
    let request = WinHttpHandle(request_raw);
    let headers =
        wide_nul("Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n");
    let wire_len = u32::try_from(wire.len()).unwrap_or(u32::MAX);
    // SAFETY: request live; headers NUL-terminated (length -1 = u32::MAX
    // semantics); wire buffer outlives the send call.
    let sent = unsafe {
        WinHttpSendRequest(
            request.0,
            headers.as_ptr(),
            u32::MAX,
            wire.as_ptr().cast::<c_void>(),
            wire_len,
            wire_len,
            0usize,
        )
    };
    if sent == 0 {
        return None;
    }
    // SAFETY: request live and sent.
    let received = unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) };
    if received == 0 {
        return None;
    }
    let mut body = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut read: u32 = 0;
        // SAFETY: request live; chunk buffer sized for the read.
        let ok = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                u32::try_from(chunk.len()).unwrap_or(u32::MAX),
                std::ptr::addr_of_mut!(read),
            )
        };
        if ok == 0 || read == 0 {
            break;
        }
        let take = usize::try_from(read).unwrap_or(0).min(chunk.len());
        body.extend(&chunk[..take]);
        if body.len() > 128 * 1024 {
            break;
        }
    }
    if body.is_empty() {
        None
    } else {
        Some(body)
    }
}

/// Worker loop shared across a small fixed thread pool: answer diverted DNS
/// jobs (`A`, `AAAA`, `HTTPS`) from the resolver cache/`DoH` and inject the
/// exact DNS wire response (including `NOERROR NODATA` / `NXDOMAIN` so missing
/// `AAAA` records never leak to a poisoned ISP resolver). Fail-open only when
/// every `DoH` provider fails at the transport layer.
#[cfg(windows)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "shared receiver, resolver, dll handle, stop flag and diag log are owned by the worker"
)]
pub fn dns_worker_loop(
    rx: Arc<Mutex<std::sync::mpsc::Receiver<DnsJob>>>,
    resolver: Arc<DnsResolver>,
    dll: Arc<WinDivertDll>,
    handle_addr: usize,
    stop: Arc<AtomicBool>,
    diag: Option<Arc<DiagLog>>,
) {
    static LOGGED_OK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static LOGGED_FAIL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let handle = std::ptr::with_exposed_provenance_mut::<c_void>(handle_addr);
    while !stop.load(Ordering::Relaxed) {
        let recv_result = {
            let guard = match rx.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.recv_timeout(Duration::from_millis(200))
        };
        let job = match recv_result {
            Ok(job) => job,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let Some(payload) = udp_payload(&job.packet) else {
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        };
        let Some((query_id, name, qtype)) = parse_question(payload) else {
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        };
        if !is_intercepted_qtype(qtype) {
            // Only intercept A/AAAA/HTTPS; fail open for TXT/SRV/PTR/etc.
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        }
        let Some((wire, provider)) = resolver.resolve_wire(&name, qtype) else {
            // Transport failure on every DoH provider: fail open.
            if LOGGED_FAIL.fetch_add(1, Ordering::Relaxed) < 5 {
                let msg = format!("DoH transport failed: {name} qtype={qtype} -> fail-open");
                warn!("{msg}");
                if let Some(d) = &diag {
                    d.warn(msg);
                }
            }
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        };
        let Some(resp_payload) = rewrite_dns_id(&wire, query_id) else {
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        };
        let Some(response_packet) = build_packet_with_payload(&job.packet, &resp_payload) else {
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        };
        let mut response_addr = job.addr;
        response_addr.for_inject_response();
        if send_packet(&dll, handle, &response_packet, &response_addr) {
            let (rcode, ancount) = dns_rcode_and_ancount(&resp_payload);
            if LOGGED_OK.fetch_add(1, Ordering::Relaxed) < 8 {
                let msg = format!(
                    "DoH reply: {name} qtype={qtype} rcode={rcode} an={ancount} provider={provider}"
                );
                info!("{msg}");
                if let Some(d) = &diag {
                    d.info(msg);
                }
            }
        } else {
            let msg = format!("failed to inject DNS response: {name} qtype={qtype}");
            warn!("{msg}");
            if let Some(d) = &diag {
                d.warn(msg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    #[test]
    fn query_and_answer_roundtrip() {
        let query = build_query(0x1234, "discord.com", 1);
        let (id, name, qtype) = parse_question(&query).expect("question parses");
        assert_eq!(id, 0x1234);
        assert_eq!(name, "discord.com");
        assert_eq!(qtype, 1);

        let response = build_response_payload(
            &query,
            &[
                IpAddr::from([162, 159, 135, 232]),
                IpAddr::from([8, 8, 8, 8]),
            ],
        )
        .expect("response builds");
        let answers = parse_answers(&response);
        assert_eq!(
            answers,
            vec![
                IpAddr::from([162, 159, 135, 232]),
                IpAddr::from([8, 8, 8, 8])
            ]
        );
    }

    #[test]
    fn classify_detects_poisoning() {
        let clean = vec![IpAddr::from([162, 159, 135, 232])];
        assert_eq!(classify_answers(&clean, &clean), DnsClass::Clean);
        // Zero / loopback / disjoint answers are hijack signals.
        assert_eq!(
            classify_answers(&[IpAddr::from([0, 0, 0, 0])], &clean),
            DnsClass::Hijacked
        );
        assert_eq!(
            classify_answers(&[IpAddr::from([127, 0, 0, 1])], &clean),
            DnsClass::Hijacked
        );
        assert_eq!(
            classify_answers(&[IpAddr::from([10, 0, 0, 1])], &clean),
            DnsClass::Hijacked
        );
        assert_eq!(classify_answers(&[], &clean), DnsClass::Hijacked);
        // No DoH answer to compare against: fail open (clean).
        assert_eq!(classify_answers(&clean, &[]), DnsClass::Clean);
    }

    #[test]
    fn resolver_caches_within_ttl_per_qtype() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let resolver = DnsResolver::with_doh(Arc::new(move |_name: &str, qtype: u16| {
            counter.fetch_add(1, AtomicOrdering::Relaxed);
            match qtype {
                QTYPE_A => vec![IpAddr::from([162, 159, 135, 232])],
                QTYPE_AAAA => vec![IpAddr::from([0x2606, 0x4700, 0, 0, 0, 0, 0, 1])],
                _ => Vec::new(),
            }
        }));
        let first_a = resolver.resolve("discord.com");
        let second_a = resolver.resolve_qtype("DISCORD.COM.", QTYPE_A);
        assert_eq!(first_a, second_a);
        assert_eq!(first_a, vec![IpAddr::from([162, 159, 135, 232])]);
        assert_eq!(
            calls.load(AtomicOrdering::Relaxed),
            1,
            "second A resolve hits cache"
        );
        let first_aaaa = resolver.resolve_qtype("discord.com", QTYPE_AAAA);
        assert_eq!(
            first_aaaa,
            vec![IpAddr::from([0x2606, 0x4700, 0, 0, 0, 0, 0, 1])]
        );
        assert_eq!(
            calls.load(AtomicOrdering::Relaxed),
            2,
            "AAAA uses a separate cache entry from A"
        );
        let second_aaaa = resolver.resolve_qtype("discord.com", QTYPE_AAAA);
        assert_eq!(first_aaaa, second_aaaa);
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 2);
        let _other = resolver.resolve("example.com");
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 3);
        // Unsupported qtype skips DoH completely.
        assert!(resolver.resolve_qtype("discord.com", 16).is_empty());
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 3);
    }

    #[test]
    fn build_response_filters_by_question_qtype() {
        let v4 = IpAddr::from([162, 159, 135, 232]);
        let v6 = IpAddr::from([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]);
        let mixed = [v4, v6];

        let query_a = build_query(0x1010, "discord.com", QTYPE_A);
        let resp_a = build_response_payload(&query_a, &mixed).expect("A response builds");
        assert_eq!(parse_answers(&resp_a), vec![v4]);

        let query_aaaa = build_query(0x2020, "discord.com", QTYPE_AAAA);
        let resp_aaaa = build_response_payload(&query_aaaa, &mixed).expect("AAAA response builds");
        assert_eq!(parse_answers(&resp_aaaa), vec![v6]);

        let query_txt = build_query(0x3030, "discord.com", 16);
        let resp_txt = build_response_payload(&query_txt, &mixed).expect("TXT response builds");
        assert!(parse_answers(&resp_txt).is_empty());
    }

    #[test]
    fn simulated_poisoned_dns_end_to_end_recovery() {
        let poisoned = [IpAddr::from([195, 175, 254, 2])];
        let clean_v4 = IpAddr::from([162, 159, 135, 232]);
        let clean_v6 = IpAddr::from([0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1]);
        assert_eq!(classify_answers(&poisoned, &[clean_v4]), DnsClass::Hijacked);

        let resolver = DnsResolver::with_doh(Arc::new(move |_name: &str, qtype: u16| {
            if qtype == QTYPE_A {
                vec![clean_v4, clean_v6]
            } else {
                vec![clean_v6]
            }
        }));

        let query_payload = build_query(0x4242, "discord.com", QTYPE_A);
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 64, 17, 0, 0, 192, 168, 1, 10, 195,
            175, 39, 39,
        ];
        packet.extend(55555u16.to_be_bytes());
        packet.extend(53u16.to_be_bytes());
        packet.extend(
            u16::try_from(8 + query_payload.len())
                .expect("len fits")
                .to_be_bytes(),
        );
        packet.extend([0, 0]);
        packet.extend(&query_payload);
        let total = u16::try_from(packet.len()).expect("fits");
        packet[2..4].copy_from_slice(&total.to_be_bytes());

        let answers = resolver.resolve_qtype("discord.com", QTYPE_A);
        assert_eq!(answers, vec![clean_v4]);
        let resp_pkt = build_response_packet(&packet, &answers).expect("crafted response");
        let resp_payload = udp_payload(&resp_pkt).expect("udp payload");
        let (id, name, qtype) = parse_question(resp_payload).expect("question");
        assert_eq!((id, name.as_str(), qtype), (0x4242, "discord.com", QTYPE_A));
        assert_eq!(parse_answers(resp_payload), vec![clean_v4]);
    }

    #[test]
    fn doh_providers_include_quad9_and_cloudflare_secondary() {
        assert_eq!(
            DOH_PROVIDERS,
            [
                "1.1.1.1",
                "9.9.9.9",
                "8.8.8.8",
                "1.0.0.1",
                "2606:4700:4700::1111",
                "2001:4860:4860::8888",
            ]
        );
    }

    #[test]
    fn resolve_wire_caches_nodata_aaaa_and_rewrites_id() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let resolver = DnsResolver::with_doh_wire(Arc::new(move |name: &str, qtype: u16| {
            counter.fetch_add(1, AtomicOrdering::Relaxed);
            // Simulate Cloudflare returning NOERROR with ANCOUNT=0 for discord.com AAAA.
            let q = build_query(0x9999, name, qtype);
            build_response_payload(&q, &[]).map(|wire| (wire, "1.1.1.1"))
        }));

        assert!(is_intercepted_qtype(QTYPE_A));
        assert!(is_intercepted_qtype(QTYPE_AAAA));
        assert!(is_intercepted_qtype(QTYPE_HTTPS));
        assert!(!is_intercepted_qtype(16)); // TXT

        let (wire1, prov1) = resolver
            .resolve_wire("updates.discord.com", QTYPE_AAAA)
            .expect("NODATA must be returned, never leaked to poisoned ISP DNS");
        assert_eq!(prov1, "1.1.1.1");
        assert_eq!(dns_rcode_and_ancount(&wire1), (0, 0));

        // Second lookup must hit cache (single DoH call).
        let (wire2, _) = resolver
            .resolve_wire("updates.discord.com", QTYPE_AAAA)
            .expect("cached NODATA");
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 1);

        let rewritten = rewrite_dns_id(&wire2, 0xABCD).expect("rewrite succeeds");
        assert_eq!(be_u16(&rewritten, 0), Some(0xABCD));
        assert_eq!(dns_rcode_and_ancount(&rewritten), (0, 0));
        // Non-response packet rejected.
        assert!(rewrite_dns_id(&build_query(0x1111, "discord.com", QTYPE_A), 0x2222).is_none());
    }

    #[test]
    fn dns_diagnosis_formats_clean_log_line() {
        let diag = DnsDiagnosis {
            status: DnsStatus::AutoDohActive,
            mode: DnsMode::Auto,
            system_ips: vec![IpAddr::from([195, 175, 254, 2])],
            doh_ips: vec![IpAddr::from([162, 159, 135, 232])],
            provider: Some("9.9.9.9"),
            elapsed_ms: 87,
        };
        let line = diag.format_log("discord.com");
        assert!(line.contains("host=discord.com"));
        assert!(line.contains("status=auto_doh_active"));
        assert!(line.contains("provider=9.9.9.9"));
        assert!(line.contains("elapsed=87ms"));
        assert!(line.contains("195.175.254.2"));
        assert!(line.contains("162.159.135.232"));
    }

    #[test]
    fn response_packet_roundtrip_via_flow_key() {
        // Build a minimal DNS query packet (IPv4/UDP) by hand.
        let query_payload = build_query(0x77, "discord.com", 1);
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 64, 17, 0, 0, 192, 168, 1, 10, 8, 8, 8,
            8,
        ];
        packet.extend(54321u16.to_be_bytes());
        packet.extend(53u16.to_be_bytes());
        packet.extend(
            u16::try_from(8 + query_payload.len())
                .expect("len fits")
                .to_be_bytes(),
        );
        packet.extend([0, 0]);
        packet.extend(&query_payload);
        let total = u16::try_from(packet.len()).expect("fits");
        packet[2..4].copy_from_slice(&total.to_be_bytes());

        assert!(is_dns_query_packet(&packet));
        let response = build_response_packet(&packet, &[IpAddr::from([162, 159, 135, 232])])
            .expect("response builds");
        let key = extract_flow_key(&response).expect("response key");
        assert_eq!(key.local_port, 53);
        assert_eq!(key.remote_port, 54321);
        let payload = udp_payload(&response).expect("response payload");
        let answers = parse_answers(payload);
        assert_eq!(answers, vec![IpAddr::from([162, 159, 135, 232])]);
        let (id, name, _) = parse_question(payload).expect("question preserved");
        assert_eq!(id, 0x77);
        assert_eq!(name, "discord.com");
        // Verify IPv4 header checksum and UDP checksum both fold to 0xFFFF.
        let ip_sum = sum_words(&response[..20]);
        assert_eq!(fold_checksum(ip_sum), 0, "valid IPv4 header checksum");
        let udp_len = response.len() - 20;
        let mut udp_sum = pseudo_sum(key.local_ip, key.remote_ip, 17, udp_len);
        udp_sum += sum_words(&response[20..]);
        assert_eq!(fold_checksum(udp_sum), 0, "valid UDP checksum");
    }
}
