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

use crate::windivert::{send_packet, WinDivertDll, WindivertAddress};
use byproc_core::dpi::{extract_flow_key, udp_payload};
use byproc_core::DnsMode;
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::warn;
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
#[derive(Debug, Clone)]
pub struct DnsJob {
    pub packet: Vec<u8>,
    pub addr: WindivertAddress,
}

const DNS_PORT: u16 = 53;
const CACHE_TTL: Duration = Duration::from_secs(120);
const DOH_TIMEOUT_MS: i32 = 2500;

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

/// Classify the live DNS path for `name` under `mode`.
pub fn classify_dns(name: &str, mode: DnsMode) -> (DnsStatus, Vec<IpAddr>) {
    match mode {
        DnsMode::Off => (DnsStatus::Off, Vec::new()),
        DnsMode::ForceDoh => {
            let doh = doh_resolve(name);
            (DnsStatus::ForceDoh, doh)
        }
        DnsMode::Auto => {
            let doh = doh_resolve(name);
            if doh.is_empty() {
                return (DnsStatus::Clean, doh);
            }
            let system = system_resolve(name);
            match classify_answers(&system, &doh) {
                DnsClass::Clean => (DnsStatus::Clean, doh),
                DnsClass::Hijacked => (DnsStatus::AutoDohActive, doh),
            }
        }
    }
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

/// Build a full DNS response payload (header + question + answers).
pub fn build_response_payload(query: &[u8], answers: &[IpAddr]) -> Option<Vec<u8>> {
    let id = be_u16(query, 0)?;
    let qd_end = skip_name(query, 12)?;
    let question_end = qd_end.checked_add(4)?;
    query.get(..question_end)?;
    let mut payload = Vec::new();
    payload.extend(id.to_be_bytes());
    payload.extend(0x8180u16.to_be_bytes()); // QR=1 RD=1 RA=1, no error
    payload.extend(1u16.to_be_bytes());
    let ancount = u16::try_from(answers.len().min(usize::from(u16::MAX))).unwrap_or(u16::MAX);
    payload.extend(ancount.to_be_bytes());
    payload.extend(0u16.to_be_bytes());
    payload.extend(0u16.to_be_bytes());
    payload.extend(&query[12..question_end]);
    for ip in answers.iter().take(usize::from(ancount)) {
        payload.extend([0xC0, 0x0C]); // name pointer to question
        match ip {
            IpAddr::V4(v4) => {
                payload.extend(1u16.to_be_bytes());
                payload.extend(1u16.to_be_bytes());
                payload.extend(60u32.to_be_bytes());
                payload.extend(4u16.to_be_bytes());
                payload.extend(v4.octets());
            }
            IpAddr::V6(v6) => {
                payload.extend(28u16.to_be_bytes());
                payload.extend(1u16.to_be_bytes());
                payload.extend(60u32.to_be_bytes());
                payload.extend(16u16.to_be_bytes());
                payload.extend(v6.octets());
            }
        }
    }
    Some(payload)
}

/// Build the full inbound IP/UDP response packet for a diverted query.
pub fn build_response_packet(query_packet: &[u8], answers: &[IpAddr]) -> Option<Vec<u8>> {
    let key = extract_flow_key(query_packet)?;
    if key.protocol != 17 {
        return None;
    }
    let dns_payload = udp_payload(query_packet)?;
    let response_payload = build_response_payload(dns_payload, answers)?;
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
    udp.extend(&response_payload);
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

type DohFn = Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

pub struct DnsResolver {
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
    doh: DohFn,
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
            doh: Arc::new(doh_resolve),
        }
    }

    pub fn with_doh(doh: DohFn) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            doh,
        }
    }

    pub fn resolve(&self, name: &str) -> Vec<IpAddr> {
        let key = name.trim_end_matches('.').to_lowercase();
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
        let ips = (self.doh)(&key);
        if !ips.is_empty() {
            let mut cache = match self.cache.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            cache.insert(key, (ips.clone(), Instant::now()));
        }
        ips
    }
}

static QUERY_ID_COUNTER: AtomicU16 = AtomicU16::new(0x2A00);

fn next_query_id() -> u16 {
    QUERY_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Resolve via encrypted `DoH` (1.1.1.1, fallback 8.8.8.8) using `WinHTTP`.
pub fn doh_resolve(name: &str) -> Vec<IpAddr> {
    for server in ["1.1.1.1", "8.8.8.8"] {
        let answers = doh_query_for_name(server, name);
        if !answers.is_empty() {
            return answers;
        }
    }
    Vec::new()
}

fn doh_query_for_name(server: &str, name: &str) -> Vec<IpAddr> {
    let mut combined = Vec::new();
    for qtype in [1u16, 28u16] {
        let wire = build_query(next_query_id(), name, qtype);
        if let Some(response) = doh_post(server, &wire) {
            combined.extend(parse_answers(&response));
        }
    }
    combined
}

struct WinHttpHandle(*mut c_void);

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

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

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
    let server_wide = wide_nul(server_ip);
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
    let headers = wide_nul("Content-Type: application/dns-message\r\n");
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

/// Worker loop: answer diverted DNS jobs from the resolver cache/DoH and
/// inject crafted inbound responses. Fail-open: unresolvable queries get
/// their original packet reinjected through the normal path by simply not
/// answering (the NETWORK thread already consumed it, so we reinject the
/// original query unchanged when resolution yields nothing).
#[expect(
    clippy::needless_pass_by_value,
    reason = "channel, resolver, dll handle and stop flag are owned by the worker thread"
)]
pub fn dns_worker_loop(
    rx: std::sync::mpsc::Receiver<DnsJob>,
    resolver: Arc<DnsResolver>,
    dll: Arc<WinDivertDll>,
    handle_addr: usize,
    stop: Arc<AtomicBool>,
) {
    let handle = std::ptr::with_exposed_provenance_mut::<c_void>(handle_addr);
    while !stop.load(Ordering::Relaxed) {
        let job = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(job) => job,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let Some(payload) = udp_payload(&job.packet) else {
            continue;
        };
        let Some((_id, name, _qtype)) = parse_question(payload) else {
            continue;
        };
        let answers = resolver.resolve(&name);
        if answers.is_empty() {
            // Fail open: return the original query to the normal path.
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        }
        let Some(response_packet) = build_response_packet(&job.packet, &answers) else {
            let _ = send_packet(&dll, handle, &job.packet, &job.addr);
            continue;
        };
        let mut response_addr = job.addr;
        response_addr.for_inject_response();
        if !send_packet(&dll, handle, &response_packet, &response_addr) {
            warn!(name = %name, "failed to inject DNS response");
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
    fn resolver_caches_within_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let resolver = DnsResolver::with_doh(Arc::new(move |_name: &str| {
            counter.fetch_add(1, AtomicOrdering::Relaxed);
            vec![IpAddr::from([1, 1, 1, 1])]
        }));
        let first = resolver.resolve("discord.com");
        let second = resolver.resolve("discord.com");
        assert_eq!(first, second);
        assert_eq!(
            calls.load(AtomicOrdering::Relaxed),
            1,
            "second resolve hits cache"
        );
        let _other = resolver.resolve("example.com");
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 2);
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
    }
}
