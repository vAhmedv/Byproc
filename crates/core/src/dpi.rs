//! Pure DPI-bypass packet manipulation.
//!
//! Everything here is byte-slice in / byte-slice out: no OS APIs, no
//! drivers, no panics on malformed input. The engine feeds captured
//! packets through [`process_packet`] and injects whatever it returns;
//! unit tests drive the whole pipeline without administrator rights.
//!
//! Transforms are driven by [`DpiProfile`]: SNI segmentation of TLS
//! `ClientHello` packets, optional decoy fake segment (low TTL and/or
//! corrupted checksum), optional segment reordering, HTTP `Host:` split,
//! and QUIC Initial dropping.

use crate::config::{DpiProfile, FakeMode, QuicPolicy, SplitMode};
use std::net::IpAddr;

/// Outbound 5-tuple identifying one flow. `local` is the sender side.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: u8,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

/// One packet to (re)inject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPacket {
    pub bytes: Vec<u8>,
    /// True only for the decoy fake segment built with a deliberately
    /// wrong TCP checksum: the injector must not "repair" it.
    pub skip_checksum_recalc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketAction {
    /// Forward the original packet unchanged.
    Passthrough,
    /// Drop the packet without injecting anything.
    Drop,
    /// Inject these packets instead of the original.
    Send(Vec<OutPacket>),
}

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_PADDING: u16 = 0x0015;
const MAX_PADDED_CLIENT_HELLO: usize = 1400;
const BADTS_SHIFT: u32 = 600_000;
const BADACK_SHIFT: u32 = 66_000;
const QUIC_LONG_HEADER_MASK: u8 = 0xC0;
const QUIC_INITIAL_MIN_LEN: usize = 1200;

/// Pool of harmless, high-traffic SNI hostnames used for decoy fake `ClientHello`s
/// so middleboxes cannot fingerprint a single fixed decoy hostname.
pub const BENIGN_FAKE_SNIS: [&str; 4] = [
    "www.google.com",
    "www.microsoft.com",
    "www.cloudflare.com",
    "www.w3.org",
];

/// Deterministically select a benign decoy SNI from [`BENIGN_FAKE_SNIS`].
pub fn pick_benign_fake_sni(seed: u32) -> &'static str {
    let idx = usize::try_from(seed).unwrap_or(0) % BENIGN_FAKE_SNIS.len();
    BENIGN_FAKE_SNIS[idx]
}

/// Split a single valid TLS `ClientHello` record into two valid TLS records
/// (`0x16 <ver> <len1> <part1>` + `0x16 <ver> <len2> <part2>`) at `split_rel`
/// bytes inside the TCP payload (clamped inside the handshake body).
pub fn split_tls_record(payload: &[u8], split_rel: usize) -> Option<Vec<u8>> {
    if payload.len() < 7
        || payload[0] != TLS_RECORD_HANDSHAKE
        || payload[5] != TLS_HANDSHAKE_CLIENT_HELLO
    {
        return None;
    }
    let rec_len = usize::from(be_u16(payload, 3)?);
    if rec_len + 5 != payload.len() || rec_len < 2 {
        return None;
    }
    let body = &payload[5..];
    // Convert payload-relative split offset into body-relative, keeping both records non-empty.
    let body_split = split_rel.saturating_sub(5).clamp(1, body.len() - 1);
    let (first, second) = body.split_at(body_split);
    let len1 = u16::try_from(first.len()).ok()?;
    let len2 = u16::try_from(second.len()).ok()?;
    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(TLS_RECORD_HANDSHAKE);
    out.extend([payload[1], payload[2]]);
    out.extend(len1.to_be_bytes());
    out.extend(first);
    out.push(TLS_RECORD_HANDSHAKE);
    out.extend([payload[1], payload[2]]);
    out.extend(len2.to_be_bytes());
    out.extend(second);
    Some(out)
}

/// Rewrite the first HTTP `Host:` header name inside the header section
/// (before `\r\n\r\n`) to `hOsT:` (same length, valid RFC 9110 case-insensitive
/// header name). Returns `true` if rewritten.
fn apply_hostcase(buf: &mut [u8]) -> bool {
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let Some(pos) = buf[..header_end]
        .windows(5)
        .position(|w| w.eq_ignore_ascii_case(b"host:"))
    else {
        return false;
    };
    buf[pos..pos + 5].copy_from_slice(b"hOsT:");
    true
}

/// Apply `profile` to one outbound IP packet.
pub fn process_packet(packet: &[u8], profile: &DpiProfile) -> PacketAction {
    process_packet_with_distance(packet, profile, None)
}

/// Like [`process_packet`], with the observed server distance in hops
/// (from SYN-ACK TTL observation) for `AutoTtl` fake computation.
pub fn process_packet_with_distance(
    packet: &[u8],
    profile: &DpiProfile,
    server_distance: Option<u8>,
) -> PacketAction {
    let Some(ip) = parse_ip(packet) else {
        return PacketAction::Passthrough;
    };
    match ip.protocol {
        PROTO_TCP => process_tcp(packet, &ip, profile, server_distance),
        PROTO_UDP => process_udp(packet, &ip, profile),
        _ => PacketAction::Passthrough,
    }
}

/// Hops to the server from an observed TTL: `init - observed` where init is
/// the smallest standard initial TTL >= observed (64/128/255).
pub fn server_distance(observed_ttl: u8) -> u8 {
    let initial: u8 = if observed_ttl <= 64 {
        64
    } else if observed_ttl <= 128 {
        128
    } else {
        255
    };
    initial.saturating_sub(observed_ttl)
}

/// Auto-TTL fake TTL: `clamp(distance - delta, min_ttl, max_ttl)`; without
/// an observation yet, fall back to `max_ttl` (travels farthest).
pub fn auto_ttl_for_distance(distance: Option<u8>, delta: u8, min_ttl: u8, max_ttl: u8) -> u8 {
    let hi = max_ttl.max(min_ttl);
    match distance {
        Some(d) => d.saturating_sub(delta).clamp(min_ttl, hi),
        None => hi,
    }
}

/// Effective decoy TTL for UDP fakes of `profile` given a server distance.
pub fn udp_fake_ttl(profile: &DpiProfile, server_distance: Option<u8>) -> Option<u8> {
    if profile.udp_fake.auto_ttl {
        Some(auto_ttl_for_distance(server_distance, 1, 3, 15))
    } else {
        profile.udp_fake.fake_ttl
    }
}

/// Extract the outbound flow key of a packet, for flow-table lookups.
pub fn extract_flow_key(packet: &[u8]) -> Option<FlowKey> {
    let ip = parse_ip(packet)?;
    let (local_port, remote_port) = match ip.protocol {
        PROTO_TCP => {
            let tcp = parse_tcp(packet, &ip)?;
            (tcp.src_port, tcp.dst_port)
        }
        PROTO_UDP => parse_udp_ports(packet, &ip)?,
        _ => return None,
    };
    Some(FlowKey {
        protocol: ip.protocol,
        local_ip: ip.src,
        local_port,
        remote_ip: ip.dst,
        remote_port,
    })
}

/// Locate the SNI hostname inside a TLS `ClientHello` payload.
/// Returns `(start, end)` byte offsets relative to `payload`.
pub fn find_sni_span(payload: &[u8]) -> Option<(usize, usize)> {
    // Record header (5) + handshake header (4) + client version (2) + random (32).
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != TLS_RECORD_HANDSHAKE || payload[5] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let mut pos = 43usize;
    let session_id_len = usize::from(*payload.get(pos)?);
    pos += 1 + session_id_len;
    let cipher_len = usize::from(be_u16(payload, pos)?);
    pos += 2 + cipher_len;
    let compression_len = usize::from(*payload.get(pos)?);
    pos += 1 + compression_len;
    let extensions_len = usize::from(be_u16(payload, pos)?);
    pos += 2;
    let extensions_end = pos.checked_add(extensions_len)?.min(payload.len());

    while pos + 4 <= extensions_end {
        let ext_type = be_u16(payload, pos)?;
        let ext_len = usize::from(be_u16(payload, pos + 2)?);
        let data_start = pos + 4;
        let data_end = data_start.checked_add(ext_len)?;
        if data_end > extensions_end {
            return None;
        }
        if ext_type == EXT_SERVER_NAME {
            // server_name_list: u16 len, then entries: u8 type, u16 len, name.
            let name_type = *payload.get(data_start + 2)?;
            if name_type != 0 {
                return None;
            }
            let name_len = usize::from(be_u16(payload, data_start + 3)?);
            let name_start = data_start + 5;
            let name_end = name_start.checked_add(name_len)?;
            if name_end > data_end {
                return None;
            }
            return Some((name_start, name_end));
        }
        pos = data_end;
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct IpInfo {
    version: u8,
    header_len: usize,
    total_len: usize,
    protocol: u8,
    src: IpAddr,
    dst: IpAddr,
    ttl_offset: usize,
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let lo = *bytes.get(offset)?;
    let hi = *bytes.get(offset + 1)?;
    Some(u16::from_be_bytes([lo, hi]))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let b = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn parse_ip(packet: &[u8]) -> Option<IpInfo> {
    let first = *packet.first()?;
    match first >> 4 {
        4 => {
            let header_len = usize::from(first & 0x0F) * 4;
            if header_len < 20 || header_len > packet.len() {
                return None;
            }
            let total_len = usize::from(be_u16(packet, 2)?);
            if total_len < header_len || total_len > packet.len() {
                return None;
            }
            Some(IpInfo {
                version: 4,
                header_len,
                total_len,
                protocol: *packet.get(9)?,
                src: IpAddr::from([
                    *packet.get(12)?,
                    *packet.get(13)?,
                    *packet.get(14)?,
                    *packet.get(15)?,
                ]),
                dst: IpAddr::from([
                    *packet.get(16)?,
                    *packet.get(17)?,
                    *packet.get(18)?,
                    *packet.get(19)?,
                ]),
                ttl_offset: 8,
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = usize::from(be_u16(packet, 4)?);
            let total_len = 40usize.checked_add(payload_len)?;
            if total_len > packet.len() {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(packet.get(8..24)?);
            dst.copy_from_slice(packet.get(24..40)?);
            Some(IpInfo {
                version: 6,
                header_len: 40,
                total_len,
                protocol: *packet.get(6)?,
                src: IpAddr::from(src),
                dst: IpAddr::from(dst),
                ttl_offset: 7,
            })
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
struct TcpInfo {
    header_len: usize,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
}

fn parse_tcp(packet: &[u8], ip: &IpInfo) -> Option<TcpInfo> {
    let offset = ip.header_len;
    if ip.protocol != PROTO_TCP || ip.total_len < offset + 20 {
        return None;
    }
    let data_offset = usize::from(*packet.get(offset + 12)? >> 4) * 4;
    if data_offset < 20 || offset + data_offset > ip.total_len {
        return None;
    }
    Some(TcpInfo {
        header_len: data_offset,
        src_port: be_u16(packet, offset)?,
        dst_port: be_u16(packet, offset + 2)?,
        seq: be_u32(packet, offset + 4)?,
        ack: be_u32(packet, offset + 8)?,
    })
}

/// Flat packet summary for sniff/diagnostic tooling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketSummary {
    pub ttl: u8,
    pub ip_id: u16,
    pub total_len: usize,
    pub protocol: u8,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// TCP window field (0 for UDP).
    pub tcp_window: u16,
    /// TCP header checksum field value (0 for UDP).
    pub tcp_checksum: u16,
    /// TCP options length in bytes (`header_len - 20`; 0 for UDP).
    pub tcp_options_len: usize,
    /// TLS SNI hostname when the payload parses as a `ClientHello`.
    pub sni: Option<String>,
    pub payload_len: usize,
    pub first_bytes_hex: String,
}

/// Summarize one IP packet (TCP or UDP) for packet-level diagnosis.
pub fn summarize_packet(packet: &[u8]) -> Option<PacketSummary> {
    let ip = parse_ip(packet)?;
    let ttl = *packet.get(ip.ttl_offset)?;
    let ip_id = if ip.version == 4 {
        be_u16(packet, 4)?
    } else {
        0
    };
    let (
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        tcp_window,
        tcp_checksum,
        tcp_options_len,
        payload_len,
        payload_start,
    ) = match ip.protocol {
        PROTO_TCP => {
            let tcp = parse_tcp(packet, &ip)?;
            let start = ip.header_len + tcp.header_len;
            (
                tcp.src_port,
                tcp.dst_port,
                tcp.seq,
                tcp.ack,
                *packet.get(ip.header_len + 13)?,
                be_u16(packet, ip.header_len + 14)?,
                be_u16(packet, ip.header_len + 16)?,
                tcp.header_len.saturating_sub(20),
                ip.total_len - start,
                start,
            )
        }
        PROTO_UDP => {
            let (src_port, dst_port) = parse_udp_ports(packet, &ip)?;
            (
                src_port,
                dst_port,
                0,
                0,
                0,
                0,
                0,
                0,
                ip.total_len - (ip.header_len + 8),
                ip.header_len + 8,
            )
        }
        _ => return None,
    };
    let sni = packet
        .get(payload_start..payload_start + payload_len)
        .and_then(find_sni_span)
        .and_then(|(start, end)| {
            packet
                .get(payload_start + start..payload_start + end)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        });
    let mut first_bytes_hex = String::new();
    if let Some(bytes) = packet.get(payload_start..(payload_start + 24).min(ip.total_len)) {
        use std::fmt::Write as _;
        for byte in bytes {
            let _ = write!(first_bytes_hex, "{byte:02x}");
        }
    }
    Some(PacketSummary {
        ttl,
        ip_id,
        total_len: ip.total_len,
        protocol: ip.protocol,
        src_ip: ip.src.to_string(),
        dst_ip: ip.dst.to_string(),
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        tcp_window,
        tcp_checksum,
        tcp_options_len,
        sni,
        payload_len,
        first_bytes_hex,
    })
}

/// UDP payload slice of a packet (for DNS/voice inspection by the engine).
pub fn udp_payload(packet: &[u8]) -> Option<&[u8]> {
    let ip = parse_ip(packet)?;
    if ip.protocol != PROTO_UDP {
        return None;
    }
    packet.get(ip.header_len + 8..ip.total_len)
}

/// If `packet` is an inbound TCP SYN-ACK, return its IP TTL byte
/// (distance observation for auto-ttl); otherwise `None`.
pub fn tcp_syn_ack_ttl(packet: &[u8]) -> Option<u8> {
    let ip = parse_ip(packet)?;
    if ip.protocol != PROTO_TCP {
        return None;
    }
    let tcp = parse_tcp(packet, &ip)?;
    let _ = tcp;
    let flags = *packet.get(ip.header_len + 13)?;
    if flags & 0x02 != 0 && flags & 0x10 != 0 {
        packet.get(ip.ttl_offset).copied()
    } else {
        None
    }
}

fn parse_udp_ports(packet: &[u8], ip: &IpInfo) -> Option<(u16, u16)> {
    let offset = ip.header_len;
    if ip.protocol != PROTO_UDP || ip.total_len < offset + 8 {
        return None;
    }
    Some((be_u16(packet, offset)?, be_u16(packet, offset + 2)?))
}

fn process_tcp(
    packet: &[u8],
    ip: &IpInfo,
    profile: &DpiProfile,
    server_distance: Option<u8>,
) -> PacketAction {
    let Some(tcp) = parse_tcp(packet, ip) else {
        return PacketAction::Passthrough;
    };
    let payload_start = ip.header_len + tcp.header_len;
    let Some(payload) = packet.get(payload_start..ip.total_len) else {
        return PacketAction::Passthrough;
    };
    let is_tls_client_hello = payload.len() >= 6
        && payload[0] == TLS_RECORD_HANDSHAKE
        && payload[5] == TLS_HANDSHAKE_CLIENT_HELLO;
    // Always split TLS ClientHello regardless of max_payload: modern Chromium /
    // Electron apps (Discord) send 1400-1800 B post-quantum ClientHellos
    // (X25519MLKEM768) that exceed legacy max_payload = 1200 configs.
    // Note: `tlsrec` (split_tls_record) adds +5 bytes to the TCP payload and
    // therefore requires stateful per-flow seq/ack rewriting; it is kept as a
    // pure helper for future full-flow modes and intentionally NOT injected in
    // this stateless handshake-only path to prevent TCP sequence desync.
    if is_tls_client_hello && profile.split_sni {
        let boundaries = resolve_tls_boundaries(payload, profile, payload_start);
        return build_action(packet, ip, &tcp, &boundaries, profile, server_distance);
    }

    if let Some(max_payload) = profile.max_payload {
        if payload.len() > max_payload {
            return PacketAction::Passthrough;
        }
    }

    if profile.split_http_host && tcp.dst_port == 80 {
        if let Some(split_rel) = find_http_host_split(payload, profile) {
            let boundaries = vec![payload_start + split_rel];
            if profile.hostcase {
                let mut work = packet.to_vec();
                if apply_hostcase(&mut work[payload_start..ip.total_len]) {
                    fix_checksums(&mut work, ip);
                    return build_action(&work, ip, &tcp, &boundaries, profile, server_distance);
                }
            }
            return build_action(packet, ip, &tcp, &boundaries, profile, server_distance);
        }
    }

    PacketAction::Passthrough
}

/// Absolute packet offsets at which to segment a TLS `ClientHello`.
fn resolve_tls_boundaries(
    payload: &[u8],
    profile: &DpiProfile,
    payload_start: usize,
) -> Vec<usize> {
    let at = |relative: usize| payload_start + relative;
    match &profile.split_mode {
        Some(SplitMode::PayloadOffset(n)) => {
            if payload.len() >= 2 {
                vec![at(clamp_split(*n, payload.len()))]
            } else {
                Vec::new()
            }
        }
        Some(SplitMode::MultiSplit(positions)) => {
            let mut bounds: Vec<usize> = positions
                .iter()
                .filter(|&&n| n >= 1 && n < payload.len())
                .map(|&n| at(n))
                .collect();
            bounds.sort_unstable();
            bounds.dedup();
            bounds
        }
        Some(SplitMode::SniOffset(n)) => sni_boundaries(payload, *n, payload_start),
        None => sni_boundaries(payload, profile.effective_split_offset(), payload_start),
    }
}

fn sni_boundaries(payload: &[u8], offset: usize, payload_start: usize) -> Vec<usize> {
    let Some((start, end)) = find_sni_span(payload) else {
        return Vec::new();
    };
    let hostname_len = end - start;
    if hostname_len < 2 {
        return Vec::new();
    }
    vec![payload_start + start + clamp_split(offset, hostname_len)]
}

fn process_udp(packet: &[u8], ip: &IpInfo, profile: &DpiProfile) -> PacketAction {
    let Some((_src_port, dst_port)) = parse_udp_ports(packet, ip) else {
        return PacketAction::Passthrough;
    };
    let payload_start = ip.header_len + 8;
    let Some(payload) = packet.get(payload_start..ip.total_len) else {
        return PacketAction::Passthrough;
    };
    let is_quic_long_header = payload
        .first()
        .is_some_and(|byte| byte & QUIC_LONG_HEADER_MASK == QUIC_LONG_HEADER_MASK);
    let drop = match profile.quic_policy {
        QuicPolicy::PassThrough => false,
        QuicPolicy::Block => dst_port == 443 && is_quic_long_header,
        QuicPolicy::DropInitial => {
            dst_port == 443 && is_quic_long_header && payload.len() >= QUIC_INITIAL_MIN_LEN
        }
    };
    if drop {
        PacketAction::Drop
    } else {
        PacketAction::Passthrough
    }
}

fn clamp_split(offset: usize, span_len: usize) -> usize {
    // Keep both segments non-empty.
    offset.clamp(1, span_len - 1)
}

fn find_http_host_split(payload: &[u8], profile: &DpiProfile) -> Option<usize> {
    let header_at = payload
        .windows(5)
        .position(|window| window.eq_ignore_ascii_case(b"host:"))?;
    let mut value_start = header_at + 5;
    while value_start < payload.len()
        && (payload[value_start] == b' ' || payload[value_start] == b'\t')
    {
        value_start += 1;
    }
    let mut value_end = value_start;
    while value_end < payload.len() && !matches!(payload[value_end], b'\r' | b'\n' | b' ') {
        value_end += 1;
    }
    let value_len = value_end - value_start;
    if value_len < 2 {
        return None;
    }
    Some(value_start + clamp_split(profile.effective_split_offset(), value_len))
}

fn build_action(
    packet: &[u8],
    ip: &IpInfo,
    tcp: &TcpInfo,
    boundaries: &[usize],
    profile: &DpiProfile,
    server_distance: Option<u8>,
) -> PacketAction {
    match split_tcp(packet, ip, tcp, boundaries, profile, server_distance) {
        Some(packets) => PacketAction::Send(packets),
        None => PacketAction::Passthrough,
    }
}

/// Resolved decoy-fake parameters for one packet treatment.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors independent decoy-fooling flags resolved from DpiProfile"
)]
struct ResolvedFake {
    ttl: Option<u8>,
    seq_offset: i32,
    corrupt_checksum: bool,
    md5sig: bool,
    badts: bool,
    badack: bool,
    fake_padding: Option<usize>,
}

fn resolve_fake(profile: &DpiProfile, server_distance: Option<u8>) -> Option<ResolvedFake> {
    match &profile.fake_mode {
        Some(FakeMode::AutoTtl {
            delta,
            min_ttl,
            max_ttl,
        }) => Some(ResolvedFake {
            ttl: Some(auto_ttl_for_distance(
                server_distance,
                *delta,
                *min_ttl,
                *max_ttl,
            )),
            seq_offset: 0,
            corrupt_checksum: profile.wrong_checksum,
            md5sig: profile.md5sig,
            badts: profile.badts,
            badack: profile.badack,
            fake_padding: profile.fake_padding,
        }),
        Some(FakeMode::FixedTtl(ttl)) => Some(ResolvedFake {
            ttl: Some(*ttl),
            seq_offset: 0,
            corrupt_checksum: profile.wrong_checksum,
            md5sig: profile.md5sig,
            badts: profile.badts,
            badack: profile.badack,
            fake_padding: profile.fake_padding,
        }),
        Some(FakeMode::WrongSeq { offset }) => Some(ResolvedFake {
            ttl: profile.fake_ttl,
            seq_offset: *offset,
            corrupt_checksum: profile.wrong_checksum,
            md5sig: profile.md5sig,
            badts: profile.badts,
            badack: profile.badack,
            fake_padding: profile.fake_padding,
        }),
        Some(FakeMode::WrongChecksum) => Some(ResolvedFake {
            ttl: profile.fake_ttl,
            seq_offset: 0,
            corrupt_checksum: true,
            md5sig: profile.md5sig,
            badts: profile.badts,
            badack: profile.badack,
            fake_padding: profile.fake_padding,
        }),
        None if profile.fake_enabled() => Some(ResolvedFake {
            ttl: profile.fake_ttl,
            seq_offset: 0,
            corrupt_checksum: profile.wrong_checksum,
            md5sig: profile.md5sig,
            badts: profile.badts,
            badack: profile.badack,
            fake_padding: profile.fake_padding,
        }),
        None => None,
    }
}

/// Build a valid TLS 1.2 `ClientHello` record payload for `sni`, optionally
/// extended to `target_len` bytes using the RFC 7685 `padding` extension
/// (`0x0015`). Target size is capped at [`MAX_PADDED_CLIENT_HELLO`] so single
/// packets stay under typical Ethernet MTU.
pub fn build_client_hello_payload_padded(sni: &str, target_len: Option<usize>) -> Vec<u8> {
    let u16be = |v: usize| -> [u8; 2] { u16::try_from(v).unwrap_or(u16::MAX).to_be_bytes() };
    let name = sni.as_bytes();
    let mut sni_data = Vec::with_capacity(5 + name.len());
    sni_data.extend(u16be(1 + 2 + name.len()));
    sni_data.push(0);
    sni_data.extend(u16be(name.len()));
    sni_data.extend(name);

    let mut extensions = Vec::with_capacity(48 + sni_data.len());
    // server_name (0x0000)
    extensions.extend(0x0000u16.to_be_bytes());
    extensions.extend(u16be(sni_data.len()));
    extensions.extend(&sni_data);
    // supported_groups (0x000A): x25519, secp256r1, secp384r1
    extensions.extend([
        0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18,
    ]);
    // ec_point_formats (0x000B): uncompressed
    extensions.extend([0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000D): ecdsa/rsa-pss/rsa-pkcs1 SHA-256 & SHA-384
    extensions.extend([
        0x00, 0x0D, 0x00, 0x0E, 0x00, 0x0C, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01,
    ]);

    // Standard TLS 1.2 ECDHE suites (no tls1.3 supported_versions so peers
    // answer with a plain TLS 1.2 ServerHello without needing a key_share).
    let ciphers: &[u8] = &[
        0xC0, 0x2B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xC0, 0x2F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC0, 0x2C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xC0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xCC, 0xA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xCC, 0xA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0x00, 0x9C, // TLS_RSA_WITH_AES_128_GCM_SHA256
    ];

    if let Some(target) = target_len {
        let clamped_target = target.min(MAX_PADDED_CLIENT_HELLO);
        // record header (5) + handshake header (4) + ver (2) + random (32) +
        // sid_len (1) + ciphers_len (2) + ciphers + comp_len (1) + comp (1) +
        // ext_len (2) + extensions
        let base_len = 5 + 4 + 2 + 32 + 1 + 2 + ciphers.len() + 2 + 2 + extensions.len();
        if let Some(pad_len) = clamped_target.checked_sub(base_len + 4) {
            extensions.extend(EXT_PADDING.to_be_bytes());
            extensions.extend(u16be(pad_len));
            extensions.resize(extensions.len() + pad_len, 0);
        }
    }

    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend([0x03, 0x03]); // TLS 1.2
    for i in 1u8..=32u8 {
        body.push(i);
    }
    body.push(0); // session_id_len
    body.extend(u16be(ciphers.len()));
    body.extend(ciphers);
    body.push(1); // compression_methods_len
    body.push(0); // null compression
    body.extend(u16be(extensions.len()));
    body.extend(&extensions);

    let mut payload = Vec::with_capacity(9 + body.len());
    payload.push(TLS_RECORD_HANDSHAKE);
    payload.extend([0x03, 0x01]);
    payload.extend(u16be(body.len() + 4));
    payload.push(TLS_HANDSHAKE_CLIENT_HELLO);
    let hs_len = body.len();
    payload.push(u8::try_from((hs_len >> 16) & 0xFF).unwrap_or(0xFF));
    payload.push(u8::try_from((hs_len >> 8) & 0xFF).unwrap_or(0xFF));
    payload.push(u8::try_from(hs_len & 0xFF).unwrap_or(0xFF));
    payload.extend(body);
    payload
}

/// Build a valid TLS 1.2 `ClientHello` record payload for `sni`.
///
/// Advertises standard ECDHE cipher suites plus `supported_groups`,
/// `ec_point_formats`, and `signature_algorithms` so real servers (Cloudflare,
/// Discord, Google, etc.) reply with a genuine TLS `ServerHello` instead of
/// `handshake_failure` (alert 40). Used both by Auto-Tune probes and by
/// benign decoy fakes (with a harmless hostname, never the target SNI).
pub fn build_client_hello_payload(sni: &str) -> Vec<u8> {
    build_client_hello_payload_padded(sni, None)
}

/// Build a decoy UDP datagram (same headers, 16 zero payload bytes) with
/// optional TTL spoofing, for voice/STUN fake treatment.
pub fn build_udp_fake_packet(packet: &[u8], ttl: Option<u8>) -> Option<Vec<u8>> {
    let ip = parse_ip(packet)?;
    if ip.protocol != PROTO_UDP {
        return None;
    }
    let header_end = ip.header_len + 8;
    if ip.total_len < header_end {
        return None;
    }
    let mut fake = packet[..header_end].to_vec();
    fake.extend([0u8; 16]);
    if let Some(ttl) = ttl {
        fake[ip.ttl_offset] = ttl;
    }
    set_ip_total_len(&mut fake, &ip);
    let udp_offset = ip.header_len;
    let udp_len = u16::try_from(8 + 16).unwrap_or(u16::MAX);
    fake[udp_offset + 4..udp_offset + 6].copy_from_slice(&udp_len.to_be_bytes());
    fake[udp_offset + 6] = 0;
    fake[udp_offset + 7] = 0;
    let mut sum = pseudo_header_sum(&ip, 8 + 16);
    sum += sum_words(&fake[udp_offset..]);
    let mut cksum = fold_checksum(sum);
    if cksum == 0 {
        cksum = 0xFFFF; // zero UDP checksum means "no checksum" (forbidden on IPv6)
    }
    fake[udp_offset + 6..udp_offset + 8].copy_from_slice(&cksum.to_be_bytes());
    Some(fake)
}

/// TCP MD5-signature option block: kind 19, len 18, 16 signature bytes and
/// 2 NOP pad bytes (20 total). Bytes come from a small xorshift seeded by the
/// segment seq/ack (zapret uses random filler; core stays dependency-free).
fn md5sig_option(seq: u32, ack: u32) -> [u8; 20] {
    let mut state = seq ^ ack.rotate_left(17) ^ 0x9E37_79B9;
    let mut option = [0u8; 20];
    option[0] = 19;
    option[1] = 18;
    for byte in &mut option[2..18] {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = u8::try_from(state >> 24).unwrap_or_default();
    }
    option[18] = 1; // NOP
    option[19] = 1; // NOP
    option
}

/// Shift TCP Timestamp option (`kind 8`, `len 10`) `TSval` backward by
/// [`BADTS_SHIFT`] so strict stacks drop the decoy while DPI parsers accept it.
/// Safely no-ops when no Timestamp option is present.
fn apply_badts(fake: &mut [u8], tcp_offset: usize, tcp_header_len: usize) {
    let mut pos = tcp_offset + 20;
    let opt_end = (tcp_offset + tcp_header_len).min(fake.len());
    while pos < opt_end {
        let kind = fake[pos];
        if kind == 0 {
            break; // EOL
        }
        if kind == 1 {
            pos += 1; // NOP
            continue;
        }
        let Some(&len_byte) = fake.get(pos + 1) else {
            break;
        };
        let opt_len = usize::from(len_byte);
        if opt_len < 2 || pos + opt_len > opt_end {
            break;
        }
        if kind == 8 && opt_len == 10 {
            if let Some(ts_val) = be_u32(fake, pos + 2) {
                let shifted = ts_val.wrapping_sub(BADTS_SHIFT);
                fake[pos + 2..pos + 6].copy_from_slice(&shifted.to_be_bytes());
            }
            break;
        }
        pos += opt_len;
    }
}

/// Build a decoy TLS 1.2 `ClientHello` with randomized 32-byte `Random`
/// (bytes `11..43`) derived deterministically from `seed` (zero extra deps).
pub fn build_randomized_fake_payload(sni: &str, target_len: Option<usize>, seed: u32) -> Vec<u8> {
    let mut payload = build_client_hello_payload_padded(sni, target_len);
    if payload.len() >= 43 {
        let mut state = seed ^ 0xA5A5_5A5A;
        if state == 0 {
            state = 0x9E37_79B9;
        }
        for byte in &mut payload[11..43] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = u8::try_from(state >> 24).unwrap_or_default();
        }
    }
    payload
}

/// Benign decoy: real first-segment headers + a rotating harmless SNI from
/// [`BENIGN_FAKE_SNIS`] with fresh `Random` bytes (never the target SNI).
fn build_benign_fake(
    first_segment: &[u8],
    ip: &IpInfo,
    tcp: &TcpInfo,
    spec: ResolvedFake,
) -> Option<Vec<u8>> {
    let tcp_offset = ip.header_len;
    let payload_start = tcp_offset + tcp.header_len;
    let mut fake = first_segment[..payload_start].to_vec();
    let seq = be_u32(&fake, tcp_offset + 4)?;
    let ack = be_u32(&fake, tcp_offset + 8)?;
    let seed = seq ^ ack.rotate_left(13) ^ u32::from(tcp.src_port);
    let decoy_sni = pick_benign_fake_sni(seed);
    fake.extend(build_randomized_fake_payload(
        decoy_sni,
        spec.fake_padding,
        seed,
    ));
    let shifted = seq.wrapping_add(spec.seq_offset.cast_unsigned());
    fake[tcp_offset + 4..tcp_offset + 8].copy_from_slice(&shifted.to_be_bytes());
    if spec.badack {
        let bad_ack = ack.wrapping_sub(BADACK_SHIFT);
        fake[tcp_offset + 8..tcp_offset + 12].copy_from_slice(&bad_ack.to_be_bytes());
    }
    if spec.badts {
        apply_badts(&mut fake, tcp_offset, tcp.header_len);
    }
    if spec.md5sig && tcp.header_len + 20 <= 60 {
        // TCP MD5 option (kind 19, len 18) + 2 NOP pad = 20 bytes; grows the
        // header by 5 words. Skipped when options would overflow 60 bytes.
        let ack = be_u32(&fake, tcp_offset + 8)?;
        let option = md5sig_option(shifted, ack);
        let at = tcp_offset + tcp.header_len;
        fake.splice(at..at, option.iter().copied());
        let words = u8::try_from((tcp.header_len + 20) / 4).unwrap_or(15);
        fake[tcp_offset + 12] = (words << 4) | (fake[tcp_offset + 12] & 0x0F);
    }
    if let Some(ttl) = spec.ttl {
        fake[ip.ttl_offset] = ttl;
    }
    set_ip_total_len(&mut fake, ip);
    fix_checksums(&mut fake, ip);
    if spec.corrupt_checksum {
        let checksum_offset = tcp_offset + 16;
        let good = be_u16(&fake, checksum_offset)?;
        fake[checksum_offset..checksum_offset + 2].copy_from_slice(&(!good).to_be_bytes());
    }
    Some(fake)
}

/// Segment one TCP packet at every absolute boundary in `boundaries`
/// (payload offsets, sanitized inside). Each segment carries full headers,
/// cumulative seq (minus `seqovl` from the second segment on), PSH only on
/// the last. Optional benign decoy fakes precede the real segments;
/// `reverse_order` flips the real segment order.
fn split_tcp(
    packet: &[u8],
    ip: &IpInfo,
    tcp: &TcpInfo,
    boundaries: &[usize],
    profile: &DpiProfile,
    server_distance: Option<u8>,
) -> Option<Vec<OutPacket>> {
    let tcp_offset = ip.header_len;
    let payload_start = tcp_offset + tcp.header_len;
    let mut bounds: Vec<usize> = boundaries
        .iter()
        .copied()
        .filter(|&b| b > payload_start && b < ip.total_len)
        .collect();
    bounds.sort_unstable();
    bounds.dedup();
    if bounds.is_empty() {
        return None;
    }
    let orig_seq = be_u32(packet, tcp_offset + 4)?;
    let seqovl = profile.seqovl.unwrap_or(0);

    let mut starts: Vec<usize> = vec![payload_start];
    starts.extend(bounds.iter().copied());
    let mut segments: Vec<Vec<u8>> = Vec::new();
    let mut cumulative: u32 = 0;
    for (idx, &start) in starts.iter().enumerate() {
        let end = if idx + 1 < starts.len() {
            starts[idx + 1]
        } else {
            ip.total_len
        };
        // Lossless seqovl: repeat the preceding `overlap` real bytes at the
        // shifted sequence number so both RFC 793 and BSD reassembly policies
        // reconstruct the exact original byte stream in any arrival order.
        let overlap = if idx == 0 {
            0
        } else {
            seqovl.min(start - payload_start)
        };
        let mut seg = packet[..payload_start].to_vec();
        seg.extend(&packet[start - overlap..end]);
        let seq = orig_seq
            .wrapping_add(cumulative)
            .wrapping_sub(u32::try_from(overlap).unwrap_or(u32::MAX));
        seg[tcp_offset + 4..tcp_offset + 8].copy_from_slice(&seq.to_be_bytes());
        if idx + 1 < starts.len() {
            seg[tcp_offset + 13] &= !0x08; // PSH only on the final segment
        }
        if let Some(win) = profile.wsize {
            seg[tcp_offset + 14..tcp_offset + 16].copy_from_slice(&win.to_be_bytes());
        }
        set_ip_total_len(&mut seg, ip);
        fix_checksums(&mut seg, ip);
        cumulative = cumulative.wrapping_add(u32::try_from(end - start).unwrap_or(u32::MAX));
        segments.push(seg);
    }

    let mut fakes: Vec<OutPacket> = Vec::new();
    if let Some(spec) = resolve_fake(profile, server_distance) {
        if let Some(fake) = build_benign_fake(&segments[0], ip, tcp, spec) {
            let repeats = usize::from(profile.fake_repeats.max(1));
            for _ in 0..repeats {
                fakes.push(OutPacket {
                    bytes: fake.clone(),
                    skip_checksum_recalc: spec.corrupt_checksum,
                });
            }
        }
    }
    if profile.reverse_order {
        segments.reverse();
    }
    let mut real_out = segments.into_iter().map(|bytes| OutPacket {
        bytes,
        skip_checksum_recalc: false,
    });
    let mut out: Vec<OutPacket> = Vec::new();
    if profile.fake_in_middle && !fakes.is_empty() && real_out.len() >= 2 {
        if let Some(first) = real_out.next() {
            out.push(first);
        }
        out.extend(fakes);
        out.extend(real_out);
    } else {
        out.extend(fakes);
        out.extend(real_out);
    }
    Some(out)
}

fn set_ip_total_len(packet: &mut [u8], ip: &IpInfo) {
    if ip.version == 4 {
        let total = u16::try_from(packet.len()).unwrap_or(u16::MAX);
        packet[2..4].copy_from_slice(&total.to_be_bytes());
    } else {
        let payload_len = u16::try_from(packet.len() - 40).unwrap_or(u16::MAX);
        packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
    }
}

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

fn pseudo_header_sum(ip: &IpInfo, transport_len: usize) -> u32 {
    let mut sum = 0u32;
    match (ip.src, ip.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            sum += sum_words(&src.octets());
            sum += sum_words(&dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            sum += sum_words(&src.octets());
            sum += sum_words(&dst.octets());
        }
        _ => {}
    }
    sum += u32::from(ip.protocol);
    sum += u32::try_from(transport_len).unwrap_or(u32::MAX);
    sum
}

fn fix_checksums(packet: &mut [u8], ip: &IpInfo) {
    if ip.version == 4 {
        packet[10] = 0;
        packet[11] = 0;
        let header_sum = sum_words(&packet[..ip.header_len]);
        let cksum = fold_checksum(header_sum);
        packet[10..12].copy_from_slice(&cksum.to_be_bytes());
    }
    let tcp_offset = ip.header_len;
    let checksum_offset = tcp_offset + 16;
    packet[checksum_offset] = 0;
    packet[checksum_offset + 1] = 0;
    // Use the segment's actual length: split segments are shorter than the
    // original packet `ip` was parsed from.
    let transport_len = packet.len() - tcp_offset;
    let mut sum = pseudo_header_sum(ip, transport_len);
    sum += sum_words(&packet[tcp_offset..]);
    let cksum = fold_checksum(sum);
    packet[checksum_offset..checksum_offset + 2].copy_from_slice(&cksum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn test_profile() -> DpiProfile {
        DpiProfile::default()
    }

    fn client_hello_payload(sni: &str) -> Vec<u8> {
        build_client_hello_payload(sni)
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "test packet builder selects the IP version"
    )]
    fn tcp_packet_with_payload(payload: &[u8], ipv6: bool) -> Vec<u8> {
        let mut packet = Vec::new();
        if ipv6 {
            packet.push(0x60);
            packet.extend([0, 0, 0]);
            let payload_len = u16::try_from(20 + payload.len()).expect("fits");
            packet.extend(payload_len.to_be_bytes());
            packet.push(6);
            packet.push(64);
            packet.extend([0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            packet.extend([0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        } else {
            packet.push(0x45);
            packet.push(0);
            let total = u16::try_from(20 + 20 + payload.len()).expect("fits");
            packet.extend(total.to_be_bytes());
            packet.extend([0x12, 0x34]); // id
            packet.extend([0x40, 0]); // DF
            packet.push(64); // TTL
            packet.push(6); // TCP
            packet.extend([0, 0]); // checksum placeholder
            packet.extend(Ipv4Addr::new(192, 168, 1, 10).octets());
            packet.extend(Ipv4Addr::new(93, 184, 216, 34).octets());
        }
        // TCP header (20 bytes, no options).
        packet.extend(12345u16.to_be_bytes());
        packet.extend(443u16.to_be_bytes());
        packet.extend(1000u32.to_be_bytes()); // seq
        packet.extend(0u32.to_be_bytes()); // ack
        packet.push(0x50); // data offset 5
        packet.push(0x18); // PSH+ACK
        packet.extend(64240u16.to_be_bytes());
        packet.extend([0, 0]); // checksum placeholder
        packet.extend([0, 0]); // urg ptr
        packet.extend(payload);
        let ip = parse_ip(&packet).expect("test packet parses");
        fix_checksums(&mut packet, &ip);
        packet
    }

    fn udp_packet_with_payload(payload: &[u8], dst_port: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.push(0x45);
        packet.push(0);
        let total = u16::try_from(20 + 8 + payload.len()).expect("fits");
        packet.extend(total.to_be_bytes());
        packet.extend([0x22, 0x22]);
        packet.extend([0, 0]);
        packet.push(64);
        packet.push(17);
        packet.extend([0, 0]);
        packet.extend(Ipv4Addr::new(192, 168, 1, 10).octets());
        packet.extend(Ipv4Addr::new(8, 8, 8, 8).octets());
        packet.extend(54321u16.to_be_bytes());
        packet.extend(dst_port.to_be_bytes());
        packet.extend(
            u16::try_from(8 + payload.len())
                .expect("fits")
                .to_be_bytes(),
        );
        packet.extend([0, 0]);
        packet.extend(payload);
        packet
    }

    fn transport_checksum_valid(packet: &[u8]) -> bool {
        let ip = parse_ip(packet).expect("packet parses");
        let tcp_offset = ip.header_len;
        let transport_len = ip.total_len - tcp_offset;
        let mut sum = pseudo_header_sum(&ip, transport_len);
        sum += sum_words(&packet[tcp_offset..ip.total_len]);
        fold_and_compare(sum)
    }

    fn fold_and_compare(sum: u32) -> bool {
        let mut folded = sum;
        while folded >> 16 != 0 {
            folded = (folded & 0xFFFF) + (folded >> 16);
        }
        folded == 0xFFFF
    }

    fn payload_of(packet: &[u8]) -> &[u8] {
        let ip = parse_ip(packet).expect("packet parses");
        let tcp = parse_tcp(packet, &ip).expect("tcp parses");
        &packet[ip.header_len + tcp.header_len..ip.total_len]
    }

    #[test]
    fn sni_span_detected_in_client_hello() {
        let payload = client_hello_payload("discord.com");
        let (start, end) = find_sni_span(&payload).expect("sni present");
        assert_eq!(&payload[start..end], b"discord.com");
        // Non-ClientHello payloads yield nothing.
        assert!(find_sni_span(b"hello world this is not tls at all.....").is_none());
        assert!(find_sni_span(&[]).is_none());
    }

    #[test]
    fn split_produces_two_valid_segments_ipv4() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let action = process_packet(&packet, &test_profile());
        let PacketAction::Send(out) = action else {
            panic!("expected Send, got {action:?}");
        };
        assert_eq!(out.len(), 2);
        let first_segment = &out[0].bytes;
        let second_segment = &out[1].bytes;
        // Payloads reassemble to the original.
        let mut joined = payload_of(first_segment).to_vec();
        joined.extend(payload_of(second_segment));
        assert_eq!(joined, payload_of(&packet));
        // Split inside the hostname (default offset 2).
        let full_payload = payload_of(&packet);
        let (sni_start, sni_end) = find_sni_span(full_payload).expect("sni");
        assert_eq!(payload_of(first_segment).len(), sni_start + 2);
        assert_eq!(
            payload_of(second_segment).len(),
            full_payload.len() - (sni_start + 2)
        );
        assert!(sni_end > sni_start + 2);
        // Second segment seq advanced by first segment payload length.
        let second_ip = parse_ip(second_segment).expect("second segment parses");
        let second_seq = be_u32(second_segment, second_ip.header_len + 4).expect("seq");
        assert_eq!(
            second_seq,
            1000 + u32::try_from(payload_of(first_segment).len()).expect("fits")
        );
        // Lengths match actual sizes.
        let first_ip = parse_ip(first_segment).expect("first segment parses");
        assert_eq!(first_ip.total_len, first_segment.len());
        assert_eq!(second_ip.total_len, second_segment.len());
        // Checksums valid on both segments.
        assert!(transport_checksum_valid(first_segment));
        assert!(transport_checksum_valid(second_segment));
        // PSH cleared on first segment, kept on second (offset 13).
        assert_eq!(first_segment[first_ip.header_len + 13] & 0x08, 0);
        assert_ne!(second_segment[second_ip.header_len + 13] & 0x08, 0);
    }

    #[test]
    fn split_produces_two_valid_segments_ipv6() {
        let packet = tcp_packet_with_payload(&client_hello_payload("example.org"), true);
        let PacketAction::Send(out) = process_packet(&packet, &test_profile()) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 2);
        for seg in &out {
            assert!(transport_checksum_valid(&seg.bytes));
            let ip = parse_ip(&seg.bytes).expect("parses");
            assert_eq!(ip.version, 6);
            assert_eq!(ip.total_len, seg.bytes.len());
        }
        let mut joined = payload_of(&out[0].bytes).to_vec();
        joined.extend(payload_of(&out[1].bytes));
        assert_eq!(joined, payload_of(&packet));
    }

    #[test]
    fn reverse_order_sends_segment_two_first() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.reverse_order = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 2);
        // First emitted segment carries the tail of the hostname.
        let first_payload = payload_of(&out[0].bytes);
        assert!(first_payload.starts_with(b"scord.com"));
        let second_payload = payload_of(&out[1].bytes);
        assert!(second_payload.ends_with(b"di"));
    }

    #[test]
    fn fake_ttl_segment_precedes_real_segments() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.fake_ttl = Some(3);
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "fake + seg1 + seg2");
        assert_eq!(out[0].bytes[8], 3, "IPv4 TTL byte");
        assert!(!out[0].skip_checksum_recalc);
        assert!(transport_checksum_valid(&out[0].bytes));
    }

    #[test]
    fn wrong_checksum_fake_is_not_recalculated() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.wrong_checksum = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3);
        assert!(out[0].skip_checksum_recalc);
        assert!(
            !transport_checksum_valid(&out[0].bytes),
            "fake checksum must stay broken"
        );
        assert!(transport_checksum_valid(&out[1].bytes));
        assert!(transport_checksum_valid(&out[2].bytes));
    }

    #[test]
    fn quic_initial_drop_policies() {
        let mut payload = vec![0xC0u8];
        payload.resize(1200, 0xAB);
        let packet = udp_packet_with_payload(&payload, 443);

        let mut drop_initial = test_profile();
        drop_initial.quic_policy = QuicPolicy::DropInitial;
        assert_eq!(process_packet(&packet, &drop_initial), PacketAction::Drop);

        let mut block = test_profile();
        block.quic_policy = QuicPolicy::Block;
        assert_eq!(process_packet(&packet, &block), PacketAction::Drop);

        assert_eq!(
            process_packet(&packet, &test_profile()),
            PacketAction::Passthrough
        );

        // Short payload: not a QUIC Initial worth dropping.
        let short = udp_packet_with_payload(&payload[..100], 443);
        assert_eq!(
            process_packet(&short, &drop_initial),
            PacketAction::Passthrough
        );

        // Short-header packet (0x40) is not a long-header Initial.
        let mut short_hdr = payload.clone();
        short_hdr[0] = 0x40;
        let packet2 = udp_packet_with_payload(&short_hdr, 443);
        assert_eq!(
            process_packet(&packet2, &drop_initial),
            PacketAction::Passthrough
        );
    }

    #[test]
    fn http_host_split() {
        let mut profile = test_profile();
        profile.split_http_host = true;
        profile.split_sni = false;
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n".to_vec();
        // Build a TCP packet to port 80 by patching dst port after build.
        let mut packet = tcp_packet_with_payload(&request, false);
        let ip = parse_ip(&packet).expect("parses");
        packet[ip.header_len + 2..ip.header_len + 4].copy_from_slice(&80u16.to_be_bytes());
        fix_checksums(&mut packet, &ip);

        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send for HTTP split");
        };
        assert_eq!(out.len(), 2);
        let mut joined = payload_of(&out[0].bytes).to_vec();
        joined.extend(payload_of(&out[1].bytes));
        assert_eq!(joined, request);
        assert!(transport_checksum_valid(&out[0].bytes));
        assert!(transport_checksum_valid(&out[1].bytes));
    }

    #[test]
    fn malformed_and_truncated_packets_never_panic() {
        let valid = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let valid6 = tcp_packet_with_payload(&client_hello_payload("discord.com"), true);
        for packet in [&valid, &valid6] {
            for len in 0..packet.len() {
                let _ = process_packet(&packet[..len], &test_profile());
                let _ = extract_flow_key(&packet[..len]);
            }
        }
        for garbage in [
            vec![0xFF; 64],
            vec![0x45, 0x00, 0xFF, 0xFF],
            (0u8..200).collect::<Vec<_>>(),
        ] {
            assert_eq!(
                process_packet(&garbage, &test_profile()),
                PacketAction::Passthrough
            );
        }
    }

    #[test]
    fn flow_key_extraction_ipv4_ipv6() {
        let v4 = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let key = extract_flow_key(&v4).expect("key");
        assert_eq!(key.protocol, 6);
        assert_eq!(key.local_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(key.local_port, 12345);
        assert_eq!(key.remote_port, 443);

        let v6 = tcp_packet_with_payload(&client_hello_payload("discord.com"), true);
        let key6 = extract_flow_key(&v6).expect("key6");
        assert!(matches!(key6.local_ip, IpAddr::V6(_)));
        assert_eq!(key6.remote_port, 443);
    }

    #[test]
    fn split_disabled_passthrough() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.split_sni = false;
        assert_eq!(process_packet(&packet, &profile), PacketAction::Passthrough);
    }

    #[test]
    fn payload_offset_splits_at_payload_start() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.split_mode = Some(SplitMode::PayloadOffset(1));
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 2);
        assert_eq!(payload_of(&out[0].bytes).len(), 1);
        let mut joined = payload_of(&out[0].bytes).to_vec();
        joined.extend(payload_of(&out[1].bytes));
        assert_eq!(joined, payload_of(&packet));
    }

    #[test]
    fn client_hello_payload_is_valid_tls12() {
        let payload = client_hello_payload("discord.com");
        let (start, end) = find_sni_span(&payload).expect("sni present");
        assert_eq!(&payload[start..end], b"discord.com");
        // Record length matches body + handshake header.
        let rec_len = usize::from(be_u16(&payload, 3).expect("record len"));
        assert_eq!(rec_len + 5, payload.len());
        // Must include TLS 1.2 ECDHE cipher suite (0xC02B) and required extensions.
        assert!(payload.windows(2).any(|w| w == [0xC0, 0x2B]));
        assert!(payload.windows(2).any(|w| w == [0xC0, 0x2F]));
        // Extensions: supported_groups (0x000A), ec_point_formats (0x000B), signature_algorithms (0x000D).
        assert!(payload.windows(4).any(|w| w == [0x00, 0x0A, 0x00, 0x08]));
        assert!(payload.windows(4).any(|w| w == [0x00, 0x0B, 0x00, 0x02]));
        assert!(payload.windows(4).any(|w| w == [0x00, 0x0D, 0x00, 0x0E]));
    }

    #[test]
    fn multi_split_and_seqovl() {
        let original = client_hello_payload("discord.com");
        let packet = tcp_packet_with_payload(&original, false);
        let mut profile = test_profile();
        profile.split_mode = Some(SplitMode::MultiSplit(vec![5, 1, 40]));
        profile.seqovl = Some(1);
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 4, "3 boundaries -> 4 segments");
        let mut stream_fwd = vec![0u8; original.len()];
        let mut stream_rev = vec![0u8; original.len()];
        let expected_starts = [0usize, 1, 5, 40];
        for (idx, segment) in out.iter().enumerate() {
            let ip = parse_ip(&segment.bytes).expect("segment parses");
            let seq = be_u32(&segment.bytes, ip.header_len + 4).expect("seq");
            let overlap = usize::from(idx > 0);
            let want_seq = 1000u32 + u32::try_from(expected_starts[idx] - overlap).expect("fits");
            assert_eq!(seq, want_seq, "segment {idx} seq");
            let pay = payload_of(&segment.bytes);
            let rel = usize::try_from(seq - 1000).expect("non-negative");
            for (i, &b) in pay.iter().enumerate() {
                assert_eq!(
                    b,
                    original[rel + i],
                    "overlap byte at offset {} must match original",
                    rel + i
                );
                stream_fwd[rel + i] = b;
            }
            assert!(transport_checksum_valid(&segment.bytes));
        }
        // Reverse arrival order must also reconstruct the exact original bytes.
        for segment in out.iter().rev() {
            let ip = parse_ip(&segment.bytes).expect("segment parses");
            let seq = be_u32(&segment.bytes, ip.header_len + 4).expect("seq");
            let rel = usize::try_from(seq - 1000).expect("non-negative");
            let pay = payload_of(&segment.bytes);
            stream_rev[rel..rel + pay.len()].copy_from_slice(pay);
        }
        assert_eq!(stream_fwd, original);
        assert_eq!(stream_rev, original);
    }

    #[test]
    fn benign_fake_never_carries_target_sni() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.split_mode = Some(SplitMode::PayloadOffset(2));
        profile.fake_mode = Some(FakeMode::FixedTtl(4));
        profile.fake_repeats = 3;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 5, "3 fakes + 2 segments");
        for fake in &out[..3] {
            let payload = payload_of(&fake.bytes);
            let (start, end) = find_sni_span(payload).expect("fake has SNI");
            let sni = std::str::from_utf8(&payload[start..end]).expect("ascii sni");
            assert!(
                BENIGN_FAKE_SNIS.contains(&sni),
                "unexpected decoy sni: {sni}"
            );
            assert_ne!(sni, "discord.com");
            assert_eq!(fake.bytes[8], 4, "IPv4 TTL");
            assert!(transport_checksum_valid(&fake.bytes));
        }
    }

    #[test]
    fn wrong_seq_fake_shifts_sequence() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.fake_mode = Some(FakeMode::WrongSeq { offset: -10000 });
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "1 fake + 2 segments");
        let ip = parse_ip(&out[0].bytes).expect("fake parses");
        let fake_seq = be_u32(&out[0].bytes, ip.header_len + 4).expect("seq");
        assert_eq!(fake_seq, 1000u32.wrapping_sub(10000));
    }

    #[test]
    fn padded_benign_fake_hits_target_size_and_valid_tls12() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.fake_mode = Some(FakeMode::FixedTtl(3));
        profile.fake_padding = Some(517);
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3);
        let fake_payload = payload_of(&out[0].bytes);
        assert_eq!(fake_payload.len(), 517, "padded fake matches 517 B target");
        let rec_len = usize::from(be_u16(fake_payload, 3).expect("record len"));
        assert_eq!(rec_len + 5, fake_payload.len(), "TLS record length valid");
        let (start, end) = find_sni_span(fake_payload).expect("SNI present");
        let sni = std::str::from_utf8(&fake_payload[start..end]).expect("ascii sni");
        assert!(BENIGN_FAKE_SNIS.contains(&sni));
        assert_ne!(sni, "discord.com");
        assert!(transport_checksum_valid(&out[0].bytes));
        // Real segments stay unpadded.
        let real_len = payload_of(&out[1].bytes).len() + payload_of(&out[2].bytes).len();
        assert_eq!(real_len, payload_of(&packet).len());
    }

    #[test]
    fn badts_shifts_tcp_timestamp_option_and_noops_when_absent() {
        // Packet without TS option: badts enables fake and leaves 20-byte header intact.
        let plain = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.badts = true;
        let PacketAction::Send(out_plain) = process_packet(&plain, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out_plain.len(), 3);
        let ip_plain = parse_ip(&out_plain[0].bytes).expect("parses");
        let tcp_plain = parse_tcp(&out_plain[0].bytes, &ip_plain).expect("tcp");
        assert_eq!(tcp_plain.header_len, 20);
        assert!(transport_checksum_valid(&out_plain[0].bytes));

        // Build packet with NOP, NOP, TS (kind 8, len 10, TSval=1_000_000, TSecr=50).
        let payload = client_hello_payload("discord.com");
        let mut with_ts = Vec::new();
        with_ts.push(0x45);
        with_ts.push(0);
        let total = u16::try_from(20 + 32 + payload.len()).expect("fits");
        with_ts.extend(total.to_be_bytes());
        with_ts.extend([0x12, 0x34, 0x40, 0x00, 64, 6, 0, 0]);
        with_ts.extend(Ipv4Addr::new(192, 168, 1, 10).octets());
        with_ts.extend(Ipv4Addr::new(93, 184, 216, 34).octets());
        with_ts.extend(12345u16.to_be_bytes());
        with_ts.extend(443u16.to_be_bytes());
        with_ts.extend(1000u32.to_be_bytes());
        with_ts.extend(0u32.to_be_bytes());
        with_ts.push(0x80); // data offset 8 words (32 bytes)
        with_ts.push(0x18);
        with_ts.extend(64240u16.to_be_bytes());
        with_ts.extend([0, 0, 0, 0]);
        with_ts.extend([1, 1, 8, 10]); // NOP, NOP, TS kind 8 len 10
        with_ts.extend(1_000_000u32.to_be_bytes()); // TSval
        with_ts.extend(50u32.to_be_bytes()); // TSecr
        with_ts.extend(&payload);
        let ip = parse_ip(&with_ts).expect("parses");
        fix_checksums(&mut with_ts, &ip);

        let PacketAction::Send(out_ts) = process_packet(&with_ts, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out_ts.len(), 3);
        let fake_ts = be_u32(&out_ts[0].bytes, 20 + 20 + 4).expect("fake TSval");
        assert_eq!(fake_ts, 400_000, "TSval shifted back by 600_000");
        assert!(transport_checksum_valid(&out_ts[0].bytes));
        // Real segments preserve the original TSval.
        let real_ts = be_u32(&out_ts[1].bytes, 20 + 20 + 4).expect("real TSval");
        assert_eq!(real_ts, 1_000_000);
    }

    #[test]
    fn fake_in_middle_places_decoy_between_segments() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.split_mode = Some(SplitMode::PayloadOffset(2));
        profile.fake_mode = Some(FakeMode::FixedTtl(3));
        profile.fake_in_middle = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "seg1 + fake + seg2");
        assert_eq!(payload_of(&out[0].bytes).len(), 2, "first real segment");
        let fake_payload = payload_of(&out[1].bytes);
        let (s, e) = find_sni_span(fake_payload).expect("middle packet is decoy");
        let sni = std::str::from_utf8(&fake_payload[s..e]).expect("ascii sni");
        assert!(BENIGN_FAKE_SNIS.contains(&sni));
        assert_ne!(sni, "discord.com");
        assert_eq!(
            payload_of(&out[2].bytes).len(),
            payload_of(&packet).len() - 2
        );
    }

    #[test]
    fn fake_in_middle_with_reverse_order_fakeddisorder() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.split_mode = Some(SplitMode::PayloadOffset(2));
        profile.reverse_order = true;
        profile.fake_mode = Some(FakeMode::FixedTtl(4));
        profile.fake_in_middle = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "seg2 + fake + seg1");
        assert_eq!(
            payload_of(&out[0].bytes).len(),
            payload_of(&packet).len() - 2,
            "second segment emitted first"
        );
        let (s, e) = find_sni_span(payload_of(&out[1].bytes)).expect("middle packet is decoy");
        let sni = std::str::from_utf8(&payload_of(&out[1].bytes)[s..e]).expect("ascii sni");
        assert!(BENIGN_FAKE_SNIS.contains(&sni));
        assert_ne!(sni, "discord.com");
        assert_eq!(payload_of(&out[2].bytes).len(), 2, "first segment last");
    }

    #[test]
    fn md5sig_fake_carries_tcp_md5_option() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.split_mode = Some(SplitMode::PayloadOffset(2));
        profile.fake_mode = Some(FakeMode::FixedTtl(3));
        profile.md5sig = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "1 fake + 2 segments");
        let fake = &out[0].bytes;
        let ip = parse_ip(fake).expect("fake parses");
        let tcp = parse_tcp(fake, &ip).expect("fake tcp parses");
        assert_eq!(tcp.header_len, 40, "20 base + 20 MD5 option block");
        assert_eq!(fake[ip.header_len + 12] >> 4, 10, "data offset +5 words");
        let opt = ip.header_len + 20;
        assert_eq!(fake[opt], 19, "TCP option kind 19 (MD5)");
        assert_eq!(fake[opt + 1], 18, "MD5 option length");
        assert_eq!(
            &fake[opt + 18..opt + 20],
            &[1, 1],
            "NOP padding to 4-byte alignment"
        );
        assert_eq!(fake[ip.ttl_offset], 3, "fixed fake TTL applies too");
        assert!(transport_checksum_valid(fake));
        assert!(!out[0].skip_checksum_recalc);
        // Real segments keep the original 20-byte header.
        for seg in &out[1..] {
            let sip = parse_ip(&seg.bytes).expect("segment parses");
            let stcp = parse_tcp(&seg.bytes, &sip).expect("segment tcp parses");
            assert_eq!(stcp.header_len, 20);
        }
    }

    #[test]
    fn md5sig_alone_enables_fake_with_original_ttl() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.md5sig = true; // no fake_ttl / fake_mode: md5sig alone must enable the fake
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "1 fake + 2 segments");
        let fake = &out[0].bytes;
        let ip = parse_ip(fake).expect("fake parses");
        let tcp = parse_tcp(fake, &ip).expect("fake tcp parses");
        assert_eq!(tcp.header_len, 40);
        assert_eq!(fake[ip.ttl_offset], 64, "original TTL preserved");
        assert!(transport_checksum_valid(fake));
    }

    #[test]
    fn summarize_reports_window_checksum_options_and_sni() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let sum = summarize_packet(&packet).expect("summarizes");
        assert_eq!(sum.tcp_window, 64240);
        assert_eq!(sum.tcp_options_len, 0);
        assert_ne!(sum.tcp_checksum, 0, "builder fixed checksums");
        assert_eq!(sum.sni.as_deref(), Some("discord.com"));
        assert_eq!(sum.first_bytes_hex.len(), 48, "24 head bytes as hex");
    }

    #[test]
    fn summarize_md5sig_fake_reports_option_block_and_benign_sni() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.fake_mode = Some(FakeMode::FixedTtl(3));
        profile.md5sig = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        let sum = summarize_packet(&out[0].bytes).expect("fake summarizes");
        assert_eq!(sum.tcp_options_len, 20, "MD5 option block");
        let sni = sum.sni.as_deref().expect("benign sni");
        assert!(BENIGN_FAKE_SNIS.contains(&sni));
        assert_ne!(sni, "discord.com");
        assert_eq!(sum.ttl, 3);
    }

    #[test]
    fn tlsrec_splits_client_hello_into_two_valid_tls_records() {
        // Pure helper contract: splits one ClientHello record into two valid
        // TLS records whose reassembled body equals the original (kept pure
        // until stateful seq/ack rewriting is added in full-flow mode).
        let orig = client_hello_payload("discord.com");
        let rec = split_tls_record(&orig, 60).expect("split_tls_record succeeds");
        assert_eq!(
            rec.len(),
            orig.len() + 5,
            "adds one 5-byte TLS record header"
        );
        assert_eq!(rec[0], TLS_RECORD_HANDSHAKE);
        let len1 = usize::from(be_u16(&rec, 3).expect("len1"));
        let r2 = 5 + len1;
        assert_eq!(rec[r2], TLS_RECORD_HANDSHAKE);
        let len2 = usize::from(be_u16(&rec, r2 + 3).expect("len2"));
        assert_eq!(r2 + 5 + len2, rec.len());
        let mut body = rec[5..r2].to_vec();
        body.extend(&rec[r2 + 5..]);
        assert_eq!(body, orig[5..], "reassembled TLS body matches original");
        // Stateless process_packet must NOT alter total TCP payload length (no seq desync).
        let packet = tcp_packet_with_payload(&orig, false);
        let mut profile = test_profile();
        profile.tlsrec = true;
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        let total_out: usize = out.iter().map(|p| payload_of(&p.bytes).len()).sum();
        assert_eq!(total_out, orig.len(), "TCP stream length stays exact");
        // Truncated/short payloads safely return None without panicking.
        assert!(split_tls_record(&orig[..6], 1).is_none());
    }

    #[test]
    fn badack_and_wsize_modify_expected_header_fields() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.badack = true;
        profile.wsize = Some(4096);
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        assert_eq!(out.len(), 3, "1 fake + 2 segments");
        let fake_ip = parse_ip(&out[0].bytes).expect("fake parses");
        let fake_ack = be_u32(&out[0].bytes, fake_ip.header_len + 8).expect("ack");
        assert_eq!(fake_ack, 0u32.wrapping_sub(BADACK_SHIFT));
        assert!(transport_checksum_valid(&out[0].bytes));
        for seg in &out[1..] {
            let ip = parse_ip(&seg.bytes).expect("seg parses");
            let win = be_u16(&seg.bytes, ip.header_len + 14).expect("win");
            assert_eq!(win, 4096);
            assert!(transport_checksum_valid(&seg.bytes));
        }
    }

    #[test]
    fn hostcase_rewrites_http_host_header_preserving_length() {
        let mut profile = test_profile();
        profile.split_http_host = true;
        profile.hostcase = true;
        profile.split_sni = false;
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\nhost: body".to_vec();
        let mut packet = tcp_packet_with_payload(&request, false);
        let ip = parse_ip(&packet).expect("parses");
        packet[ip.header_len + 2..ip.header_len + 4].copy_from_slice(&80u16.to_be_bytes());
        fix_checksums(&mut packet, &ip);
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("expected Send");
        };
        let mut joined = payload_of(&out[0].bytes).to_vec();
        joined.extend(payload_of(&out[1].bytes));
        assert_eq!(
            joined,
            b"GET / HTTP/1.1\r\nhOsT: example.com\r\n\r\nhost: body"
        );
        assert!(transport_checksum_valid(&out[0].bytes));
        assert!(transport_checksum_valid(&out[1].bytes));
    }

    #[test]
    fn max_payload_gates_non_client_hello_transforms() {
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n".to_vec();
        let mut packet = tcp_packet_with_payload(&request, false);
        let ip = parse_ip(&packet).expect("parses");
        packet[ip.header_len + 2..ip.header_len + 4].copy_from_slice(&80u16.to_be_bytes());
        fix_checksums(&mut packet, &ip);
        let mut profile = test_profile();
        profile.split_http_host = true;
        profile.split_sni = false;
        profile.max_payload = Some(10);
        assert_eq!(process_packet(&packet, &profile), PacketAction::Passthrough);
        profile.max_payload = None;
        assert!(matches!(
            process_packet(&packet, &profile),
            PacketAction::Send(_)
        ));
    }

    #[test]
    fn large_pq_client_hello_is_still_split_with_max_payload_1200() {
        // Simulate a 1460 B Chromium/Electron post-quantum ClientHello.
        let pq_hello = build_client_hello_payload_padded("discord.com", Some(1460));
        let packet = tcp_packet_with_payload(&pq_hello, false);
        let mut profile = test_profile();
        profile.max_payload = Some(1200);
        profile.split_mode = Some(SplitMode::PayloadOffset(2));
        profile.reverse_order = true;
        profile.seqovl = Some(1);
        let PacketAction::Send(out) = process_packet(&packet, &profile) else {
            panic!("large ClientHello must not be skipped by legacy max_payload = 1200");
        };
        assert_eq!(out.len(), 2);
        assert!(transport_checksum_valid(&out[0].bytes));
        assert!(transport_checksum_valid(&out[1].bytes));
    }

    #[test]
    fn auto_ttl_math() {
        assert_eq!(server_distance(40), 24); // 64 - 40
        assert_eq!(server_distance(119), 9); // 128 - 119
        assert_eq!(server_distance(250), 5); // 255 - 250
        assert_eq!(auto_ttl_for_distance(Some(24), 1, 3, 15), 15); // clamped to max
        assert_eq!(auto_ttl_for_distance(Some(6), 1, 3, 15), 5);
        assert_eq!(auto_ttl_for_distance(Some(3), 1, 3, 15), 3); // clamped to min
        assert_eq!(auto_ttl_for_distance(None, 1, 3, 15), 15);
    }

    #[test]
    fn auto_ttl_fake_uses_observed_distance() {
        let packet = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        let mut profile = test_profile();
        profile.fake_mode = Some(FakeMode::AutoTtl {
            delta: 1,
            min_ttl: 3,
            max_ttl: 15,
        });
        let PacketAction::Send(out) = process_packet_with_distance(&packet, &profile, Some(6))
        else {
            panic!("expected Send");
        };
        assert_eq!(out[0].bytes[8], 5, "distance 6 - delta 1 = TTL 5");
    }

    #[test]
    fn udp_fake_packet_shape() {
        let payload = vec![0xAAu8; 32];
        let packet = udp_packet_with_payload(&payload, 50000);
        let fake = build_udp_fake_packet(&packet, Some(4)).expect("fake builds");
        let ip = parse_ip(&fake).expect("fake parses");
        assert_eq!(ip.protocol, 17);
        assert_eq!(fake[ip.ttl_offset], 4);
        assert_eq!(fake.len(), ip.header_len + 8 + 16);
        let (src_port, dst_port) = parse_udp_ports(&fake, &ip).expect("udp ports");
        assert_eq!((src_port, dst_port), (54321, 50000));
        // Non-UDP is rejected.
        let tcp = tcp_packet_with_payload(&client_hello_payload("discord.com"), false);
        assert!(build_udp_fake_packet(&tcp, Some(4)).is_none());
        // udp_fake_ttl resolution.
        let profile = test_profile();
        assert_eq!(udp_fake_ttl(&profile, Some(10)), None);
    }
}
