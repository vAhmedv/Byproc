//! Linux `nftables` + `NFQUEUE` + raw socket packet engine.
//!
//! Architecture mirrors Windows `windivert.rs`:
//! - Only handshake-shaped packets (TLS `ClientHello`, HTTP port 80, QUIC
//!   Initial UDP/443, inbound `SYN-ACK`, and optional narrow UDP voice ports)
//!   enter the user-space queue. Unlisted applications and games stay on the
//!   kernel fast path with zero extra latency.
//! - Modified/split/fake packets are injected via raw sockets tagged with
//!   `SO_MARK = BYPROC_FW_MARK` so `nftables` immediately skips re-queueing.
//! - Fail-safe RAII: [`NftTableGuard`] deletes `table inet byproc` on `Drop`,
//!   restoring the kernel packet path cleanly even on unwind or stop.

use crate::flow::{CaptureOpenOpts, FlowEntry, FlowTable};
use crate::linux_dns::LocalDnsProxy;
use crate::tracker::ProcessTracker;
use byproc_core::dpi::{
    build_udp_fake_packet, extract_flow_key, process_packet_with_distance, tcp_syn_ack_ttl,
    udp_fake_ttl, udp_payload, FlowKey, PacketAction,
};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tracing::{debug, info, warn};

/// Dedicated `nftables` table name owned exclusively by Byproc.
pub const NFT_TABLE_NAME: &str = "byproc";
/// Dedicated NFQUEUE number (bypass queue).
pub const DEFAULT_QUEUE_NUM: u16 = 200;
/// `SO_MARK` bit placed on Byproc-injected raw packets to prevent loops.
pub const BYPROC_FW_MARK: u32 = 0x4000_0000;

// Netfilter netlink constants (from linux/netfilter/nfnetlink*.h).
const NETLINK_NETFILTER: libc::c_int = 12;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_CFG_CMD_PF_BIND: u8 = 3;
const NFQNL_CFG_CMD_PF_UNBIND: u8 = 4;
const NFQNL_CFG_PARAMS: u16 = 2;
const NFQNL_CFG_CMD: u16 = 1;
const NFQNL_COPY_PACKET: u8 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const AF_INET_U16: u16 = 2;
const AF_INET6_U16: u16 = 10;
const NFQUEUE_RCVBUF_BYTES: libc::c_int = 4 * 1024 * 1024;
const BYPASS_V4_CIDRS: &str =
    "127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16";
const BYPASS_V6_CIDRS: &str = "::1, fc00::/7, fe80::/10";

/// Whether `nftables` should also queue narrow voice/STUN UDP ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpQueueMode {
    Disabled,
    Enabled,
}

/// Optional localhost DNS redirect configuration inside `table inet byproc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRedirect {
    Disabled,
    LocalPort { port: u16, ipv6: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

/// Build the atomic `nft -f -` script creating `table inet byproc`.
///
/// Mirrors `zapret`/`nfqws` best practices:
/// - Skips Byproc-injected packets (`SO_MARK = BYPROC_FW_MARK`) to prevent loops.
/// - Returns early for loopback and private/link-local IPv4/IPv6 ranges.
/// - Uses `ct original packets 1-6` instead of fixed TCP header byte offsets
///   so Linux TCP timestamps (32-byte headers) and other TCP options never
///   cause `ClientHello` misses, while keeping established streams in the kernel.
/// - Restricts `input` SYN-ACK observation to `tcp sport { 80, 443 }` so SSH,
///   games, and local services stay completely untouched.
/// - When `AutoDoh`/`ForceDoh` is active, temporarily redirects non-loopback
///   UDP/53 to the ephemeral localhost `DoH` proxy (removed atomically on `Drop`).
pub fn build_nftables_rules(
    queue_num: u16,
    udp_mode: UdpQueueMode,
    dns_redirect: DnsRedirect,
) -> String {
    let mut out = format!(
        "table inet {NFT_TABLE_NAME} {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority mangle; policy accept;\n\
         \t\tmeta mark & 0x{BYPROC_FW_MARK:08x} != 0 return\n\
         \t\tip daddr {{ {BYPASS_V4_CIDRS} }} return\n\
         \t\tip6 daddr {{ {BYPASS_V6_CIDRS} }} return\n\
         \t\ttcp dport {{ 80, 443 }} tcp flags & (syn | rst | fin) == 0 ct original packets 1-6 queue num {queue_num} bypass\n"
    );
    match udp_mode {
        UdpQueueMode::Disabled => {
            let _ = writeln!(
                out,
                "\t\tudp dport 443 meta length >= 1200 ct original packets 1-6 queue num {queue_num} bypass"
            );
        }
        UdpQueueMode::Enabled => {
            let _ = writeln!(
                out,
                "\t\tudp dport {{ 443, 50000-50100 }} meta length >= 16 ct original packets 1-6 queue num {queue_num} bypass"
            );
        }
    }
    let _ = write!(
        out,
        "\t}}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority mangle; policy accept;\n\
         \t\tip saddr {{ {BYPASS_V4_CIDRS} }} return\n\
         \t\tip6 saddr {{ {BYPASS_V6_CIDRS} }} return\n\
         \t\ttcp sport {{ 80, 443 }} tcp flags & (syn | ack) == (syn | ack) queue num {queue_num} bypass\n\
         \t}}\n"
    );
    if let DnsRedirect::LocalPort { port, ipv6 } = dns_redirect {
        let _ = write!(
            out,
            "\tchain dns_nat {{\n\
             \t\ttype nat hook output priority dstnat; policy accept;\n\
             \t\tmeta mark & 0x{BYPROC_FW_MARK:08x} != 0 return\n\
             \t\tip daddr 127.0.0.0/8 return\n\
             \t\tip6 daddr ::1 return\n\
             \t\tip protocol udp udp dport 53 redirect to :{port}\n"
        );
        if ipv6 {
            let _ = writeln!(out, "\t\tip6 nexthdr udp udp dport 53 redirect to :{port}");
        }
        let _ = writeln!(out, "\t}}");
    }
    let _ = writeln!(out, "}}");
    out
}

/// Locate the `nft` executable reliably across Debian/Ubuntu (`/usr/sbin/nft`),
/// Arch/Manjaro (`/usr/bin/nft`), and minimal `PATH` environments.
pub fn find_nft_bin() -> PathBuf {
    for candidate in ["/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft"] {
        if Path::new(candidate).is_file() {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("nft")
}

/// Remove `table inet byproc` if present. Safe and idempotent.
pub fn delete_nft_table() {
    let _ = Command::new(find_nft_bin())
        .args(["delete", "table", "inet", NFT_TABLE_NAME])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// RAII guard ensuring `table inet byproc` is deleted on drop/unwind.
#[derive(Debug)]
struct NftTableGuard {
    active: bool,
}

impl NftTableGuard {
    fn install(
        queue_num: u16,
        udp_mode: UdpQueueMode,
        dns_redirect: DnsRedirect,
    ) -> Result<Self, String> {
        delete_nft_table();
        let script = build_nftables_rules(queue_num, udp_mode, dns_redirect);
        let nft_bin = find_nft_bin();
        let mut child = Command::new(&nft_bin)
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!(
                    "failed to spawn `{}` (install nftables): {e}",
                    nft_bin.display()
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("failed to write nftables script: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for nft: {e}"))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("nftables setup failed: {}", err.trim()));
        }
        Ok(Self { active: true })
    }
}

impl Drop for NftTableGuard {
    fn drop(&mut self) {
        if self.active {
            delete_nft_table();
            self.active = false;
        }
    }
}

/// Owned POSIX file descriptor closed unconditionally in `Drop`.
#[derive(Debug)]
struct FdGuard(libc::c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: fd owned exclusively by this guard.
            unsafe {
                libc::close(self.0);
            }
            self.0 = -1;
        }
    }
}

#[derive(Debug, Default)]
struct RuleCounters {
    modified: AtomicU64,
    quic_dropped: AtomicU64,
    udp_fakes: AtomicU64,
    send_failures: AtomicU64,
}

#[derive(Debug, Default)]
struct SharedState {
    table: Arc<FlowTable>,
    counters: Mutex<HashMap<String, Arc<RuleCounters>>>,
    unmatched_passthrough: AtomicU64,
    stop: Arc<AtomicBool>,
}

impl SharedState {
    fn counter(&self, rule_id: &str) -> Arc<RuleCounters> {
        let mut map = match self.counters.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        Arc::clone(
            map.entry(rule_id.to_string())
                .or_insert_with(|| Arc::new(RuleCounters::default())),
        )
    }

    fn counters_snapshot(&self) -> HashMap<String, (u64, u64, u64, u64)> {
        let map = match self.counters.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.iter()
            .map(|(k, c)| {
                (
                    k.clone(),
                    (
                        c.modified.load(Ordering::Relaxed),
                        c.quic_dropped.load(Ordering::Relaxed),
                        c.udp_fakes.load(Ordering::Relaxed),
                        c.send_failures.load(Ordering::Relaxed),
                    ),
                )
            })
            .collect()
    }
}

/// Live Linux `NFQUEUE` + `nftables` capture handle.
pub struct NfqueueCapture {
    _nft: NftTableGuard,
    _dns_proxy: Option<LocalDnsProxy>,
    shared: Arc<SharedState>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for NfqueueCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfqueueCapture")
            .field("active", &self.worker.is_some())
            .finish_non_exhaustive()
    }
}

impl NfqueueCapture {
    pub fn open(tracker: Arc<dyn ProcessTracker>, opts: &CaptureOpenOpts) -> Result<Self, String> {
        let nf_fd = open_nfqueue_socket(DEFAULT_QUEUE_NUM)?;
        let raw_v4 = open_raw_socket(IpFamily::V4)?;
        let raw_v6 = open_raw_socket(IpFamily::V6).ok();
        let udp_mode = if opts.udp_fake_active {
            UdpQueueMode::Enabled
        } else {
            UdpQueueMode::Disabled
        };
        let (dns_proxy, dns_redirect) = if opts.dns_active {
            match opts.dns_resolver.as_ref() {
                Some(resolver) => {
                    let proxy = LocalDnsProxy::start(
                        Arc::clone(resolver),
                        BYPROC_FW_MARK,
                        opts.diag.clone(),
                    )?;
                    let redirect = DnsRedirect::LocalPort {
                        port: proxy.port(),
                        ipv6: proxy.ipv6_enabled(),
                    };
                    (Some(proxy), redirect)
                }
                None => (None, DnsRedirect::Disabled),
            }
        } else {
            (None, DnsRedirect::Disabled)
        };
        let nft = NftTableGuard::install(DEFAULT_QUEUE_NUM, udp_mode, dns_redirect)?;

        let shared = Arc::new(SharedState::default());
        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("byproc-nfqueue".to_string())
            .spawn(move || {
                nfqueue_loop(nf_fd, raw_v4, raw_v6, tracker, worker_shared);
            })
            .map_err(|e| format!("failed to spawn nfqueue thread: {e}"))?;

        info!(
            queue = DEFAULT_QUEUE_NUM,
            table = NFT_TABLE_NAME,
            dns_redirect = dns_proxy.is_some(),
            "Linux nftables+NFQUEUE capture active"
        );
        Ok(Self {
            _nft: nft,
            _dns_proxy: dns_proxy,
            shared,
            worker: Some(worker),
        })
    }

    pub fn flow_table(&self) -> Arc<FlowTable> {
        Arc::clone(&self.shared.table)
    }

    pub fn unmatched_passthrough(&self) -> u64 {
        self.shared.unmatched_passthrough.load(Ordering::Relaxed)
    }

    pub fn active_flows_by_rule(&self) -> HashMap<String, usize> {
        self.shared.table.count_by_rule()
    }

    pub fn rule_counters(&self) -> HashMap<String, (u64, u64, u64, u64)> {
        self.shared.counters_snapshot()
    }

    fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // `_nft` Drop removes `table inet byproc` cleanly right after thread exit.
    }
}

impl Drop for NfqueueCapture {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn open_nfqueue_socket(queue_num: u16) -> Result<FdGuard, String> {
    // SAFETY: standard AF_NETLINK NETLINK_NETFILTER datagram socket.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
    if raw < 0 {
        return Err(format!(
            "socket(NETLINK_NETFILTER) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let fd = FdGuard(raw);
    // Larger receive buffer reduces netlink ENOBUFS drops under handshake bursts.
    let rcvbuf = NFQUEUE_RCVBUF_BYTES;
    // SAFETY: fd is live; rcvbuf outlives setsockopt.
    let rcv_rc = unsafe {
        libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const rcvbuf).cast(),
            u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
        )
    };
    if rcv_rc < 0 {
        debug!(
            error = %io::Error::last_os_error(),
            "SO_RCVBUF resize on NFQUEUE socket failed; using kernel default"
        );
    }
    // Short recv timeout so shutdown joins promptly without stalling.
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 200_000,
    };
    // SAFETY: fd is live; tv outlives setsockopt.
    unsafe {
        libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            u32::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16),
        );
    }
    // Bind netlink socket to auto-assigned port ID.
    // SAFETY: sockaddr_nl is POD; zeroed is valid.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    // SAFETY: addr is initialized and live for bind().
    let bound = unsafe {
        libc::bind(
            fd.0,
            (&raw const addr).cast(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12),
        )
    };
    if bound < 0 {
        return Err(format!(
            "netlink bind failed: {}",
            io::Error::last_os_error()
        ));
    }
    for pf in [AF_INET_U16, AF_INET6_U16] {
        send_nl_checked(fd.0, &build_cfg_cmd(1, 0, NFQNL_CFG_CMD_PF_UNBIND, pf))?;
        send_nl_checked(fd.0, &build_cfg_cmd(2, 0, NFQNL_CFG_CMD_PF_BIND, pf))?;
    }
    send_nl_checked(fd.0, &build_cfg_cmd(3, queue_num, NFQNL_CFG_CMD_BIND, 0))?;
    send_nl_checked(
        fd.0,
        &build_cfg_params(4, queue_num, 0xFFFF, NFQNL_COPY_PACKET),
    )?;
    Ok(fd)
}

fn open_raw_socket(family: IpFamily) -> Result<FdGuard, String> {
    let domain = match family {
        IpFamily::V6 => libc::AF_INET6,
        IpFamily::V4 => libc::AF_INET,
    };
    // SAFETY: raw IP socket for injecting split/fake packets (requires CAP_NET_RAW).
    let raw = unsafe { libc::socket(domain, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if raw < 0 {
        return Err(format!("raw socket failed: {}", io::Error::last_os_error()));
    }
    let fd = FdGuard(raw);
    let mark = BYPROC_FW_MARK;
    // SAFETY: fd is live; mark prevents nftables from re-queueing injected packets.
    let rc = unsafe {
        libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const mark).cast(),
            u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
        )
    };
    if rc < 0 {
        return Err(format!(
            "setsockopt(SO_MARK) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let one: libc::c_int = 1;
    let (level, opt) = match family {
        IpFamily::V6 => (libc::IPPROTO_IPV6, libc::IPV6_HDRINCL),
        IpFamily::V4 => (libc::IPPROTO_IP, libc::IP_HDRINCL),
    };
    // SAFETY: fd is live; we supply complete IP+TCP/UDP headers.
    let _ = unsafe {
        libc::setsockopt(
            fd.0,
            level,
            opt,
            (&raw const one).cast(),
            u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
        )
    };
    Ok(fd)
}

fn send_nl_raw(fd: libc::c_int, msg: &[u8]) -> Result<(), String> {
    // SAFETY: fd is live netlink socket; msg buffer stays valid for send().
    let sent = unsafe { libc::send(fd, msg.as_ptr().cast(), msg.len(), 0) };
    if sent < 0 {
        Err(format!(
            "netlink send failed: {}",
            io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

/// Send a netlink config message with `NLM_F_ACK` and verify `NLMSG_ERROR == 0`.
fn send_nl_checked(fd: libc::c_int, msg: &[u8]) -> Result<(), String> {
    send_nl_raw(fd, msg)?;
    let mut ack = [0u8; 256];
    // SAFETY: fd is live netlink socket with SO_RCVTIMEO; ack buffer is writable.
    let n = unsafe { libc::recv(fd, ack.as_mut_ptr().cast(), ack.len(), 0) };
    if n < 0 {
        return Err(format!(
            "netlink ack recv failed: {}",
            io::Error::last_os_error()
        ));
    }
    let len = usize::try_from(n).unwrap_or(0);
    if len >= 20 {
        let nlmsg_type = u16::from_ne_bytes([ack[4], ack[5]]);
        if nlmsg_type == 2 {
            let errno = i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]);
            if errno != 0 {
                let os_err = i32::try_from(errno.unsigned_abs()).unwrap_or(libc::EINVAL);
                return Err(format!(
                    "NFQUEUE netlink config rejected (errno={errno}): {}",
                    io::Error::from_raw_os_error(os_err)
                ));
            }
        }
    }
    Ok(())
}

fn send_raw_ip(raw_v4: &FdGuard, raw_v6: Option<&FdGuard>, packet: &[u8]) -> bool {
    let Some(first) = packet.first() else {
        return false;
    };
    let version = first >> 4;
    if version == 4 && packet.len() >= 20 {
        // SAFETY: sockaddr_in is POD; zeroed is valid.
        let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        dst.sin_family = u16::try_from(libc::AF_INET).unwrap_or(2);
        dst.sin_addr.s_addr = u32::from_ne_bytes([packet[16], packet[17], packet[18], packet[19]]);
        // SAFETY: raw_v4 is open IP_HDRINCL socket; dst and packet are valid.
        let sent = unsafe {
            libc::sendto(
                raw_v4.0,
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&raw const dst).cast(),
                u32::try_from(std::mem::size_of::<libc::sockaddr_in>()).unwrap_or(16),
            )
        };
        sent >= 0
    } else if version == 6 && packet.len() >= 40 {
        let Some(v6_fd) = raw_v6 else {
            return false;
        };
        // SAFETY: sockaddr_in6 is POD; zeroed is valid.
        let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        dst.sin6_family = u16::try_from(libc::AF_INET6).unwrap_or(10);
        dst.sin6_addr.s6_addr.copy_from_slice(&packet[24..40]);
        // SAFETY: v6_fd is open IPV6_HDRINCL socket; dst and packet are valid.
        let sent = unsafe {
            libc::sendto(
                v6_fd.0,
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&raw const dst).cast(),
                u32::try_from(std::mem::size_of::<libc::sockaddr_in6>()).unwrap_or(28),
            )
        };
        sent >= 0
    } else {
        false
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "worker thread owns socket guards, tracker and shared state"
)]
fn nfqueue_loop(
    nf_fd: FdGuard,
    raw_v4: FdGuard,
    raw_v6: Option<FdGuard>,
    tracker: Arc<dyn ProcessTracker>,
    shared: Arc<SharedState>,
) {
    let mut buf = vec![0u8; 65_536];
    let mut seq: u32 = 10;
    let mut enobufs_warned = false;
    while !shared.stop.load(Ordering::Relaxed) {
        // SAFETY: nf_fd is live netlink socket with SO_RCVTIMEO set.
        let n = unsafe { libc::recv(nf_fd.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOBUFS) && !enobufs_warned {
                enobufs_warned = true;
                warn!("NFQUEUE netlink socket returned ENOBUFS (burst overflow)");
            }
            continue;
        }
        if n == 0 {
            continue;
        }
        let Ok(len) = usize::try_from(n) else {
            continue;
        };
        let Some((packet_id, payload)) = parse_nfqueue_packet(&buf[..len]) else {
            continue;
        };
        let accept = handle_queued_packet(payload, &raw_v4, raw_v6.as_ref(), &tracker, &shared);
        let verdict = if accept { NF_ACCEPT } else { NF_DROP };
        let msg = build_nfqueue_verdict(seq, DEFAULT_QUEUE_NUM, packet_id, verdict);
        seq = seq.wrapping_add(1);
        if let Err(e) = send_nl_raw(nf_fd.0, &msg) {
            warn!(error = %e, "NFQUEUE verdict send failed");
        }
    }
    let _ = send_nl_raw(
        nf_fd.0,
        &build_cfg_cmd(seq, DEFAULT_QUEUE_NUM, NFQNL_CFG_CMD_UNBIND, 0),
    );
    debug!("Linux NFQUEUE loop exited");
}

fn handle_queued_packet(
    packet: &[u8],
    raw_v4: &FdGuard,
    raw_v6: Option<&FdGuard>,
    tracker: &Arc<dyn ProcessTracker>,
    shared: &SharedState,
) -> bool {
    // Inbound SYN-ACK TTL observation for Auto-TTL calibration.
    if let Some(ttl) = tcp_syn_ack_ttl(packet) {
        if let Some(key) = extract_flow_key(packet) {
            let reversed = byproc_core::dpi::FlowKey {
                protocol: key.protocol,
                local_ip: key.remote_ip,
                local_port: key.remote_port,
                remote_ip: key.local_ip,
                remote_port: key.local_port,
            };
            shared.table.record_server_ttl(&reversed, ttl);
        }
        return true;
    }
    let Some(key) = extract_flow_key(packet) else {
        shared.unmatched_passthrough.fetch_add(1, Ordering::Relaxed);
        return true;
    };
    let entry = shared.table.get(&key).or_else(|| {
        let pid =
            crate::proc_tracker::resolve_socket_pid(key.local_ip, key.local_port, key.protocol)?;
        let resolved = tracker.resolve_pid(pid)?;
        let rule = resolved.matched_rule?;
        let byproc_core::RouteMode::DpiBypass(config) = rule.mode else {
            return None;
        };
        shared.table.insert(key.clone(), rule.id, config);
        shared.table.get(&key)
    });
    let Some(entry) = entry else {
        shared.unmatched_passthrough.fetch_add(1, Ordering::Relaxed);
        return true;
    };
    let dist = entry.observed_distance();
    match process_packet_with_distance(packet, &entry.profile, dist) {
        PacketAction::Passthrough => {
            maybe_udp_fake(packet, raw_v4, raw_v6, &entry, &key, shared);
            true
        }
        PacketAction::Drop => {
            shared
                .counter(&entry.rule_id)
                .quic_dropped
                .fetch_add(1, Ordering::Relaxed);
            false
        }
        PacketAction::Send(segments) => {
            let counter = shared.counter(&entry.rule_id);
            let mut all_ok = true;
            for seg in &segments {
                if send_raw_ip(raw_v4, raw_v6, &seg.bytes) {
                    if !seg.skip_checksum_recalc {
                        counter.modified.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    all_ok = false;
                    counter.send_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            // Fail-open on raw inject error so connections never stall.
            !all_ok
        }
    }
}

/// Voice/STUN treatment mirroring `windivert.rs`: for the first
/// `first_packets` datagrams of a matched UDP flow (443 or 50000-50100),
/// inject low-TTL decoy packets via raw socket before accepting the real one.
fn maybe_udp_fake(
    packet: &[u8],
    raw_v4: &FdGuard,
    raw_v6: Option<&FdGuard>,
    entry: &FlowEntry,
    key: &FlowKey,
    shared: &SharedState,
) {
    let config = &entry.profile.udp_fake;
    if !config.enabled || key.protocol != 17 {
        return;
    }
    let voice_port = key.remote_port == 443 || (50000..=50100).contains(&key.remote_port);
    if !voice_port {
        return;
    }
    let Some(payload) = udp_payload(packet) else {
        return;
    };
    if payload.len() < 16 {
        return;
    }
    let index = entry.udp_seen.fetch_add(1, Ordering::Relaxed);
    if index >= u32::from(config.first_packets) {
        return;
    }
    let ttl = udp_fake_ttl(&entry.profile, entry.observed_distance());
    let Some(fake) = build_udp_fake_packet(packet, ttl) else {
        return;
    };
    let counters = shared.counter(&entry.rule_id);
    for _ in 0..config.fake_repeats.max(1) {
        if send_raw_ip(raw_v4, raw_v6, &fake) {
            counters.udp_fakes.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.send_failures.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn push_nlhdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched at end
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
}

fn finish_nlhdr(buf: &mut [u8]) {
    let len = u32::try_from(buf.len()).unwrap_or(0);
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

fn push_nfgenmsg(buf: &mut Vec<u8>, family: u8, res_id: u16) {
    buf.push(family);
    buf.push(0); // NFNETLINK_V0
    buf.extend_from_slice(&res_id.to_be_bytes());
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let len = u16::try_from(4 + payload.len()).unwrap_or(4);
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (payload.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn build_cfg_cmd(seq: u32, queue_num: u16, command: u8, pf: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    let msg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    push_nlhdr(&mut buf, msg_type, NLM_F_REQUEST | NLM_F_ACK, seq);
    push_nfgenmsg(&mut buf, 0, queue_num);
    let mut payload = [0u8; 4];
    payload[0] = command;
    payload[2..4].copy_from_slice(&pf.to_be_bytes());
    push_nla(&mut buf, NFQNL_CFG_CMD, &payload);
    finish_nlhdr(&mut buf);
    buf
}

fn build_cfg_params(seq: u32, queue_num: u16, copy_range: u32, copy_mode: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    let msg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    push_nlhdr(&mut buf, msg_type, NLM_F_REQUEST | NLM_F_ACK, seq);
    push_nfgenmsg(&mut buf, 0, queue_num);
    let mut payload = [0u8; 5];
    payload[0..4].copy_from_slice(&copy_range.to_be_bytes());
    payload[4] = copy_mode;
    push_nla(&mut buf, NFQNL_CFG_PARAMS, &payload);
    finish_nlhdr(&mut buf);
    buf
}

/// Encode an `NFQNL_MSG_VERDICT` netlink message (`NF_ACCEPT` or `NF_DROP`).
pub fn build_nfqueue_verdict(seq: u32, queue_num: u16, packet_id: u32, verdict: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(48);
    let msg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    push_nlhdr(&mut buf, msg_type, NLM_F_REQUEST, seq);
    push_nfgenmsg(&mut buf, 0, queue_num);
    let mut vhdr = [0u8; 8];
    vhdr[0..4].copy_from_slice(&verdict.to_be_bytes());
    vhdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
    push_nla(&mut buf, NFQA_VERDICT_HDR, &vhdr);
    finish_nlhdr(&mut buf);
    buf
}

/// Parse `(packet_id, ip_payload)` from a raw `NFQNL_MSG_PACKET` netlink message.
pub fn parse_nfqueue_packet(msg: &[u8]) -> Option<(u32, &[u8])> {
    if msg.len() < 20 {
        return None;
    }
    let nlmsg_len = usize::try_from(u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]])).ok()?;
    let nlmsg_type = u16::from_ne_bytes([msg[4], msg[5]]);
    let expected_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
    if nlmsg_type != expected_type || nlmsg_len > msg.len() || nlmsg_len < 20 {
        return None;
    }
    let mut offset = 20usize; // 16-byte nlmsghdr + 4-byte nfgenmsg
    let mut packet_id = None;
    let mut payload = None;
    while offset + 4 <= nlmsg_len {
        let nla_len = usize::from(u16::from_ne_bytes([msg[offset], msg[offset + 1]]));
        let nla_type = u16::from_ne_bytes([msg[offset + 2], msg[offset + 3]]) & 0x3FFF;
        if nla_len < 4 || offset + nla_len > nlmsg_len {
            break;
        }
        let body = &msg[offset + 4..offset + nla_len];
        match nla_type {
            NFQA_PACKET_HDR if body.len() >= 4 => {
                packet_id = Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]));
            }
            NFQA_PAYLOAD => {
                payload = Some(body);
            }
            _ => {}
        }
        let aligned = (nla_len + 3) & !3;
        offset = offset.saturating_add(aligned);
    }
    Some((packet_id?, payload?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nftables_script_isolates_handshake_and_skips_marked_packets() {
        let rules = build_nftables_rules(200, UdpQueueMode::Enabled, DnsRedirect::Disabled);
        assert!(rules.contains("table inet byproc"));
        assert!(rules.contains("meta mark & 0x40000000 != 0 return"));
        assert!(rules.contains("ip daddr { 127.0.0.0/8"));
        assert!(rules.contains("ip6 daddr { ::1"));
        assert!(rules.contains("ip saddr { 127.0.0.0/8"));
        assert!(rules.contains("ip6 saddr { ::1"));
        assert!(rules.contains("ct original packets 1-6 queue num 200 bypass"));
        assert!(rules.contains("tcp dport { 80, 443 }"));
        assert!(rules.contains("tcp sport { 80, 443 }"));
        assert!(!rules.contains("@th,160,8"));
        assert!(rules.contains("50000-50100"));
        assert!(!rules.contains("chain dns_nat"));
        let base = build_nftables_rules(200, UdpQueueMode::Disabled, DnsRedirect::Disabled);
        assert!(!base.contains("50000-50100"));
        assert!(base.contains("udp dport 443 meta length >= 1200"));
        let with_dns = build_nftables_rules(
            200,
            UdpQueueMode::Disabled,
            DnsRedirect::LocalPort {
                port: 5353,
                ipv6: true,
            },
        );
        assert!(with_dns.contains("chain dns_nat"));
        assert!(with_dns.contains("udp dport 53 redirect to :5353"));
        assert!(with_dns.contains("ip6 nexthdr udp udp dport 53 redirect to :5353"));
    }

    #[test]
    fn nfqueue_config_command_constants_match_linux_uapi() {
        assert_eq!(NFQNL_CFG_CMD_BIND, 1);
        assert_eq!(NFQNL_CFG_CMD_UNBIND, 2);
        assert_eq!(NFQNL_CFG_CMD_PF_BIND, 3);
        assert_eq!(NFQNL_CFG_CMD_PF_UNBIND, 4);
    }

    #[test]
    fn nfqueue_packet_and_verdict_roundtrip() {
        let mut msg = Vec::new();
        push_nlhdr(&mut msg, (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET, 0, 7);
        push_nfgenmsg(&mut msg, 2, 200);
        let mut hdr = [0u8; 7];
        hdr[0..4].copy_from_slice(&42u32.to_be_bytes());
        push_nla(&mut msg, NFQA_PACKET_HDR, &hdr);
        let ip_bytes = [0x45u8, 0, 0, 20];
        push_nla(&mut msg, NFQA_PAYLOAD, &ip_bytes);
        finish_nlhdr(&mut msg);

        let (id, payload) = parse_nfqueue_packet(&msg).expect("parse nfqueue packet");
        assert_eq!(id, 42);
        assert_eq!(payload, &ip_bytes);

        let verdict = build_nfqueue_verdict(8, 200, 42, NF_ACCEPT);
        assert_eq!(
            u16::from_ne_bytes([verdict[4], verdict[5]]),
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT
        );
        assert_eq!(verdict[24..28], NF_ACCEPT.to_be_bytes());
        assert_eq!(verdict[28..32], 42u32.to_be_bytes());
    }
}
