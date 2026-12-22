//! Linux transparent local UDP/53 DNS recovery proxy.
//!
//! When `AutoDoh` or `ForceDoh` activates on Linux, `linux_net` installs a
//! temporary `nftables` `nat output` `redirect to :<port>` rule inside
//! `table inet byproc` (removed atomically on `Drop`). Unlike Windows
//! `WinDivert`, Linux raw sockets cannot inject spoofed *inbound* UDP replies
//! to a local socket; redirecting to this ephemeral localhost proxy lets the
//! kernel conntrack handle return headers and checksums cleanly without
//! modifying `/etc/resolv.conf`, `systemd-resolved`, or `NetworkManager`.

use crate::diag::DiagLog;
use crate::dns::{
    dns_rcode_and_ancount, is_intercepted_qtype, parse_question, rewrite_dns_id, DnsResolver,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use tracing::{debug, info, warn};

const MAX_DNS_PACKET: usize = 4096;
const FALLBACK_UPSTREAM: &str = "1.1.1.1:53";

/// Running localhost UDP DNS proxy stopped cleanly on `Drop`.
pub struct LocalDnsProxy {
    port: u16,
    ipv6_enabled: bool,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for LocalDnsProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDnsProxy")
            .field("port", &self.port)
            .field("ipv6_enabled", &self.ipv6_enabled)
            .field("active", &self.worker.is_some())
            .finish_non_exhaustive()
    }
}

impl LocalDnsProxy {
    /// Bind an ephemeral localhost UDP port and start answering diverted
    /// DNS queries over `DoH` using `resolver`.
    pub fn start(
        resolver: Arc<DnsResolver>,
        fw_mark: u32,
        diag: Option<Arc<DiagLog>>,
    ) -> Result<Self, String> {
        let (socket, ipv6_enabled) = bind_proxy_socket()?;
        let port = socket
            .local_addr()
            .map_err(|e| format!("dns proxy local_addr failed: {e}"))?
            .port();
        let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));

        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = std::thread::Builder::new()
            .name("byproc-linux-dns".to_string())
            .spawn(move || {
                proxy_loop(&socket, &resolver, fw_mark, &worker_stop, diag.as_deref());
            })
            .map_err(|e| format!("failed to spawn linux dns proxy: {e}"))?;

        info!(port, ipv6_enabled, "Linux local DoH DNS proxy listening");
        Ok(Self {
            port,
            ipv6_enabled,
            stop,
            worker: Some(worker),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6_enabled
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for LocalDnsProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Bind dual-stack `[::]:0` when IPv6 is enabled; fall back to `127.0.0.1:0`.
fn bind_proxy_socket() -> Result<(UdpSocket, bool), String> {
    match UdpSocket::bind("[::]:0") {
        Ok(sock) => {
            // Ensure IPv4-mapped redirects reach the same dual-stack socket.
            let zero: libc::c_int = 0;
            // SAFETY: sock fd is live; setting IPV6_V6ONLY = 0 enables dual-stack.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&raw const zero).cast(),
                    u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4),
                )
            };
            if rc == 0 {
                return Ok((sock, true));
            }
            drop(sock);
        }
        Err(e) => debug!(error = %e, "dual-stack DNS proxy bind unavailable; falling back to IPv4"),
    }
    let sock = UdpSocket::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind local DNS proxy socket: {e}"))?;
    Ok((sock, false))
}

fn proxy_loop(
    socket: &UdpSocket,
    resolver: &DnsResolver,
    fw_mark: u32,
    stop: &AtomicBool,
    diag: Option<&DiagLog>,
) {
    let mut buf = [0u8; MAX_DNS_PACKET];
    let mut logged_ok = 0usize;
    let mut logged_fail = 0usize;
    let fallback = pick_fallback_upstream();

    while !stop.load(Ordering::Relaxed) {
        let (len, peer) = match socket.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                debug!(error = %e, "linux dns proxy recv ended");
                break;
            }
        };
        let query = &buf[..len];
        let reply = handle_dns_query(
            query,
            resolver,
            fw_mark,
            fallback,
            diag,
            &mut logged_ok,
            &mut logged_fail,
        );
        if let Some(bytes) = reply {
            let _ = socket.send_to(&bytes, peer);
        }
    }
    debug!("Linux local DoH DNS proxy exited");
}

fn handle_dns_query(
    query: &[u8],
    resolver: &DnsResolver,
    fw_mark: u32,
    fallback: SocketAddr,
    diag: Option<&DiagLog>,
    logged_ok: &mut usize,
    logged_fail: &mut usize,
) -> Option<Vec<u8>> {
    let Some((query_id, name, qtype)) = parse_question(query) else {
        return forward_udp_marked(query, fallback, fw_mark);
    };
    if !is_intercepted_qtype(qtype) {
        return forward_udp_marked(query, fallback, fw_mark);
    }
    let Some((wire, provider)) = resolver.resolve_wire(&name, qtype) else {
        if *logged_fail < 5 {
            *logged_fail += 1;
            let msg = format!("DoH transport failed: {name} qtype={qtype} -> fail-open");
            warn!("{msg}");
            if let Some(d) = diag {
                d.warn(msg);
            }
        }
        return forward_udp_marked(query, fallback, fw_mark);
    };
    let resp = rewrite_dns_id(&wire, query_id)?;
    if *logged_ok < 8 {
        *logged_ok += 1;
        let (rcode, ancount) = dns_rcode_and_ancount(&resp);
        let msg = format!(
            "DoH reply: {name} qtype={qtype} rcode={rcode} an={ancount} provider={provider}"
        );
        info!("{msg}");
        if let Some(d) = diag {
            d.info(msg);
        }
    }
    Some(resp)
}

/// Forward a DNS query over a `SO_MARK`-tagged UDP socket so `nftables` skips
/// redirecting our own fail-open lookup.
fn forward_udp_marked(query: &[u8], upstream: SocketAddr, fw_mark: u32) -> Option<Vec<u8>> {
    let bind_addr = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1200)));
    // SAFETY: sock fd is live; SO_MARK bypasses the `dns_nat` redirect rule.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const fw_mark).cast(),
            u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
        )
    };
    if rc < 0 {
        return None;
    }
    sock.send_to(query, upstream).ok()?;
    let mut resp = [0u8; MAX_DNS_PACKET];
    let (len, _) = sock.recv_from(&mut resp).ok()?;
    Some(resp[..len].to_vec())
}

/// Read the first non-loopback nameserver from `/etc/resolv.conf`, falling
/// back to `1.1.1.1:53` when none is usable.
pub fn pick_fallback_upstream() -> SocketAddr {
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        if let Some(ip) = parse_non_loopback_nameserver(&text) {
            return SocketAddr::new(ip, 53);
        }
    }
    FALLBACK_UPSTREAM
        .parse()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53))
}

fn parse_non_loopback_nameserver(resolv_conf: &str) -> Option<IpAddr> {
    for line in resolv_conf.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("nameserver") else {
            continue;
        };
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(ip) = token.parse::<IpAddr>() {
            if !ip.is_loopback() {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_nameserver_skips_loopback_and_comments() {
        let sample = "# generated\nnameserver 127.0.0.53\nnameserver 9.9.9.9\n";
        assert_eq!(
            parse_non_loopback_nameserver(sample),
            Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)))
        );
        assert_eq!(
            parse_non_loopback_nameserver("nameserver 127.0.0.1\n"),
            None
        );
    }
}
