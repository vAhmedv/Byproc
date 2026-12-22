//! Linux `/proc`-based [`ProcessTracker`] implementation.
//!
//! Pure `std::fs` (zero extra crates; works identically on `glibc`, `musl`,
//! native Linux, and WSL2):
//! - `/proc/<pid>/exe` for executable full path & basename.
//! - `/proc/<pid>/stat` for `ppid` (field 4) and `starttime` (field 22,
//!   guards against PID reuse).
//! - `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` (`socket:[<inode>]`)
//!   for socket-owner lookup used by `linux_net::NfqueueCapture`.

use crate::tracker::{ancestor_chain, ProcessTracker, ResolvedProcess, SocketCounts};
use byproc_core::{AppConfig, AppRule, ProcessSnapshot, RuleMatcher, RunningApp};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

const INODE_HIT_TTL: Duration = Duration::from_secs(15);
const INODE_MISS_TTL: Duration = Duration::from_secs(2);

type InodeCacheMap = HashMap<u64, (Option<u32>, Instant)>;

static INODE_PID_CACHE: OnceLock<Mutex<InodeCacheMap>> = OnceLock::new();

fn inode_cache() -> &'static Mutex<InodeCacheMap> {
    INODE_PID_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone)]
struct CachedProc {
    snapshot: ProcessSnapshot,
    start_time: Option<u64>,
}

#[derive(Debug)]
pub struct LinuxProcessTracker {
    cache: Mutex<HashMap<u32, CachedProc>>,
    matcher: RwLock<RuleMatcher>,
}

impl LinuxProcessTracker {
    pub fn new(rules: Vec<AppRule>) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            matcher: RwLock::new(RuleMatcher::new(rules)),
        }
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, HashMap<u32, CachedProc>> {
        match self.cache.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn refresh(&self) -> Vec<ProcessSnapshot> {
        let mut cache = self.lock_cache();
        let mut fresh: HashMap<u32, CachedProc> = HashMap::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return cache.values().map(|c| c.snapshot.clone()).collect();
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(pid_str) = file_name.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let proc_dir = entry.path();
            let Some((comm, parent_pid, start_time)) = read_proc_stat(&proc_dir) else {
                continue;
            };
            let reused = cache
                .get(&pid)
                .filter(|prev| prev.start_time.is_some() && prev.start_time == start_time);
            let snapshot = if let Some(prev) = reused {
                prev.snapshot.clone()
            } else {
                build_snapshot(pid, parent_pid, comm, &proc_dir)
            };
            fresh.insert(
                pid,
                CachedProc {
                    snapshot,
                    start_time,
                },
            );
        }
        *cache = fresh;
        cache.values().map(|c| c.snapshot.clone()).collect()
    }
}

fn build_snapshot(pid: u32, parent_pid: u32, comm: String, proc_dir: &Path) -> ProcessSnapshot {
    let exe_path = fs::read_link(proc_dir.join("exe")).unwrap_or_default();
    let exe_name = exe_path
        .file_name()
        .map_or(comm, |n| n.to_string_lossy().into_owned());
    ProcessSnapshot {
        pid,
        parent_pid: (parent_pid != 0).then_some(parent_pid),
        exe_name,
        exe_path,
    }
}

/// Address family selector for `/proc/net/*` table parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrFamily {
    V4,
    V6,
}

/// Resolve the owning PID for an outbound TCP/UDP flow via `/proc/net/*`
/// and `/proc/<pid>/fd`.
pub fn resolve_socket_pid(local_ip: IpAddr, local_port: u16, protocol: u8) -> Option<u32> {
    let (table_path, family) = match (protocol, local_ip) {
        (6, IpAddr::V4(_)) => ("/proc/net/tcp", AddrFamily::V4),
        (6, IpAddr::V6(_)) => ("/proc/net/tcp6", AddrFamily::V6),
        (17, IpAddr::V4(_)) => ("/proc/net/udp", AddrFamily::V4),
        (17, IpAddr::V6(_)) => ("/proc/net/udp6", AddrFamily::V6),
        _ => return None,
    };
    let text = fs::read_to_string(table_path).ok()?;
    let inode = find_socket_inode(&text, local_ip, local_port, family)?;
    find_pid_by_socket_inode(inode)
}

impl ProcessTracker for LinuxProcessTracker {
    fn snapshot(&self) -> Vec<ProcessSnapshot> {
        self.refresh()
    }

    fn ancestors_of(&self, pid: u32) -> Vec<ProcessSnapshot> {
        let procs = self.refresh();
        ancestor_chain(&procs, pid)
    }

    fn is_tracked(&self, pid: u32) -> bool {
        if self.lock_cache().contains_key(&pid) {
            return true;
        }
        let _ = self.refresh();
        self.lock_cache().contains_key(&pid)
    }

    fn set_rules(&self, config: &AppConfig) {
        let mut matcher = match self.matcher.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *matcher = RuleMatcher::from_config(config);
    }

    fn resolve_pid(&self, pid: u32) -> Option<ResolvedProcess> {
        let procs = if self.lock_cache().contains_key(&pid) {
            self.lock_cache()
                .values()
                .map(|c| c.snapshot.clone())
                .collect()
        } else {
            self.refresh()
        };
        let proc_snap = procs.iter().find(|p| p.pid == pid)?.clone();
        let ancestors = ancestor_chain(&procs, pid);
        let matcher = match self.matcher.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let matched_rule = matcher.match_process(&proc_snap, &ancestors).cloned();
        Some(ResolvedProcess {
            process: proc_snap,
            matched_rule,
        })
    }

    fn list_running_apps(&self, include_system: bool) -> Vec<RunningApp> {
        let procs = self.refresh();
        let matcher = match self.matcher.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut grouped: HashMap<String, RunningApp> = HashMap::new();
        for snap in &procs {
            let path_str = snap.exe_path.to_string_lossy();
            if !include_system
                && (path_str.is_empty()
                    || path_str.starts_with("/usr/lib/systemd")
                    || snap.exe_name.is_empty())
            {
                continue;
            }
            let key = snap.exe_name.to_lowercase();
            let entry = grouped.entry(key).or_insert_with(|| {
                let ancestors = ancestor_chain(&procs, snap.pid);
                let matched_rule_id = matcher
                    .match_process(snap, &ancestors)
                    .map(|r| r.id.clone());
                let has_rule = matcher.find_any_rule(snap).is_some();
                RunningApp {
                    exe_name: snap.exe_name.clone(),
                    exe_path: path_str.into_owned(),
                    pids: Vec::new(),
                    matched_rule_id,
                    has_rule,
                }
            });
            entry.pids.push(snap.pid);
        }
        let mut apps: Vec<RunningApp> = grouped.into_values().collect();
        apps.sort_by_key(|a| a.exe_name.to_lowercase());
        apps
    }

    fn socket_counts_by_pid(&self) -> HashMap<u32, SocketCounts> {
        let mut inode_proto: HashMap<u64, bool> = HashMap::new();
        for (path, is_tcp) in [
            ("/proc/net/tcp", true),
            ("/proc/net/tcp6", true),
            ("/proc/net/udp", false),
            ("/proc/net/udp6", false),
        ] {
            if let Ok(text) = fs::read_to_string(path) {
                for line in text.lines().skip(1) {
                    if let Some(inode) = line
                        .split_whitespace()
                        .nth(9)
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        if inode > 0 {
                            inode_proto.insert(inode, is_tcp);
                        }
                    }
                }
            }
        }
        let mut counts: HashMap<u32, SocketCounts> = HashMap::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return counts;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = fs::read_link(fd.path()) {
                    let s = target.to_string_lossy();
                    if let Some(inner) =
                        s.strip_prefix("socket:[").and_then(|t| t.strip_suffix(']'))
                    {
                        if let Ok(inode) = inner.parse::<u64>() {
                            if let Some(&is_tcp) = inode_proto.get(&inode) {
                                let c = counts.entry(pid).or_default();
                                if is_tcp {
                                    c.tcp = c.tcp.saturating_add(1);
                                } else {
                                    c.udp = c.udp.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
        }
        counts
    }
}

/// Parse `(comm, ppid, starttime)` from `/proc/<pid>/stat` safely even when
/// `comm` contains spaces or nested parentheses.
pub fn parse_proc_stat(content: &str) -> Option<(String, u32, Option<u64>)> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = content[open + 1..close].to_string();
    let rest: Vec<&str> = content[close + 1..].split_whitespace().collect();
    // After ')': index 0 = state, index 1 = ppid (field 4), index 19 = starttime (field 22).
    let ppid = rest.get(1)?.parse::<u32>().ok()?;
    let starttime = rest.get(19).and_then(|s| s.parse::<u64>().ok());
    Some((comm, ppid, starttime))
}

fn read_proc_stat(proc_dir: &Path) -> Option<(String, u32, Option<u64>)> {
    let text = fs::read_to_string(proc_dir.join("stat")).ok()?;
    parse_proc_stat(&text)
}

/// Find the socket inode matching `(local_ip, local_port)` inside a
/// `/proc/net/{tcp,tcp6,udp,udp6}` table dump.
pub fn find_socket_inode(
    table: &str,
    local_ip: IpAddr,
    local_port: u16,
    family: AddrFamily,
) -> Option<u64> {
    let port_hex = format!("{local_port:04X}");
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(local_col) = cols.get(1) else {
            continue;
        };
        let Some((ip_hex, p_hex)) = local_col.split_once(':') else {
            continue;
        };
        if !p_hex.eq_ignore_ascii_case(&port_hex) {
            continue;
        }
        let ip_matches = match family {
            AddrFamily::V6 => matches_proc_ipv6(ip_hex, local_ip),
            AddrFamily::V4 => matches_proc_ipv4(ip_hex, local_ip),
        };
        if !ip_matches {
            continue;
        }
        if let Some(inode) = cols.get(9).and_then(|s| s.parse::<u64>().ok()) {
            if inode > 0 {
                return Some(inode);
            }
        }
    }
    None
}

fn matches_proc_ipv4(hex: &str, target: IpAddr) -> bool {
    let Ok(val) = u32::from_str_radix(hex, 16) else {
        return false;
    };
    let ip = Ipv4Addr::from(val.to_be());
    ip.is_unspecified() || IpAddr::V4(ip) == target
}

fn matches_proc_ipv6(hex: &str, target: IpAddr) -> bool {
    if hex.len() != 32 {
        return false;
    }
    let mut bytes = [0u8; 16];
    for (chunk_idx, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let start = chunk_idx * 8;
        let Ok(word) = u32::from_str_radix(&hex[start..start + 8], 16) else {
            return false;
        };
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    let ip = Ipv6Addr::from(bytes);
    if ip.is_unspecified() {
        return true;
    }
    match target {
        IpAddr::V6(v6) => ip == v6,
        IpAddr::V4(v4) => ip.to_ipv4_mapped() == Some(v4),
    }
}

fn find_pid_by_socket_inode(inode: u64) -> Option<u32> {
    {
        let cache = match inode_cache().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(&(cached_pid, at)) = cache.get(&inode) {
            let ttl = if cached_pid.is_some() {
                INODE_HIT_TTL
            } else {
                INODE_MISS_TTL
            };
            if at.elapsed() < ttl {
                return cached_pid;
            }
        }
    }
    let found = scan_proc_for_inode(inode);
    let mut cache = match inode_cache().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if cache.len() > 2048 {
        cache.retain(|_, (pid, at)| {
            let ttl = if pid.is_some() {
                INODE_HIT_TTL
            } else {
                INODE_MISS_TTL
            };
            at.elapsed() < ttl
        });
    }
    cache.insert(inode, (found, Instant::now()));
    found
}

fn scan_proc_for_inode(inode: u64) -> Option<u32> {
    let needle = format!("socket:[{inode}]");
    let Ok(entries) = fs::read_dir("/proc") else {
        return None;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if target.to_string_lossy() == needle {
                    return Some(pid);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens() {
        let sample =
            "4242 (Discord (App)) S 100 4242 4242 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 0";
        let (comm, ppid, start) = parse_proc_stat(sample).expect("parse stat");
        assert_eq!(comm, "Discord (App)");
        assert_eq!(ppid, 100);
        assert_eq!(start, Some(987_654));
    }

    #[test]
    fn find_socket_inode_matches_ipv4_and_wildcard() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                     0: 00000000:C350 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 554433 1\n";
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(
            find_socket_inode(table, ip, 0xC350, AddrFamily::V4),
            Some(554_433)
        );
        assert_eq!(find_socket_inode(table, ip, 443, AddrFamily::V4), None);
    }
}
