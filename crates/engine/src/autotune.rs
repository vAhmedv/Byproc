//! Automatic ISP profiling (Phase 3): block classification, isolated
//! probe ladder, network-change watcher, and per-network profile cache.
//!
//! Isolation invariant: probes run on engine-owned sockets whose flows are
//! pre-seeded into the capture `FlowTable` under the reserved
//! `__probe__` rule id. Games and every other application observe zero
//! change; the probe entry is removed when the probe ends.

use crate::windivert::FlowTable;
use byproc_core::dpi::{build_client_hello_payload, FlowKey};
use byproc_core::{DpiProfile, FakeMode, QuicPolicy, SplitMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetIpForwardTable, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE,
};

pub const PROBE_RULE_ID: &str = "__probe__";
pub const PROBE_TARGET_HOST: &str = "discord.com";
pub const PROBE_PORT: u16 = 443;

/// `MIB_IPFORWARDROW` is 10 u32 fields (40 bytes) on all supported targets.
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

    let mut fake5 = base_profile();
    fake5.split_mode = Some(SplitMode::PayloadOffset(2));
    fake5.fake_mode = Some(FakeMode::FixedTtl(5));
    fake5.fake_repeats = 4;

    let mut fake8 = base_profile();
    fake8.split_mode = Some(SplitMode::PayloadOffset(2));
    fake8.fake_mode = Some(FakeMode::FixedTtl(8));
    fake8.fake_repeats = 4;

    // GoodbyeDPI-Turkey presets: `-5/-9 --set-ttl 3|4` (also `--set-ttl 2`).
    let mut fake3 = base_profile();
    fake3.split_mode = Some(SplitMode::PayloadOffset(2));
    fake3.fake_mode = Some(FakeMode::FixedTtl(3));
    fake3.fake_repeats = 4;

    let mut fake4 = base_profile();
    fake4.split_mode = Some(SplitMode::PayloadOffset(2));
    fake4.fake_mode = Some(FakeMode::FixedTtl(4));
    fake4.fake_repeats = 4;

    let mut fake2 = base_profile();
    fake2.split_mode = Some(SplitMode::PayloadOffset(2));
    fake2.fake_mode = Some(FakeMode::FixedTtl(2));
    fake2.fake_repeats = 4;

    // SplitWire zapret Superonline preset: fake + md5sig fooling (option 19).
    let mut md5sig = base_profile();
    md5sig.split_mode = Some(SplitMode::PayloadOffset(2));
    md5sig.md5sig = true;
    md5sig.fake_repeats = 2;

    // Superonline alternatif: fake + md5sig + ttl=3.
    let mut md5sig_ttl3 = base_profile();
    md5sig_ttl3.split_mode = Some(SplitMode::PayloadOffset(2));
    md5sig_ttl3.fake_mode = Some(FakeMode::FixedTtl(3));
    md5sig_ttl3.md5sig = true;
    md5sig_ttl3.fake_repeats = 2;

    // zapret config: fake tcp_md5 + tcp_seq=-10000 + multidisorder pos=1.
    let mut md5sig_badseq = base_profile();
    md5sig_badseq.split_mode = Some(SplitMode::PayloadOffset(1));
    md5sig_badseq.reverse_order = true;
    md5sig_badseq.seqovl = Some(1);
    md5sig_badseq.fake_mode = Some(FakeMode::WrongSeq { offset: -10000 });
    md5sig_badseq.md5sig = true;
    md5sig_badseq.fake_repeats = 2;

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
        ("tr-fake-ttl-5", fake5),
        ("tr-fake-ttl-8", fake8),
        ("tr-fake-ttl-3", fake3),
        ("tr-fake-ttl-4", fake4),
        ("tr-fake-ttl-2", fake2),
        ("tr-md5sig", md5sig),
        ("tr-md5sig-ttl3", md5sig_ttl3),
        ("tr-md5sig-badseq", md5sig_badseq),
        ("tr-wrong-chksum", wrong_cksum),
        ("clean-sni-split", clean),
    ]
}

/// One isolated probe attempt with `candidate` pre-seeded in the flow table.
pub fn probe_once(table: &FlowTable, candidate: &DpiProfile, ip: IpAddr, port: u16) -> bool {
    let addr = SocketAddr::new(ip, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) else {
        return false;
    };
    let Ok(local) = stream.local_addr() else {
        return false;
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
    let hello = build_client_hello_payload(PROBE_TARGET_HOST);
    let sent = stream.write_all(&hello).is_ok();
    let mut buf = [0u8; 2048];
    let ok = sent
        && matches!(stream.read(&mut buf), Ok(n) if n >= 6 && looks_like_server_hello(&buf[..n]));
    table.remove(&key);
    drop(stream);
    ok
}

fn probe_twice(table: &FlowTable, candidate: &DpiProfile, ip: IpAddr, port: u16) -> bool {
    probe_once(table, candidate, ip, port) && probe_once(table, candidate, ip, port)
}

/// Full auto-tune run: classify, then walk the ladder until a candidate
/// passes two consecutive probes.
pub fn run_autotune(table: &FlowTable, ip: IpAddr) -> AutoTuneOutcome {
    let started = Instant::now();
    let diagnosis = classify_target(ip, PROBE_PORT);
    let mut tried: Vec<&'static str> = Vec::new();
    let mut winner: Option<(&'static str, DpiProfile)> = None;
    if diagnosis == Diagnosis::SniDpi {
        for (name, candidate) in strategy_ladder() {
            tried.push(name);
            if probe_twice(table, &candidate, ip, PROBE_PORT) {
                winner = Some((name, candidate));
                break;
            }
        }
    }
    AutoTuneOutcome {
        diagnosis,
        winner_name: winner.as_ref().map(|(name, _)| *name),
        winner_profile: winner.map(|(_, profile)| profile),
        elapsed_ms: started.elapsed().as_millis(),
        tried,
    }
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

#[derive(Debug)]
pub struct NetworkWatcher {
    thread: Option<std::thread::JoinHandle<()>>,
    wake_tx: Sender<()>,
    notify_handle: usize,
    running: Arc<AtomicBool>,
}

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
        assert_eq!(ladder.len(), 14);
        assert_eq!(ladder[0].0, "tr-disorder-seqovl");
        assert_eq!(ladder[13].0, "clean-sni-split");
        assert_eq!(ladder[1].0, "tr-zapret-badseq");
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
}
