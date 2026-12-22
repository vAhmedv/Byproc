//! Cross-platform flow table and capture-session options shared by both the
//! Windows (`WinDivert`) and Linux (`nftables` + `NFQUEUE`) capture backends.

use crate::diag::DiagLog;
#[cfg(windows)]
use crate::dns::DnsJob;
use crate::dns::DnsResolver;
use byproc_core::dpi::{server_distance, FlowKey};
use byproc_core::DpiProfile;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const FLOW_STALE_AFTER: Duration = Duration::from_secs(120);

/// One registered flow: governing rule + profile snapshot at insert time.
#[derive(Debug, Clone)]
pub struct FlowEntry {
    pub rule_id: String,
    pub profile: DpiProfile,
    inserted_at: Instant,
    /// Observed server IP TTL from inbound SYN-ACK (0 = not yet observed).
    pub server_ttl: Arc<AtomicU32>,
    /// Outbound UDP packets seen for this flow (voice fake first-N gate).
    pub udp_seen: Arc<AtomicU32>,
}

impl FlowEntry {
    pub fn new(rule_id: String, profile: DpiProfile) -> Self {
        Self {
            rule_id,
            profile,
            inserted_at: Instant::now(),
            server_ttl: Arc::new(AtomicU32::new(0)),
            udp_seen: Arc::new(AtomicU32::new(0)),
        }
    }

    /// Observed server distance in hops, if a SYN-ACK was seen.
    pub fn observed_distance(&self) -> Option<u8> {
        let ttl = self.server_ttl.load(Ordering::Relaxed);
        u8::try_from(ttl)
            .ok()
            .filter(|&t| t > 0)
            .map(server_distance)
    }
}

/// Fast shared flow table populated by the flow tracker / probe setup and
/// read by the packet-modification thread. Misses are the normal case
/// (unlisted traffic / games).
#[derive(Debug, Default)]
pub struct FlowTable {
    map: RwLock<HashMap<FlowKey, FlowEntry>>,
}

impl FlowTable {
    pub fn insert(&self, key: FlowKey, rule_id: String, profile: DpiProfile) {
        let mut map = match self.map.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.insert(key, FlowEntry::new(rule_id, profile));
    }

    /// Record the server TTL observed on an inbound SYN-ACK for `key`.
    pub fn record_server_ttl(&self, key: &FlowKey, ttl: u8) {
        if let Some(entry) = self.get(key) {
            entry.server_ttl.store(u32::from(ttl), Ordering::Relaxed);
        }
    }

    pub fn get(&self, key: &FlowKey) -> Option<FlowEntry> {
        let map = match self.map.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.get(key).cloned()
    }

    /// Race fallback: find any flow by (protocol, local port).
    pub fn get_by_local_port(&self, protocol: u8, local_port: u16) -> Option<FlowEntry> {
        let map = match self.map.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.iter()
            .find(|(k, _)| k.protocol == protocol && k.local_port == local_port)
            .map(|(_, v)| v.clone())
    }

    pub fn remove(&self, key: &FlowKey) {
        let mut map = match self.map.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.remove(key);
    }

    pub fn count_by_rule(&self) -> HashMap<String, usize> {
        let map = match self.map.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut counts: HashMap<String, usize> = HashMap::new();
        for entry in map.values() {
            *counts.entry(entry.rule_id.clone()).or_default() += 1;
        }
        counts
    }

    pub fn sweep_stale(&self) {
        let mut map = match self.map.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        map.retain(|_, entry| entry.inserted_at.elapsed() < FLOW_STALE_AFTER);
    }
}

/// Options for opening a live capture (dynamic filter branches + DNS).
#[derive(Debug, Default)]
pub struct CaptureOpenOpts {
    pub udp_fake_active: bool,
    pub dns_active: bool,
    #[cfg(windows)]
    pub dns_tx: Option<std::sync::mpsc::SyncSender<DnsJob>>,
    #[cfg(windows)]
    pub dns_rx: Option<std::sync::mpsc::Receiver<DnsJob>>,
    pub dns_resolver: Option<Arc<DnsResolver>>,
    pub diag: Option<Arc<DiagLog>>,
}
