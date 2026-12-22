//! Process tracking: pid <-> process tree, rule resolution, socket owners.
//!
//! Two implementations behind one trait:
//! - [`MockProcessTracker`]: in-memory, used by tests and offline tooling.
//! - [`WindowsProcessTracker`]: live Toolhelp snapshots + per-process image
//!   queries (see `sys`), with a `(pid, creation_time)`-validated cache so
//!   PID reuse cannot resurrect a stale path, and cache-miss refresh.
//!
//! Rule matching itself stays in `byproc-core` (`RuleMatcher`); trackers
//! only supply snapshots and ancestor chains.

#[cfg(windows)]
use crate::sys;
use byproc_core::{AppConfig, AppRule, ProcessSnapshot, RuleMatcher, RunningApp};
use std::collections::{HashMap, HashSet};
#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::Mutex;
use std::sync::RwLock;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketCounts {
    pub tcp: usize,
    pub udp: usize,
}

/// Result of resolving one pid against the current rule set.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedProcess {
    pub process: ProcessSnapshot,
    /// Governing rule when the process (or an opted-in ancestor) matches.
    pub matched_rule: Option<AppRule>,
}

pub trait ProcessTracker: Send + Sync {
    /// All currently known processes (live impl refreshes its snapshot).
    fn snapshot(&self) -> Vec<ProcessSnapshot>;
    /// Ancestors of `pid`, nearest first. Empty for unknown/top-level pids.
    fn ancestors_of(&self, pid: u32) -> Vec<ProcessSnapshot>;
    fn is_tracked(&self, pid: u32) -> bool;
    /// Atomically swap the active rule set (called on `SetRules`).
    fn set_rules(&self, config: &AppConfig);
    /// Resolve one pid to its snapshot plus governing rule, if any.
    /// `None` when the pid is unknown. Cache-miss triggers one refresh.
    fn resolve_pid(&self, pid: u32) -> Option<ResolvedProcess>;
    /// Deduplicated running applications for the tray UI.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "include_system mirrors the IPC ListActiveProcesses flag"
    )]
    fn list_running_apps(&self, include_system: bool) -> Vec<RunningApp>;
    /// Live TCP/UDP endpoint counts keyed by owning pid.
    fn socket_counts_by_pid(&self) -> HashMap<u32, SocketCounts>;
}

/// Parent chain for `pid` within `processes`, nearest first, cycle-safe.
pub fn ancestor_chain(processes: &[ProcessSnapshot], pid: u32) -> Vec<ProcessSnapshot> {
    let by_pid: HashMap<u32, &ProcessSnapshot> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut ancestors = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut next = by_pid.get(&pid).and_then(|p| p.parent_pid);
    while let Some(parent_pid) = next {
        if !seen.insert(parent_pid) {
            break;
        }
        match by_pid.get(&parent_pid) {
            Some(parent) => {
                ancestors.push((*parent).clone());
                next = parent.parent_pid;
            }
            None => break,
        }
    }
    ancestors
}

fn is_system_path(exe_path: &str) -> bool {
    if exe_path.is_empty() {
        return false;
    }
    let normalized = exe_path.replace('/', "\\").to_lowercase();
    let system_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .replace('/', "\\")
        .to_lowercase();
    let system32 = format!(r"{system_root}\system32\");
    let syswow64 = format!(r"{system_root}\syswow64\");
    normalized.starts_with(&system32) || normalized.starts_with(&syswow64)
}

/// Group raw snapshots into deduplicated tray-friendly apps.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "include_system mirrors the IPC ListActiveProcesses flag"
)]
pub fn group_running_apps(
    processes: &[ProcessSnapshot],
    matcher: &RuleMatcher,
    include_system: bool,
) -> Vec<RunningApp> {
    // Key by full path when known (Electron versioned folders still group
    // per exact binary path), else by exe name for protected processes.
    let mut groups: HashMap<String, Vec<&ProcessSnapshot>> = HashMap::new();
    for process in processes {
        let key = if process.exe_path.as_os_str().is_empty() {
            format!("\0name:{}", process.exe_name.to_lowercase())
        } else {
            process.exe_path.to_string_lossy().to_lowercase()
        };
        groups.entry(key).or_default().push(process);
    }

    let mut apps: Vec<RunningApp> = Vec::new();
    for mut members in groups.into_values() {
        members.sort_by_key(|p| p.pid);
        let representative = members[0];
        if !include_system {
            if representative
                .exe_name
                .eq_ignore_ascii_case("System Idle Process")
            {
                continue;
            }
            if is_system_path(&representative.exe_path.to_string_lossy()) {
                continue;
            }
        }
        let ancestors = ancestor_chain(processes, representative.pid);
        apps.push(RunningApp {
            exe_name: representative.exe_name.clone(),
            exe_path: representative.exe_path.to_string_lossy().into_owned(),
            pids: members.iter().map(|p| p.pid).collect(),
            matched_rule_id: matcher
                .match_process(representative, &ancestors)
                .map(|r| r.id.clone()),
            has_rule: matcher.find_any_rule(representative).is_some(),
        });
    }
    apps.sort_by_key(|a| a.exe_name.to_lowercase());
    apps
}

fn read_matcher(matcher: &RwLock<RuleMatcher>) -> std::sync::RwLockReadGuard<'_, RuleMatcher> {
    match matcher.read() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn write_matcher(matcher: &RwLock<RuleMatcher>) -> std::sync::RwLockWriteGuard<'_, RuleMatcher> {
    match matcher.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// ---------------------------------------------------------------------------
// Mock tracker (tests / offline)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct MockProcessTracker {
    processes: Vec<ProcessSnapshot>,
    matcher: RwLock<RuleMatcher>,
}

impl MockProcessTracker {
    pub fn new(processes: Vec<ProcessSnapshot>, rules: Vec<AppRule>) -> Self {
        Self {
            processes,
            matcher: RwLock::new(RuleMatcher::new(rules)),
        }
    }
}

impl ProcessTracker for MockProcessTracker {
    fn snapshot(&self) -> Vec<ProcessSnapshot> {
        self.processes.clone()
    }

    fn ancestors_of(&self, pid: u32) -> Vec<ProcessSnapshot> {
        ancestor_chain(&self.processes, pid)
    }

    fn is_tracked(&self, pid: u32) -> bool {
        self.processes.iter().any(|p| p.pid == pid)
    }

    fn set_rules(&self, config: &AppConfig) {
        *write_matcher(&self.matcher) = RuleMatcher::from_config(config);
    }

    fn resolve_pid(&self, pid: u32) -> Option<ResolvedProcess> {
        let process = self.processes.iter().find(|p| p.pid == pid)?.clone();
        let ancestors = ancestor_chain(&self.processes, pid);
        let matcher = read_matcher(&self.matcher);
        let matched_rule = matcher.match_process(&process, &ancestors).cloned();
        Some(ResolvedProcess {
            process,
            matched_rule,
        })
    }

    fn list_running_apps(&self, include_system: bool) -> Vec<RunningApp> {
        let matcher = read_matcher(&self.matcher);
        group_running_apps(&self.processes, &matcher, include_system)
    }

    fn socket_counts_by_pid(&self) -> HashMap<u32, SocketCounts> {
        HashMap::new()
    }
}

// ---------------------------------------------------------------------------
// Live Windows tracker
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[derive(Debug, Clone)]
struct CachedProcess {
    snapshot: ProcessSnapshot,
    creation_ticks: Option<u64>,
}

#[cfg(windows)]
#[derive(Debug)]
pub struct WindowsProcessTracker {
    cache: Mutex<HashMap<u32, CachedProcess>>,
    matcher: RwLock<RuleMatcher>,
}

#[cfg(windows)]
impl WindowsProcessTracker {
    pub fn new(rules: Vec<AppRule>) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            matcher: RwLock::new(RuleMatcher::new(rules)),
        }
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, HashMap<u32, CachedProcess>> {
        match self.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Rebuild the cache from a fresh Toolhelp snapshot. Paths/creation
    /// times are re-queried per process; a cached path is reused only when
    /// the `(pid, creation_time)` identity still matches, so PID reuse
    /// never resurrects the previous owner's path. Processes we cannot
    /// open (protected) keep their Toolhelp exe name with an empty path —
    /// or their previously known path when identity cannot be checked.
    fn refresh(&self) -> Vec<ProcessSnapshot> {
        let raw = sys::enumerate_processes();
        let mut cache = self.lock_cache();
        let mut snapshots = Vec::with_capacity(raw.len());
        let mut seen: HashSet<u32> = HashSet::new();
        for entry in raw {
            seen.insert(entry.pid);
            let cached = cache.get(&entry.pid);
            // Skip the per-process queries when the cached identity still
            // matches the Toolhelp name (the common case on refresh).
            let details = match cached {
                Some(c) if c.snapshot.exe_name == entry.exe_name && c.creation_ticks.is_some() => {
                    sys::ProcessDetails {
                        path: if c.snapshot.exe_path.as_os_str().is_empty() {
                            None
                        } else {
                            Some(c.snapshot.exe_path.to_string_lossy().into_owned())
                        },
                        creation_ticks: c.creation_ticks,
                    }
                }
                _ => sys::query_process_details(entry.pid),
            };
            let same_identity = match (cached, details.creation_ticks) {
                (Some(c), Some(ticks)) => c.creation_ticks == Some(ticks),
                (Some(_), None) => true,
                _ => false,
            };
            let exe_path = if same_identity {
                cached
                    .map(|c| c.snapshot.exe_path.clone())
                    .unwrap_or_default()
            } else {
                details.path.map(PathBuf::from).unwrap_or_default()
            };
            let creation_ticks = details
                .creation_ticks
                .or_else(|| cached.and_then(|c| c.creation_ticks));
            let snapshot = ProcessSnapshot {
                pid: entry.pid,
                parent_pid: entry.parent_pid,
                exe_name: entry.exe_name,
                exe_path,
            };
            cache.insert(
                entry.pid,
                CachedProcess {
                    snapshot: snapshot.clone(),
                    creation_ticks,
                },
            );
            snapshots.push(snapshot);
        }
        cache.retain(|pid, _| seen.contains(pid));
        snapshots
    }

    /// Fast path for a cache-miss pid: walk the parent chain with single-pid
    /// queries only (no full snapshot). Inserts every visited process into
    /// the cache and returns the snapshot for `pid`.
    fn fast_insert_chain(&self, pid: u32) -> Option<ProcessSnapshot> {
        let (first, mut parent, first_creation) = {
            let (snap, parent, creation) = sys::query_single_process(pid)?;
            (snap, parent, creation)
        };
        let mut seen: HashSet<u32> = HashSet::from([pid]);
        {
            let mut cache = self.lock_cache();
            cache.insert(
                pid,
                CachedProcess {
                    snapshot: first.clone(),
                    creation_ticks: first_creation,
                },
            );
        }
        while let Some(parent_pid) = parent {
            if !seen.insert(parent_pid) {
                break;
            }
            let Some((snap, grandparent, creation)) = sys::query_single_process(parent_pid) else {
                break;
            };
            parent = grandparent;
            let mut cache = self.lock_cache();
            cache.insert(
                parent_pid,
                CachedProcess {
                    snapshot: snap,
                    creation_ticks: creation,
                },
            );
        }
        Some(first)
    }

    fn cached_snapshot(&self, pid: u32) -> Option<ProcessSnapshot> {
        let hit = {
            let cache = self.lock_cache();
            cache.get(&pid).map(|c| c.snapshot.clone())
        };
        if let Some(snap) = hit {
            Some(snap)
        } else if let Some(snap) = self.fast_insert_chain(pid) {
            // Single-pid fast path: no full snapshot needed.
            Some(snap)
        } else {
            // Fast path could not identify the process (e.g. it already
            // exited): one full snapshot refresh, then look again.
            self.refresh();
            let cache = self.lock_cache();
            cache.get(&pid).map(|c| c.snapshot.clone())
        }
    }

    fn cached_processes(&self) -> Vec<ProcessSnapshot> {
        let cache = self.lock_cache();
        cache.values().map(|c| c.snapshot.clone()).collect()
    }
}

#[cfg(windows)]
impl ProcessTracker for WindowsProcessTracker {
    fn snapshot(&self) -> Vec<ProcessSnapshot> {
        self.refresh()
    }

    fn ancestors_of(&self, pid: u32) -> Vec<ProcessSnapshot> {
        if self.cached_snapshot(pid).is_none() {
            return Vec::new();
        }
        ancestor_chain(&self.cached_processes(), pid)
    }

    fn is_tracked(&self, pid: u32) -> bool {
        self.cached_snapshot(pid).is_some()
    }

    fn set_rules(&self, config: &AppConfig) {
        *write_matcher(&self.matcher) = RuleMatcher::from_config(config);
    }

    fn resolve_pid(&self, pid: u32) -> Option<ResolvedProcess> {
        let process = self.cached_snapshot(pid)?;
        let ancestors = ancestor_chain(&self.cached_processes(), pid);
        let matcher = read_matcher(&self.matcher);
        let matched_rule = matcher.match_process(&process, &ancestors).cloned();
        Some(ResolvedProcess {
            process,
            matched_rule,
        })
    }

    fn list_running_apps(&self, include_system: bool) -> Vec<RunningApp> {
        let processes = self.refresh();
        let matcher = read_matcher(&self.matcher);
        group_running_apps(&processes, &matcher, include_system)
    }

    fn socket_counts_by_pid(&self) -> HashMap<u32, SocketCounts> {
        sys::socket_owner_counts()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use byproc_core::{AppConfig, MatchCriteria, RouteMode};

    fn proc(pid: u32, parent_pid: Option<u32>, exe_name: &str, exe_path: &str) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid,
            exe_name: exe_name.to_string(),
            exe_path: PathBuf::from(exe_path),
        }
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "test fixture builder parameterizes inherited-child behavior"
    )]
    fn discord_rule(include_children: bool) -> AppRule {
        AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::ExactName {
                exe_name: "Discord.exe".to_string(),
            },
            include_children,
            mode: RouteMode::default(),
        }
    }

    fn chain_tracker() -> MockProcessTracker {
        MockProcessTracker::new(
            vec![
                proc(1, None, "Discord.exe", r"C:\Apps\Discord\Discord.exe"),
                proc(2, Some(1), "Update.exe", r"C:\Apps\Discord\Update.exe"),
                proc(3, Some(2), "Setup.exe", r"C:\Temp\Setup.exe"),
            ],
            vec![discord_rule(true)],
        )
    }

    #[test]
    fn ancestors_are_nearest_first() {
        let tracker = chain_tracker();
        let pids: Vec<u32> = tracker.ancestors_of(3).iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![2, 1]);
    }

    #[test]
    fn top_level_and_unknown_pids_have_no_ancestors() {
        let tracker = chain_tracker();
        assert!(tracker.ancestors_of(1).is_empty());
        assert!(tracker.ancestors_of(9999).is_empty());
    }

    #[test]
    fn cyclic_parent_chain_terminates() {
        let tracker = MockProcessTracker::new(
            vec![
                proc(1, Some(2), "A.exe", r"C:\a.exe"),
                proc(2, Some(1), "B.exe", r"C:\b.exe"),
            ],
            Vec::new(),
        );
        let pids: Vec<u32> = tracker.ancestors_of(1).iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![2, 1]);
    }

    #[test]
    fn tracked_lookup() {
        let tracker = chain_tracker();
        assert!(tracker.is_tracked(2));
        assert!(!tracker.is_tracked(42));
        assert_eq!(tracker.snapshot().len(), 3);
    }

    #[test]
    fn mock_resolve_pid_inherits_rule_for_grandchild() {
        let tracker = chain_tracker();
        let resolved = tracker.resolve_pid(3).expect("pid 3 exists");
        assert_eq!(resolved.process.exe_name, "Setup.exe");
        assert_eq!(
            resolved.matched_rule.map(|r| r.id),
            Some("discord".to_string())
        );
        assert!(tracker.resolve_pid(9999).is_none());
    }

    #[test]
    fn mock_list_running_apps_groups_and_flags() {
        let tracker = MockProcessTracker::new(
            vec![
                proc(10, None, "Discord.exe", r"C:\Apps\Discord\Discord.exe"),
                proc(11, Some(10), "Discord.exe", r"C:\Apps\Discord\Discord.exe"),
                proc(12, None, "Game.exe", r"C:\Games\Game.exe"),
                proc(13, None, "svchost.exe", r"C:\Windows\System32\svchost.exe"),
            ],
            vec![discord_rule(false)],
        );
        let user_apps = tracker.list_running_apps(false);
        assert_eq!(user_apps.len(), 2, "system32 noise filtered: {user_apps:?}");
        let discord = user_apps
            .iter()
            .find(|a| a.exe_name == "Discord.exe")
            .expect("discord grouped");
        assert_eq!(discord.pids, vec![10, 11]);
        assert!(discord.has_rule);
        assert_eq!(discord.matched_rule_id.as_deref(), Some("discord"));
        let game = user_apps
            .iter()
            .find(|a| a.exe_name == "Game.exe")
            .expect("game listed");
        assert!(!game.has_rule);
        assert!(game.matched_rule_id.is_none());

        let all = tracker.list_running_apps(true);
        assert_eq!(all.len(), 3, "include_system keeps svchost");
    }

    #[test]
    fn mock_set_rules_replaces_matcher() {
        let tracker = chain_tracker();
        let empty = AppConfig::default();
        tracker.set_rules(&empty);
        let resolved = tracker.resolve_pid(3).expect("pid 3 exists");
        assert!(resolved.matched_rule.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_tracker_resolves_self_and_sockets() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let tracker = WindowsProcessTracker::new(vec![discord_rule(true)]);
        let own_pid = std::process::id();
        let snapshot = tracker.snapshot();
        assert!(
            snapshot.iter().any(|p| p.pid == own_pid),
            "live snapshot must contain own pid"
        );
        assert!(tracker.is_tracked(own_pid));
        let resolved = tracker.resolve_pid(own_pid).expect("own pid resolves");
        assert_eq!(resolved.process.pid, own_pid);
        assert!(!resolved.process.exe_name.is_empty());
        let _ancestors = tracker.ancestors_of(own_pid); // must not panic/hang

        let apps = tracker.list_running_apps(false);
        assert!(
            apps.iter().any(|a| a.pids.contains(&own_pid)),
            "own test binary must appear in running apps"
        );

        // Socket ownership: a loopback connection owned by this process
        // must show up in the owner table.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("listener addr");
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        let (mut accepted, _) = listener.accept().expect("accept loopback");
        let _ = stream.write_all(b"ping");
        let mut buf = [0u8; 4];
        let _ = accepted.read(&mut buf);

        let mut observed = false;
        for _ in 0..10 {
            let counts = tracker.socket_counts_by_pid();
            if counts.get(&own_pid).map_or(0, |c| c.tcp) >= 1 {
                observed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(observed, "own pid must own at least one TCP endpoint");
    }
}
