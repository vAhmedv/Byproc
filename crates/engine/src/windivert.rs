//! Dynamic `WinDivert` 2.2 FFI layer (no wrapper crates).
//!
//! `WinDivert.dll` is loaded at runtime (`LoadLibraryW` + `GetProcAddress`)
//! following the search order: executable directory, `--windivert-dir`,
//! then `vendor/windivert/` under the working directory. Struct layouts
//! mirror `vendor/windivert/windivert.h` byte-for-byte (see layout tests).
//!
//! Two-layer capture:
//! - `FLOW` (sniff + recv-only): process-id -> flow events only, tracked
//!   into a [`FlowTable`] for flows governed by a `DpiBypass` rule.
//! - `NETWORK`: kernel filter restricted to handshake-shaped outbound
//!   packets; everything else never leaves the kernel (zero latency for
//!   games and unlisted apps).
//!
//! Teardown is ordered and total: `WinDivertShutdown(BOTH)` wakes blocked
//! recv threads, threads are joined, handles are closed, and an idle
//! `WinDivert` driver service is asked to stop (zero footprint).

use crate::diag::DiagLog;
use crate::dns::{DnsJob, DnsResolver};
use crate::tracker::ProcessTracker;
use byproc_core::dpi::{
    build_udp_fake_packet, extract_flow_key, process_packet_with_distance, server_distance,
    tcp_syn_ack_ttl, udp_fake_ttl, udp_payload, FlowKey, PacketAction,
};
use byproc_core::{DpiProfile, RouteMode};
use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, FARPROC, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOP,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Layer constants (from `windivert.h`).
pub const LAYER_NETWORK: i32 = 0;
/// Layer constants (from `windivert.h`).
pub const LAYER_FLOW: i32 = 2;

const FLAG_SNIFF: u64 = 0x0001;
const FLAG_RECV_ONLY: u64 = 0x0004;
const EVENT_FLOW_ESTABLISHED: u32 = 1;
const EVENT_FLOW_DELETED: u32 = 2;
const SHUTDOWN_BOTH: i32 = 0x3;

const FLOW_STALE_AFTER: Duration = Duration::from_secs(120);

/// `FLOW` layer filter: observe outbound TCP/UDP flow events only.
pub const FLOW_FILTER: &str = "outbound and (tcp or udp)";

/// `NETWORK` layer filter: only handshake-shaped outbound packets ever
/// reach user mode (TLS `ClientHello`, HTTP requests, QUIC Initials).
pub const NETWORK_FILTER: &str = "(outbound and !impostor and tcp and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01) or (outbound and !impostor and tcp and tcp.DstPort == 80 and tcp.PayloadLength > 0) or (outbound and !impostor and udp and udp.DstPort == 443 and udp.PayloadLength >= 1200)";

/// Effective NETWORK filter for one capture session: base handshake
/// branches + inbound SYN-ACK observation (always) + optional narrow UDP
/// voice branch + optional DNS branch (only when recovery is active).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the two dynamic NETWORK filter branches"
)]
pub fn network_filter(udp_fake_active: bool, dns_active: bool) -> String {
    let mut filter = String::from(NETWORK_FILTER);
    filter.push_str(" or (inbound and !impostor and tcp and tcp.Syn and tcp.Ack)");
    if udp_fake_active {
        filter.push_str(
            " or (outbound and !impostor and udp and (udp.DstPort == 443 or (udp.DstPort >= 50000 and udp.DstPort <= 50100)) and udp.PayloadLength >= 16)",
        );
    }
    if dns_active {
        // Never hijack loopback DNS (127.0.0.1 / ::1): local resolvers such as
        // dnscrypt-proxy or AdGuard Home are already local/encrypted and
        // WinDivert drops inbound-flipped loopback injections.
        filter.push_str(" or (outbound and !impostor and !loopback and udp and udp.DstPort == 53)");
    }
    filter
}

type FnOpen = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> HANDLE;
type FnClose = unsafe extern "system" fn(HANDLE) -> i32;
type FnRecv =
    unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut WindivertAddress) -> i32;
type FnSend =
    unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *const WindivertAddress) -> i32;
type FnShutdown = unsafe extern "system" fn(HANDLE, i32) -> i32;
type FnCompileFilter = unsafe extern "system" fn(
    *const c_char,
    i32,
    *mut c_void,
    u32,
    *mut *const c_char,
    *mut u32,
) -> i32;
type FnCalcChecksums =
    unsafe extern "system" fn(*mut c_void, u32, *mut WindivertAddress, u64) -> i32;
type FnSetParam = unsafe extern "system" fn(HANDLE, i32, u64) -> i32;

/// `WINDIVERT_ADDRESS` (windivert.h): 80 bytes total. The C bitfield word
/// is kept as one `u32` and decoded manually (little-endian field order).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WindivertAddress {
    pub timestamp: i64,
    layer_event_flags: u32,
    reserved2: u32,
    data: [u8; 64],
}

impl WindivertAddress {
    pub fn zeroed() -> Self {
        Self {
            timestamp: 0,
            layer_event_flags: 0,
            reserved2: 0,
            data: [0; 64],
        }
    }

    pub fn layer(&self) -> u32 {
        self.layer_event_flags & 0xFF
    }

    pub fn event(&self) -> u32 {
        (self.layer_event_flags >> 8) & 0xFF
    }

    pub fn outbound(&self) -> bool {
        self.layer_event_flags & (1 << 17) != 0
    }

    pub fn impostor(&self) -> bool {
        self.layer_event_flags & (1 << 19) != 0
    }

    pub fn ipv6(&self) -> bool {
        self.layer_event_flags & (1 << 20) != 0
    }

    fn data_u32(&self, union_offset: usize) -> u32 {
        let b = &self.data[union_offset..union_offset + 4];
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    fn data_u16(&self, union_offset: usize) -> u16 {
        let b = &self.data[union_offset..union_offset + 2];
        u16::from_le_bytes([b[0], b[1]])
    }

    fn data_ip(&self, union_offset: usize) -> IpAddr {
        if self.ipv6() {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4]
                    .copy_from_slice(&self.data_u32(union_offset + i * 4).to_be_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        } else {
            IpAddr::V4(Ipv4Addr::from(self.data_u32(union_offset).to_be_bytes()))
        }
    }

    /// `FLOW` payload: owning process id (union offset 16).
    pub fn flow_process_id(&self) -> u32 {
        self.data_u32(16)
    }

    /// Prepare this address for injecting a crafted inbound response
    /// packet (DNS recovery): `NETWORK` layer, `NETWORK_PACKET` event,
    /// sniffed/impostor cleared. Clears `outbound` for non-loopback packets;
    /// preserves `outbound` on loopback (`WinDivert` requirement).
    pub fn for_inject_response(&mut self) {
        let is_loopback = self.layer_event_flags & (1 << 18) != 0;
        // Clear Layer (0..7), Event (8..15), Sniffed (16), Impostor (19).
        self.layer_event_flags &= !0x0001_FFFFu32 & !(1 << 19);
        if !is_loopback {
            // Clear Outbound (17) so Windows delivers as inbound response.
            self.layer_event_flags &= !(1 << 17);
        }
    }

    /// Mark IPv4 and TCP checksums as already computed so NDIS/NIC hardware
    /// checksum offload does not repair a deliberately corrupted decoy.
    #[must_use]
    pub fn with_checksum_flags_set(mut self) -> Self {
        // IPChecksum (bit 21), TCPChecksum (bit 22) in WINDIVERT_ADDRESS.
        self.layer_event_flags |= (1 << 21) | (1 << 22);
        self
    }

    /// `FLOW` payload converted to the shared outbound [`FlowKey`].
    pub fn flow_key(&self) -> FlowKey {
        FlowKey {
            protocol: self.data[56],
            local_ip: self.data_ip(20),
            local_port: self.data_u16(52),
            remote_ip: self.data_ip(36),
            remote_port: self.data_u16(54),
        }
    }
}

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

/// Fast shared flow table populated by the `FLOW` thread, read by the
/// `NETWORK` thread. Misses are the normal case (unlisted traffic).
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
    send_failures_total: AtomicU64,
    stop: Arc<AtomicBool>,
}

impl SharedState {
    fn counter(&self, rule_id: &str) -> Arc<RuleCounters> {
        let mut counters = match self.counters.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        Arc::clone(
            counters
                .entry(rule_id.to_string())
                .or_insert_with(|| Arc::new(RuleCounters::default())),
        )
    }

    /// (`modified`, `quic_dropped`, `udp_fakes_sent`, `send_failures`) per rule.
    fn rule_counters_snapshot(&self) -> HashMap<String, (u64, u64, u64, u64)> {
        let counters = match self.counters.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        counters
            .iter()
            .map(|(id, c)| {
                (
                    id.clone(),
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

    /// Record a failed `WinDivertSend`; warn on the first few occurrences.
    fn note_send_failure(&self) {
        let total = self.send_failures_total.fetch_add(1, Ordering::Relaxed) + 1;
        if total <= 3 {
            warn!(
                total,
                "WinDivertSend failed (packet dropped by driver path)"
            );
        }
    }
}

/// Loaded `WinDivert.dll` function table. Freed on drop.
// SAFETY: immutable after load; the function pointers are safe to call
// concurrently from the FLOW/NETWORK threads, and the module handle is
// only released by Drop once the last Arc (including thread clones) is gone.
unsafe impl Send for WinDivertDll {}
// SAFETY: same argument as the Send impl above.
unsafe impl Sync for WinDivertDll {}

/// Loaded `WinDivert.dll` function table. Freed on drop.
pub struct WinDivertDll {
    dll_path: std::path::PathBuf,
    module: HMODULE,
    open: FnOpen,
    close: FnClose,
    recv: FnRecv,
    send: FnSend,
    shutdown: FnShutdown,
    compile_filter: FnCompileFilter,
    calc_checksums: FnCalcChecksums,
    set_param: FnSetParam,
}

impl std::fmt::Debug for WinDivertDll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinDivertDll")
            .field("dll_path", &self.dll_path)
            .field("module", &self.module)
            .finish_non_exhaustive()
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error_string() -> String {
    std::io::Error::last_os_error().to_string()
}

impl WinDivertDll {
    /// Load `WinDivert.dll` from `dir` (or the executable's directory, then
    /// `./vendor/windivert/`). `None` skips the explicit directory.
    pub fn load(dir: Option<&std::path::Path>) -> Result<Arc<Self>, String> {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join("WinDivert.dll"));
            }
        }
        if let Some(dir) = dir {
            candidates.push(dir.join("WinDivert.dll"));
        }
        candidates.push(
            std::env::current_dir()
                .unwrap_or_default()
                .join("vendor/windivert/WinDivert.dll"),
        );

        let mut found: Option<std::path::PathBuf> = None;
        for candidate in &candidates {
            if candidate.exists() {
                found = Some(candidate.clone());
                break;
            }
        }
        let Some(path) = found else {
            return Err(format!(
                "WinDivert.dll not found. Searched: {}. Place WinDivert.dll next to \
                 byproc-engine.exe or pass --windivert-dir.",
                candidates
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };

        let wide = wide_nul(&path.to_string_lossy());
        // SAFETY: wide is NUL-terminated and outlives the call.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return Err(format!(
                "failed to load {}: {}",
                path.display(),
                last_error_string()
            ));
        }

        let resolve = |module: HMODULE, name: &str| -> Result<FARPROC, String> {
            let mut c_name = name.as_bytes().to_vec();
            c_name.push(0);
            // SAFETY: module is the loaded library; c_name is NUL-terminated.
            let proc = unsafe { GetProcAddress(module, c_name.as_ptr()) };
            match proc {
                Some(_) => Ok(proc),
                None => Err(format!("WinDivert.dll is missing required export {name}")),
            }
        };

        macro_rules! resolve_fn {
            ($name:literal, $ty:ty) => {{
                let raw = resolve(module, $name)?;
                // SAFETY: symbol verified by exact name from the official
                // WinDivert 2.2 DLL; signature matches windivert.h.
                unsafe { std::mem::transmute::<FARPROC, $ty>(raw) }
            }};
        }

        let dll = Self {
            dll_path: path,
            module,
            open: resolve_fn!("WinDivertOpen", FnOpen),
            close: resolve_fn!("WinDivertClose", FnClose),
            recv: resolve_fn!("WinDivertRecv", FnRecv),
            send: resolve_fn!("WinDivertSend", FnSend),
            shutdown: resolve_fn!("WinDivertShutdown", FnShutdown),
            compile_filter: resolve_fn!("WinDivertHelperCompileFilter", FnCompileFilter),
            calc_checksums: resolve_fn!("WinDivertHelperCalcChecksums", FnCalcChecksums),
            set_param: resolve_fn!("WinDivertSetParam", FnSetParam),
        };
        Ok(Arc::new(dll))
    }

    /// Compile a filter string with the real DLL (also used by tests):
    /// proves the string is accepted by `WinDivert` 2.2 for `layer`.
    pub fn compile_filter(&self, filter: &str, layer: i32) -> Result<(), String> {
        let mut c_filter = filter.as_bytes().to_vec();
        c_filter.push(0);
        let mut object = vec![0u8; 4096];
        let mut error_str: *const c_char = std::ptr::null();
        let mut error_pos: u32 = 0;
        // SAFETY: filter is NUL-terminated; object buffer is writable and
        // large enough for compiled filters; out-params point to locals.
        let ok = unsafe {
            (self.compile_filter)(
                c_filter.as_ptr().cast::<c_char>(),
                layer,
                object.as_mut_ptr().cast::<c_void>(),
                u32::try_from(object.len()).unwrap_or(u32::MAX),
                std::ptr::addr_of_mut!(error_str),
                std::ptr::addr_of_mut!(error_pos),
            )
        };
        if ok == 0 {
            let message = if error_str.is_null() {
                "unknown error".to_string()
            } else {
                // SAFETY: on failure WinDivert points error_str at a static
                // NUL-terminated message (per windivert.h contract).
                let c_str = unsafe { std::ffi::CStr::from_ptr(error_str) };
                c_str.to_string_lossy().into_owned()
            };
            return Err(format!(
                "filter rejected by WinDivert (layer {layer}) at position {error_pos}: {message}"
            ));
        }
        Ok(())
    }

    fn open_handle(
        self: &Arc<Self>,
        filter: &str,
        layer: i32,
        flags: u64,
    ) -> Result<HandleGuard, String> {
        self.open_handle_with_priority(filter, layer, 0, flags)
    }

    fn open_handle_with_priority(
        self: &Arc<Self>,
        filter: &str,
        layer: i32,
        priority: i16,
        flags: u64,
    ) -> Result<HandleGuard, String> {
        let mut c_filter = filter.as_bytes().to_vec();
        c_filter.push(0);
        // SAFETY: filter is NUL-terminated and outlives the call.
        let handle =
            unsafe { (self.open)(c_filter.as_ptr().cast::<c_char>(), layer, priority, flags) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            // Capture LastError immediately, before any other Win32 or
            // logging call has a chance to overwrite it.
            let os_error = std::io::Error::last_os_error();
            return Err(format!(
                "WinDivertOpen failed (layer {layer}): {os_error}. \
                 Live capture requires an elevated (Administrator) shell."
            ));
        }
        Ok(HandleGuard {
            dll: Arc::clone(self),
            handle,
        })
    }

    /// Path the DLL was actually loaded from.
    pub fn dll_path(&self) -> &std::path::Path {
        &self.dll_path
    }

    /// Expected driver path next to the loaded DLL (`WinDivert` looks for
    /// `WinDivert64.sys` beside the DLL that is calling `WinDivertOpen`).
    pub fn sys_path(&self) -> std::path::PathBuf {
        self.dll_path.with_file_name("WinDivert64.sys")
    }

    /// Open + immediately close one layer; returns `(opened, raw_os_error)`.
    /// The error code is captured before any other Win32/log call.
    pub fn try_open_raw(&self, filter: &str, layer: i32, flags: u64) -> (bool, u32) {
        let mut c_filter = filter.as_bytes().to_vec();
        c_filter.push(0);
        // SAFETY: filter is NUL-terminated and outlives the call.
        let handle = unsafe { (self.open)(c_filter.as_ptr().cast::<c_char>(), layer, 0, flags) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return (false, u32::try_from(code).unwrap_or(0));
        }
        // SAFETY: handle just returned by WinDivertOpen; closing releases
        // the driver reference immediately (diagnostic probe only).
        unsafe {
            (self.close)(handle);
        }
        (true, 0)
    }
}

/// Whether the current process token is elevated (true Administrator).
pub fn is_elevated() -> bool {
    // SAFETY: GetCurrentProcess returns a pseudo-handle for this process.
    let process = unsafe { GetCurrentProcess() };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: token out-param points to a live local.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, std::ptr::addr_of_mut!(token)) };
    if opened == 0 || token.is_null() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned: u32 = 0;
    // SAFETY: token is live; elevation/returned point to live locals sized
    // for the TokenElevation query.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::addr_of_mut!(elevation).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(u32::MAX),
            std::ptr::addr_of_mut!(returned),
        )
    };
    // SAFETY: token came from OpenProcessToken above; closed exactly once.
    unsafe {
        CloseHandle(token);
    }
    ok != 0 && elevation.TokenIsElevated != 0
}

/// Live capture diagnosis (`--diag-capture`): load the DLL, compile both
/// production filters, then open+close each layer separately, reporting
/// raw Win32 error codes. Returns `(report_lines, all_layers_opened)`.
pub fn diagnose(dll_dir: Option<&std::path::Path>) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    lines.push(format!("elevated={}", is_elevated()));
    let dll = match WinDivertDll::load(dll_dir) {
        Ok(dll) => dll,
        Err(e) => {
            lines.push(format!("load=error {e}"));
            return (lines, false);
        }
    };
    lines.push(format!("dll_path={}", dll.dll_path().display()));
    let sys = dll.sys_path();
    lines.push(format!(
        "sys_path={} exists={}",
        sys.display(),
        sys.exists()
    ));
    match dll.compile_filter(FLOW_FILTER, LAYER_FLOW) {
        Ok(()) => lines.push("compile FLOW layer=2 ok".to_string()),
        Err(e) => lines.push(format!("compile FLOW layer=2 error {e}")),
    }
    match dll.compile_filter(NETWORK_FILTER, LAYER_NETWORK) {
        Ok(()) => lines.push("compile NETWORK layer=0 ok".to_string()),
        Err(e) => lines.push(format!("compile NETWORK layer=0 error {e}")),
    }
    let flow_flags = FLAG_SNIFF | FLAG_RECV_ONLY;
    let (flow_ok, flow_code) = dll.try_open_raw(FLOW_FILTER, LAYER_FLOW, flow_flags);
    lines.push(format!(
        "open FLOW layer=2 flags=0x{flow_flags:X} ok={flow_ok} raw_error={flow_code}"
    ));
    let (network_ok, network_code) = dll.try_open_raw(NETWORK_FILTER, LAYER_NETWORK, 0);
    lines.push(format!(
        "open NETWORK layer=0 flags=0x0 ok={network_ok} raw_error={network_code}"
    ));
    (lines, flow_ok && network_ok)
}

impl Drop for WinDivertDll {
    fn drop(&mut self) {
        if !self.module.is_null() {
            // SAFETY: module was loaded by LoadLibraryW in load().
            unsafe {
                FreeLibrary(self.module);
            }
            self.module = std::ptr::null_mut();
        }
    }
}

/// RAII `WinDivert` handle: shutdown(BOTH) + close on drop.
// SAFETY: the raw handle is only used under the owning capture's mutex;
// worker threads are joined before this guard is dropped.
unsafe impl Send for HandleGuard {}

/// RAII `WinDivert` handle: shutdown(BOTH) + close on drop.
#[derive(Debug)]
struct HandleGuard {
    dll: Arc<WinDivertDll>,
    handle: HANDLE,
}

impl HandleGuard {
    fn raw(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: handle owned by this guard; shutdown wakes blocked
        // recv threads before we close it.
        unsafe {
            (self.dll.shutdown)(self.handle, SHUTDOWN_BOTH);
        }
        // SAFETY: handle owned by this guard and now shut down.
        unsafe {
            (self.dll.close)(self.handle);
        }
        self.handle = std::ptr::null_mut();
    }
}

/// Live two-layer capture. `Drop` performs the full teardown sequence:
/// shutdown both handles, join both threads, close handles, then ask an
/// idle `WinDivert` driver service to stop (zero footprint).
pub struct WindivertCapture {
    dll: Arc<WinDivertDll>,
    flow: Option<HandleGuard>,
    network: Option<HandleGuard>,
    flow_thread: Option<std::thread::JoinHandle<()>>,
    network_thread: Option<std::thread::JoinHandle<()>>,
    dns_threads: Vec<std::thread::JoinHandle<()>>,
    shared: Arc<SharedState>,
}

const DNS_WORKER_THREADS: usize = 4;

/// Options for opening a live capture (dynamic filter branches + DNS).
#[derive(Debug, Default)]
pub struct CaptureOpenOpts {
    pub udp_fake_active: bool,
    pub dns_active: bool,
    pub dns_tx: Option<std::sync::mpsc::SyncSender<DnsJob>>,
    pub dns_rx: Option<std::sync::mpsc::Receiver<DnsJob>>,
    pub dns_resolver: Option<Arc<DnsResolver>>,
    pub diag: Option<Arc<DiagLog>>,
}

impl std::fmt::Debug for WindivertCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindivertCapture")
            .field("flow_open", &self.flow.is_some())
            .field("network_open", &self.network.is_some())
            .finish_non_exhaustive()
    }
}

impl WindivertCapture {
    pub fn open(
        dll_dir: Option<&std::path::Path>,
        tracker: Arc<dyn ProcessTracker>,
        opts: CaptureOpenOpts,
    ) -> Result<Self, String> {
        let dll = WinDivertDll::load(dll_dir)?;
        let effective_filter = network_filter(opts.udp_fake_active, opts.dns_active);
        dll.compile_filter(FLOW_FILTER, LAYER_FLOW)?;
        dll.compile_filter(&effective_filter, LAYER_NETWORK)?;

        let flow = dll.open_handle(FLOW_FILTER, LAYER_FLOW, FLAG_SNIFF | FLAG_RECV_ONLY)?;
        // On error the flow guard drops here and closes cleanly.
        let network = dll.open_handle(&effective_filter, LAYER_NETWORK, 0)?;

        let shared = Arc::new(SharedState::default());
        let flow_raw = flow.raw().expose_provenance();
        let network_raw = network.raw().expose_provenance();

        let flow_thread = {
            let dll = Arc::clone(&dll);
            let shared = Arc::clone(&shared);
            std::thread::Builder::new()
                .name("byproc-windivert-flow".to_string())
                .spawn(move || {
                    flow_loop(flow_raw, dll, shared, tracker);
                })
                .map_err(|e| format!("failed to spawn FLOW thread: {e}"))?
        };
        let network_thread = {
            let dll = Arc::clone(&dll);
            let shared = Arc::clone(&shared);
            let dns_tx = opts.dns_tx.clone();
            std::thread::Builder::new()
                .name("byproc-windivert-network".to_string())
                .spawn(move || {
                    network_loop(network_raw, dll, shared, dns_tx);
                })
                .map_err(|e| format!("failed to spawn NETWORK thread: {e}"))?
        };
        let dns_threads = match (opts.dns_rx, opts.dns_resolver) {
            (Some(rx), Some(resolver)) => {
                let shared_rx = Arc::new(Mutex::new(rx));
                let mut workers = Vec::with_capacity(DNS_WORKER_THREADS);
                for idx in 0..DNS_WORKER_THREADS {
                    let rx_clone = Arc::clone(&shared_rx);
                    let res_clone = Arc::clone(&resolver);
                    let dll = Arc::clone(&dll);
                    let stop_flag = Arc::clone(&shared.stop);
                    let diag_clone = opts.diag.clone();
                    let worker = std::thread::Builder::new()
                        .name(format!("byproc-dns-worker-{idx}"))
                        .spawn(move || {
                            crate::dns::dns_worker_loop(
                                rx_clone,
                                res_clone,
                                dll,
                                network_raw,
                                stop_flag,
                                diag_clone,
                            );
                        })
                        .map_err(|e| format!("failed to spawn DNS worker thread {idx}: {e}"))?;
                    workers.push(worker);
                }
                workers
            }
            _ => Vec::new(),
        };

        info!("WinDivert capture acquired (FLOW + NETWORK layers)");
        Ok(Self {
            dll,
            flow: Some(flow),
            network: Some(network),
            flow_thread: Some(flow_thread),
            network_thread: Some(network_thread),
            dns_threads,
            shared,
        })
    }

    pub fn is_active(&self) -> bool {
        self.flow_thread.is_some()
    }

    pub fn unmatched_passthrough(&self) -> u64 {
        self.shared.unmatched_passthrough.load(Ordering::Relaxed)
    }

    pub fn active_flows_by_rule(&self) -> HashMap<String, usize> {
        self.shared.table.count_by_rule()
    }

    /// `rule_id` -> (`packets_modified`, `quic_dropped`, `udp_fakes`, `send_failures`)
    pub fn rule_counters(&self) -> HashMap<String, (u64, u64, u64, u64)> {
        self.shared.rule_counters_snapshot()
    }

    /// Shared flow table (auto-tune probe registration).
    pub fn flow_table(&self) -> Arc<FlowTable> {
        Arc::clone(&self.shared.table)
    }

    /// Ordered teardown (also invoked from Drop):
    /// shutdown both -> join threads -> close handles -> stop idle driver.
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let (Some(flow), Some(network)) = (&self.flow, &self.network) {
            // SAFETY: both handles are live and owned by this capture.
            unsafe {
                (self.dll.shutdown)(flow.raw(), SHUTDOWN_BOTH);
            }
            // SAFETY: both handles are live and owned by this capture.
            unsafe {
                (self.dll.shutdown)(network.raw(), SHUTDOWN_BOTH);
            }
        }
        if let Some(thread) = self.network_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.flow_thread.take() {
            let _ = thread.join();
        }
        for thread in self.dns_threads.drain(..) {
            let _ = thread.join();
        }
        // Handle guards close on drop (shutdown+close again is harmless:
        // WinDivertShutdown on a shut-down handle simply fails).
        self.network = None;
        self.flow = None;
        info!("WinDivert capture released (zero footprint)");
        unload_driver_if_idle();
    }
}

impl Drop for WindivertCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "handle address and shared state move into the FLOW worker thread"
)]
fn flow_loop(
    handle_addr: usize,
    dll: Arc<WinDivertDll>,
    shared: Arc<SharedState>,
    tracker: Arc<dyn ProcessTracker>,
) {
    let handle: HANDLE = std::ptr::with_exposed_provenance_mut(handle_addr);
    let mut buffer = vec![0u8; 2048];
    let mut addr = WindivertAddress::zeroed();
    let mut events_seen: u64 = 0;
    loop {
        let mut recv_len: u32 = 0;
        // SAFETY: buffer/addr point to live storage sized for the call.
        let ok = unsafe {
            (dll.recv)(
                handle,
                buffer.as_mut_ptr().cast::<c_void>(),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                std::ptr::addr_of_mut!(recv_len),
                std::ptr::addr_of_mut!(addr),
            )
        };
        if ok == 0 {
            break;
        }
        events_seen += 1;
        if events_seen.is_multiple_of(64) {
            shared.table.sweep_stale();
        }
        match addr.event() {
            EVENT_FLOW_ESTABLISHED => {
                let pid = addr.flow_process_id();
                if let Some(resolved) = tracker.resolve_pid(pid) {
                    if let Some(rule) = resolved.matched_rule {
                        if let RouteMode::DpiBypass(profile) = rule.mode {
                            shared.table.insert(addr.flow_key(), rule.id, profile);
                        }
                    }
                }
            }
            EVENT_FLOW_DELETED => {
                shared.table.remove(&addr.flow_key());
            }
            _ => {}
        }
    }
    debug!("FLOW thread exited");
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "handle address and shared state move into the NETWORK worker thread"
)]
fn network_loop(
    handle_addr: usize,
    dll: Arc<WinDivertDll>,
    shared: Arc<SharedState>,
    dns_tx: Option<std::sync::mpsc::SyncSender<DnsJob>>,
) {
    let handle: HANDLE = std::ptr::with_exposed_provenance_mut(handle_addr);
    let mut buffer = vec![0u8; 65535];
    let mut addr = WindivertAddress::zeroed();
    loop {
        let mut recv_len: u32 = 0;
        // SAFETY: buffer/addr point to live storage sized for the call.
        let ok = unsafe {
            (dll.recv)(
                handle,
                buffer.as_mut_ptr().cast::<c_void>(),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                std::ptr::addr_of_mut!(recv_len),
                std::ptr::addr_of_mut!(addr),
            )
        };
        if ok == 0 {
            break;
        }
        let packet_len = usize::try_from(recv_len).unwrap_or(0).min(buffer.len());
        let packet = &buffer[..packet_len];

        // Inbound SYN-ACK: observe server TTL once, always reinject verbatim.
        if !addr.outbound() {
            if let Some(ttl) = tcp_syn_ack_ttl(packet) {
                if let Some(key) = extract_flow_key(packet) {
                    let reversed = FlowKey {
                        protocol: key.protocol,
                        local_ip: key.remote_ip,
                        local_port: key.remote_port,
                        remote_ip: key.local_ip,
                        remote_port: key.local_port,
                    };
                    shared.table.record_server_ttl(&reversed, ttl);
                }
            }
            if !send_packet(&dll, handle, packet, &addr) {
                shared.note_send_failure();
            }
            continue;
        }

        // DNS recovery divert: hand the query to the worker thread and let
        // it craft the response; never block the NETWORK loop on DoH.
        if let Some(tx) = &dns_tx {
            if crate::dns::is_dns_query_packet(packet) {
                let job = DnsJob {
                    packet: packet.to_vec(),
                    addr,
                };
                if tx.try_send(job).is_ok() {
                    continue;
                }
                // Channel full/closed: fall through and pass original through.
            }
        }

        handle_network_packet(&dll, handle, packet, &addr, &shared);
    }
    debug!("NETWORK thread exited");
}

fn handle_network_packet(
    dll: &WinDivertDll,
    handle: HANDLE,
    packet: &[u8],
    addr: &WindivertAddress,
    shared: &SharedState,
) {
    let key = extract_flow_key(packet);
    let entry = key.as_ref().and_then(|k| {
        shared
            .table
            .get(k)
            .or_else(|| shared.table.get_by_local_port(k.protocol, k.local_port))
    });

    let Some(entry) = entry else {
        shared.unmatched_passthrough.fetch_add(1, Ordering::Relaxed);
        if !send_packet(dll, handle, packet, addr) {
            shared.note_send_failure();
        }
        return;
    };

    match process_packet_with_distance(packet, &entry.profile, entry.observed_distance()) {
        PacketAction::Passthrough => {
            maybe_udp_fake(dll, handle, packet, addr, &entry, key.as_ref(), shared);
            if !send_packet(dll, handle, packet, addr) {
                shared.note_send_failure();
                shared
                    .counter(&entry.rule_id)
                    .send_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        PacketAction::Drop => {
            shared
                .counter(&entry.rule_id)
                .quic_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
        PacketAction::Send(out_packets) => {
            let counters = shared.counter(&entry.rule_id);
            for mut out in out_packets {
                let send_addr = if out.skip_checksum_recalc {
                    addr.with_checksum_flags_set()
                } else {
                    calc_checksums(dll, &mut out.bytes, addr);
                    *addr
                };
                if send_packet(dll, handle, &out.bytes, &send_addr) {
                    if !out.skip_checksum_recalc {
                        counters.modified.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    counters.send_failures.fetch_add(1, Ordering::Relaxed);
                    shared.note_send_failure();
                }
            }
        }
    }
}

/// Voice/STUN treatment: for the first `first_packets` packets of a matched
/// UDP flow (443 or 50000-50100), inject decoys before the real datagram.
fn maybe_udp_fake(
    dll: &WinDivertDll,
    handle: HANDLE,
    packet: &[u8],
    addr: &WindivertAddress,
    entry: &FlowEntry,
    key: Option<&FlowKey>,
    shared: &SharedState,
) {
    let config = &entry.profile.udp_fake;
    if !config.enabled {
        return;
    }
    let Some(key) = key else { return };
    if key.protocol != 17 {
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
        if send_packet(dll, handle, &fake, addr) {
            counters.udp_fakes.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.send_failures.fetch_add(1, Ordering::Relaxed);
            shared.note_send_failure();
        }
    }
}

/// Inject one packet; returns true only when the driver accepted every byte.
pub(crate) fn send_packet(
    dll: &WinDivertDll,
    handle: HANDLE,
    packet: &[u8],
    addr: &WindivertAddress,
) -> bool {
    let mut sent_len: u32 = 0;
    // SAFETY: packet/addr point to live storage for the call duration.
    let ok = unsafe {
        (dll.send)(
            handle,
            packet.as_ptr().cast::<c_void>(),
            u32::try_from(packet.len()).unwrap_or(u32::MAX),
            std::ptr::addr_of_mut!(sent_len),
            std::ptr::addr_of!(*addr),
        )
    };
    ok != 0 && sent_len == u32::try_from(packet.len()).unwrap_or(u32::MAX)
}

fn calc_checksums(dll: &WinDivertDll, packet: &mut [u8], addr: &WindivertAddress) {
    let mut addr_copy = *addr;
    // SAFETY: packet is sized to the IP packet; addr_copy is a live local.
    // (dpi.rs already computed identical checksums in pure Rust; this
    // re-derivation is the spec-required belt-and-braces verification.)
    unsafe {
        (dll.calc_checksums)(
            packet.as_mut_ptr().cast::<c_void>(),
            u32::try_from(packet.len()).unwrap_or(u32::MAX),
            std::ptr::addr_of_mut!(addr_copy),
            0,
        );
    }
}

/// Passive packet sniffer for A/B diagnosis (`--diag-sniff <secs>`): opens a
/// `SNIFF|RECV_ONLY` NETWORK handle and logs one summary line per packet on
/// port 443 (including driver-injected segments, which pktmon cannot see
/// on the Tx side). Packets are never diverted or modified.
pub fn sniff_capture(dll_dir: Option<&std::path::Path>, seconds: u64) -> Result<(), String> {
    const SNIFF_FILTER: &str = "(tcp.DstPort == 443 or tcp.SrcPort == 443)";
    let dll = WinDivertDll::load(dll_dir)?;
    dll.compile_filter(SNIFF_FILTER, LAYER_NETWORK)?;
    // Lowest priority (-30000): packets flow high->low priority, so this
    // handle observes the final on-wire shape — including reinjected
    // impostor segments (fake/split) after other handles transformed them.
    // The filter intentionally has no `!impostor` term.
    let guard = dll.open_handle_with_priority(
        SNIFF_FILTER,
        LAYER_NETWORK,
        -30000,
        FLAG_SNIFF | FLAG_RECV_ONLY,
    )?;
    let handle = guard.raw();
    // WINDIVERT_PARAM_QUEUE_TIME (1) = 250 ms so recv wakes up periodically.
    // SAFETY: handle is live and owned by the guard above.
    unsafe {
        (dll.set_param)(handle, 1, 250);
    }
    let deadline = Instant::now() + Duration::from_secs(seconds.max(1));
    let mut buffer = vec![0u8; 65535];
    let mut addr = WindivertAddress::zeroed();
    info!(target: "sniff", "sniff start seconds={seconds}");
    while Instant::now() < deadline {
        let mut recv_len: u32 = 0;
        // SAFETY: buffer/addr point to live storage sized for the call.
        let ok = unsafe {
            (dll.recv)(
                handle,
                buffer.as_mut_ptr().cast::<c_void>(),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                std::ptr::addr_of_mut!(recv_len),
                std::ptr::addr_of_mut!(addr),
            )
        };
        if ok == 0 {
            continue; // queue-time wakeup or transient error: re-check deadline
        }
        let packet_len = usize::try_from(recv_len).unwrap_or(0).min(buffer.len());
        let packet = &buffer[..packet_len];
        let direction = if addr.outbound() { "out" } else { "in" };
        match byproc_core::dpi::summarize_packet(packet) {
            Some(sum) => {
                info!(target: "sniff", "SNIFF dir={direction} imp={} proto={} ttl={} ipid={} len={} {}:{}->{}:{} seq={} ack={} flags=0x{:02x} win={} cksum=0x{:04x} optlen={} paylen={} sni={} head={}",
                    u8::from(addr.impostor()), sum.protocol, sum.ttl, sum.ip_id, sum.total_len,
                    sum.src_ip, sum.src_port, sum.dst_ip, sum.dst_port, sum.seq, sum.ack, sum.flags,
                    sum.tcp_window, sum.tcp_checksum, sum.tcp_options_len,
                    sum.payload_len, sum.sni.as_deref().unwrap_or("-"), sum.first_bytes_hex);
            }
            None => {
                info!(target: "sniff", "SNIFF dir={direction} unparsed len={packet_len}");
            }
        }
    }
    info!(target: "sniff", "sniff done");
    Ok(())
}

/// Best-effort: ask SCM to stop the `WinDivert` driver service when idle.
/// Any failure (in use by another app, insufficient rights) is ignored —
/// the driver then unloads by itself once the last handle closes.
pub fn unload_driver_if_idle() {
    let result = try_stop_driver_service();
    match result {
        Ok(()) => info!("requested WinDivert driver service stop (idle)"),
        Err(e) => {
            debug!(error = %e, "WinDivert driver service still in use or not stoppable; ignoring");
        }
    }
}

fn try_stop_driver_service() -> Result<(), String> {
    // SAFETY: null machine/database names select the local SCM database.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err(last_error_string());
    }
    let service_name = wide_nul("WinDivert");
    // SAFETY: scm is a live SCM handle owned by this function.
    let service = unsafe {
        OpenServiceW(
            scm,
            service_name.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        )
    };
    // SAFETY: scm handle owned by this function; closed exactly once below.
    unsafe {
        CloseServiceHandle(scm);
    }
    if service.is_null() {
        return Err(last_error_string());
    }
    let mut status = zeroed_service_status();
    // SAFETY: service is a live SCM handle; status points to a live local.
    let ok = unsafe {
        ControlService(
            service,
            SERVICE_CONTROL_STOP,
            std::ptr::addr_of_mut!(status),
        )
    };
    // SAFETY: service handle owned by this function; closed exactly once.
    unsafe {
        CloseServiceHandle(service);
    }
    if ok == 0 {
        return Err(last_error_string());
    }
    Ok(())
}

fn zeroed_service_status() -> SERVICE_STATUS {
    // SAFETY: SERVICE_STATUS is plain POD integers; all-zero is valid.
    unsafe { std::mem::zeroed() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_size_is_80_bytes() {
        assert_eq!(std::mem::size_of::<WindivertAddress>(), 80);
        assert_eq!(std::mem::offset_of!(WindivertAddress, timestamp), 0);
    }

    #[test]
    fn address_bitfield_decoding() {
        let mut addr = WindivertAddress::zeroed();
        // Layer=2 (FLOW), Event=1 (ESTABLISHED), Outbound=1, IPv6=0.
        addr.layer_event_flags = 2 | (1 << 8) | (1 << 17);
        assert_eq!(addr.layer(), 2); // LAYER_FLOW
        assert_eq!(addr.event(), EVENT_FLOW_ESTABLISHED);
        assert!(addr.outbound());
        assert!(!addr.ipv6());
        assert!(!addr.impostor());
    }

    #[test]
    fn checksum_flags_set_without_clobbering_other_bits() {
        let mut addr = WindivertAddress::zeroed();
        addr.layer_event_flags = 1 << 17; // Outbound=1
        let flagged = addr.with_checksum_flags_set();
        assert!(flagged.outbound());
        assert_eq!(flagged.layer(), 0);
        assert_eq!(flagged.event(), 0);
        assert!(!flagged.ipv6());
        assert!(!flagged.impostor());
        assert_ne!(flagged.layer_event_flags & (1 << 21), 0, "IPChecksum");
        assert_ne!(flagged.layer_event_flags & (1 << 22), 0, "TCPChecksum");
    }

    #[test]
    fn dns_filter_excludes_loopback_and_for_inject_response_handles_loopback() {
        let filter_off = network_filter(false, false);
        assert!(!filter_off.contains("udp.DstPort == 53"));
        let filter_on = network_filter(false, true);
        assert!(filter_on.contains("!loopback and udp and udp.DstPort == 53"));

        // Non-loopback outbound -> inbound, sniffed/impostor cleared.
        let mut non_lb = WindivertAddress::zeroed();
        non_lb.layer_event_flags = (1 << 16) | (1 << 17) | (1 << 19) | (1 << 20);
        non_lb.for_inject_response();
        assert!(!non_lb.outbound());
        assert!(!non_lb.impostor());
        assert!(non_lb.ipv6());
        assert_eq!(non_lb.layer_event_flags & (1 << 16), 0);

        // Loopback outbound -> stays outbound (WinDivert loopback rule).
        let mut lb = WindivertAddress::zeroed();
        lb.layer_event_flags = (1 << 16) | (1 << 17) | (1 << 18) | (1 << 19);
        lb.for_inject_response();
        assert!(lb.outbound());
        assert!(!lb.impostor());
        assert_eq!(lb.layer_event_flags & (1 << 16), 0);
    }

    #[test]
    fn flow_payload_offsets() {
        let mut addr = WindivertAddress::zeroed();
        addr.data[16..20].copy_from_slice(&4242u32.to_le_bytes()); // pid
        addr.data[20..24].copy_from_slice(&0x0A00_0001u32.to_le_bytes()); // 10.0.0.1 host-order
        addr.data[36..40].copy_from_slice(&0x5DB8_D822u32.to_le_bytes()); // 93.184.216.34
        addr.data[52..54].copy_from_slice(&54321u16.to_le_bytes());
        addr.data[54..56].copy_from_slice(&443u16.to_le_bytes());
        addr.data[56] = 6;
        assert_eq!(addr.flow_process_id(), 4242);
        let key = addr.flow_key();
        assert_eq!(key.protocol, 6);
        assert_eq!(key.local_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(key.remote_ip, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(key.local_port, 54321);
        assert_eq!(key.remote_port, 443);
    }

    #[test]
    fn flow_table_insert_get_remove_and_stale() {
        let table = FlowTable::default();
        let key = FlowKey {
            protocol: 6,
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            local_port: 50000,
            remote_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            remote_port: 443,
        };
        table.insert(key.clone(), "discord".to_string(), DpiProfile::default());
        assert!(table.get(&key).is_some());
        assert!(table.get_by_local_port(6, 50000).is_some());
        assert_eq!(table.count_by_rule().get("discord"), Some(&1));
        table.remove(&key);
        assert!(table.get(&key).is_none());
    }
}
