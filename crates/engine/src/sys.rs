//! Minimal, isolated Win32 FFI for the live process tracker.
//!
//! Everything unsafe lives in this module. Handles are wrapped in RAII
//! guards so a forgotten close cannot leak kernel objects (fail-safe rule
//! from AGENTS.md). Only the features actually used are enabled on
//! `windows-sys` (see crates/engine/Cargo.toml).

use crate::tracker::SocketCounts;
use byproc_core::ProcessSnapshot;
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_BASIC_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

// Winsock address-family values (kept as literals to avoid enabling the
// whole Win32_Networking_WinSock feature surface for two constants).
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub exe_name: String,
}

#[derive(Debug, Default, Clone)]
pub struct ProcessDetails {
    /// Full image path, when the process lets us read it.
    pub path: Option<String>,
    /// Creation time in 100-ns ticks (FILETIME value) for PID-reuse checks.
    pub creation_ticks: Option<u64>,
}

/// RAII process handle: closed on drop, including panic unwinding.
struct ProcessHandle(HANDLE);

impl ProcessHandle {
    fn open(pid: u32) -> Option<Self> {
        // SAFETY: OpenProcess with a valid pid; null return checked.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: handle came from OpenProcess and is owned solely by self.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Enumerate processes via a Toolhelp snapshot (pid, parent pid, exe name).
/// Returns an empty vec if the snapshot cannot be taken.
pub fn enumerate_processes() -> Vec<RawProcessInfo> {
    let mut result = Vec::new();
    // SAFETY: snapshot flags are TH32CS_SNAPPROCESS with pid 0 (all processes).
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return result;
    }
    // SAFETY: PROCESSENTRY32W is plain data; all-zero is a valid value and
    // dwSize is set before the entry is handed to the API.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX);
    // SAFETY: entry is zeroed with dwSize set; Process32FirstW fills it.
    let mut ok = unsafe { Process32FirstW(snapshot, std::ptr::addr_of_mut!(entry)) };
    while ok != 0 {
        let exe_name = utf16_until_nul(&entry.szExeFile);
        result.push(RawProcessInfo {
            pid: entry.th32ProcessID,
            parent_pid: if entry.th32ParentProcessID == 0 {
                None
            } else {
                Some(entry.th32ParentProcessID)
            },
            exe_name,
        });
        // SAFETY: same initialized entry reused for the next record.
        ok = unsafe { Process32NextW(snapshot, std::ptr::addr_of_mut!(entry)) };
    }
    // SAFETY: snapshot handle owned by this function.
    unsafe {
        CloseHandle(snapshot);
    }
    result
}

fn utf16_until_nul(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Best-effort details for one pid. Protected processes (`ACCESS_DENIED`)
/// simply yield defaults; callers fall back to the exe name.
pub fn query_process_details(pid: u32) -> ProcessDetails {
    let mut details = ProcessDetails::default();
    let Some(handle) = ProcessHandle::open(pid) else {
        return details;
    };
    let mut buffer = vec![0u16; 32768];
    let mut size = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: handle is valid; buffer/length point to writable storage.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle.0,
            0,
            buffer.as_mut_ptr(),
            std::ptr::addr_of_mut!(size),
        )
    };
    if ok != 0 {
        // size is bounded by the API to at most buffer.len() on success.
        let size_usize = usize::try_from(size).unwrap_or(usize::MAX);
        details.path = Some(String::from_utf16_lossy(&buffer[..size_usize]));
    }
    let mut creation = zeroed_filetime();
    let mut exit_time = zeroed_filetime();
    let mut kernel_time = zeroed_filetime();
    let mut user_time = zeroed_filetime();
    // SAFETY: handle valid; all four out-params point to live locals.
    // (Passing NULL for the exit/kernel/user times access-violates on this
    // Windows build — locals are required, unused values are discarded.)
    let ok = unsafe {
        GetProcessTimes(
            handle.0,
            std::ptr::addr_of_mut!(creation),
            std::ptr::addr_of_mut!(exit_time),
            std::ptr::addr_of_mut!(kernel_time),
            std::ptr::addr_of_mut!(user_time),
        )
    };
    if ok != 0 {
        details.creation_ticks =
            Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime));
    }
    details
}

type FnNtQueryInformationProcess =
    unsafe extern "system" fn(HANDLE, i32, *mut c_void, u32, *mut u32) -> i32;

fn nt_query_information_process() -> Option<FnNtQueryInformationProcess> {
    static RESOLVED: OnceLock<Option<FnNtQueryInformationProcess>> = OnceLock::new();
    *RESOLVED.get_or_init(|| {
        let wide: Vec<u16> = "ntdll.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: wide is NUL-terminated and outlives the call; the module
        // is intentionally leaked (process-lifetime ntdll).
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return None;
        }
        let name = b"NtQueryInformationProcess\0";
        // SAFETY: module is the loaded ntdll; name is NUL-terminated.
        let proc = unsafe { GetProcAddress(module, name.as_ptr()) };
        proc.map(|_| {
            // SAFETY: symbol verified by exact name from ntdll; the
            // signature matches the documented NtQueryInformationProcess.
            unsafe {
                std::mem::transmute::<
                    windows_sys::Win32::Foundation::FARPROC,
                    FnNtQueryInformationProcess,
                >(proc)
            }
        })
    })
}

fn query_parent_via_ntquery(handle: HANDLE) -> Option<u32> {
    let nt_query = nt_query_information_process()?;
    // SAFETY: PROCESS_BASIC_INFORMATION is plain data; all-zero is valid.
    let mut info: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let mut returned: u32 = 0;
    // SAFETY: handle is a live limited-query process handle; info/returned
    // point to live locals sized for ProcessBasicInformation (class 0).
    let status = unsafe {
        nt_query(
            handle,
            0,
            std::ptr::addr_of_mut!(info).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<PROCESS_BASIC_INFORMATION>()).unwrap_or(u32::MAX),
            std::ptr::addr_of_mut!(returned),
        )
    };
    if status != 0 {
        return None;
    }
    let parent = u32::try_from(info.InheritedFromUniqueProcessId).ok()?;
    if parent == 0 {
        None
    } else {
        Some(parent)
    }
}

/// Fast single-process query (one `OpenProcess`): returns the snapshot and
/// the *actual* parent pid (via `NtQueryInformationProcess`), plus the
/// creation ticks. Used by the tracker's cache-miss fast path so a fresh
/// `FLOW_ESTABLISHED` pid resolves in well under a millisecond without a
/// full Toolhelp snapshot.
pub fn query_single_process(pid: u32) -> Option<(ProcessSnapshot, Option<u32>, Option<u64>)> {
    let handle = ProcessHandle::open(pid)?;
    let mut buffer = vec![0u16; 32768];
    let mut size = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: handle is valid; buffer/length point to writable storage.
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle.0,
            0,
            buffer.as_mut_ptr(),
            std::ptr::addr_of_mut!(size),
        )
    };
    let exe_path = if ok != 0 {
        PathBuf::from(String::from_utf16_lossy(
            &buffer[..usize::try_from(size).unwrap_or(0)],
        ))
    } else {
        PathBuf::new()
    };
    let exe_name = exe_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut creation = zeroed_filetime();
    let mut exit_time = zeroed_filetime();
    let mut kernel_time = zeroed_filetime();
    let mut user_time = zeroed_filetime();
    // SAFETY: handle valid; all four out-params point to live locals.
    let times_ok = unsafe {
        GetProcessTimes(
            handle.0,
            std::ptr::addr_of_mut!(creation),
            std::ptr::addr_of_mut!(exit_time),
            std::ptr::addr_of_mut!(kernel_time),
            std::ptr::addr_of_mut!(user_time),
        )
    };
    let creation_ticks = if times_ok != 0 {
        Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
    } else {
        None
    };
    let parent_pid = query_parent_via_ntquery(handle.0);
    Some((
        ProcessSnapshot {
            pid,
            parent_pid,
            exe_name,
            exe_path,
        },
        parent_pid,
        creation_ticks,
    ))
}

fn zeroed_filetime() -> FILETIME {
    // SAFETY: FILETIME is plain POD integers; all-zero is a valid value.
    unsafe { std::mem::zeroed() }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(arr)
}

/// Fetch one extended IP table (two-pass sizing). Empty on any failure.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "selects between the TCP and UDP Win32 table APIs; call sites pair it with the row-layout constants"
)]
fn fetch_ip_table(tcp: bool, address_family: u32) -> Vec<u8> {
    let mut size: u32 = 0;
    // SAFETY (both branches): null buffer with size pointer is the
    // documented sizing call; size points to writable storage.
    let rc = if tcp {
        // SAFETY: see above.
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(size),
                0,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    } else {
        // SAFETY: see above.
        unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                std::ptr::addr_of_mut!(size),
                0,
                address_family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        }
    };
    if size == 0 {
        return Vec::new();
    }
    let _ = rc; // first call is expected to report ERROR_INSUFFICIENT_BUFFER
    let mut buffer = vec![0u8; usize::try_from(size).unwrap_or(0)];
    // SAFETY (both branches): buffer is size bytes and writable for the
    // call duration; size points to writable storage.
    let rc = if tcp {
        // SAFETY: see above.
        unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast::<c_void>(),
                std::ptr::addr_of_mut!(size),
                0,
                address_family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    } else {
        // SAFETY: see above.
        unsafe {
            GetExtendedUdpTable(
                buffer.as_mut_ptr().cast::<c_void>(),
                std::ptr::addr_of_mut!(size),
                0,
                address_family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        }
    };
    if rc != 0 {
        return Vec::new();
    }
    buffer
}

/// Count TCP/UDP endpoints per owning pid across IPv4+IPv6 tables.
///
/// Row layouts (documented `MIB` owner-pid structs):
/// - `TCPv4` (24B): `state@0`, `localAddr@4`, `localPort@8`, `remoteAddr@12`,
///   `remotePort@16`, `pid@20`. State 12 (`DELETE_TCB`) is not counted.
/// - `TCPv6` (56B): `state@0`, `localAddr@4..20`, `scope@20`, `localPort@24`,
///   `remoteAddr@28..44`, `scope@44`, `remotePort@48`, `pid@52`.
/// - `UDPv4` (12B): `localAddr@0`, `localPort@4`, `pid@8`.
/// - `UDPv6` (28B): `localAddr@0..16`, `scope@16`, `localPort@20`, `pid@24`.
pub fn socket_owner_counts() -> HashMap<u32, SocketCounts> {
    let mut counts: HashMap<u32, SocketCounts> = HashMap::new();
    for address_family in [AF_INET, AF_INET6] {
        let (tcp_row_size, tcp_pid_offset) = if address_family == AF_INET {
            (24usize, 20usize)
        } else {
            (56usize, 52usize)
        };
        let tcp_table = fetch_ip_table(true, address_family);
        if tcp_table.len() >= 4 {
            let row_count = usize::try_from(read_u32_le(&tcp_table, 0)).unwrap_or(0);
            for i in 0..row_count {
                let offset = 4 + i * tcp_row_size;
                if offset + tcp_row_size > tcp_table.len() {
                    break;
                }
                let state = read_u32_le(&tcp_table, offset);
                if state == 12 {
                    continue; // MIB_TCP_STATE_DELETE_TCB
                }
                let pid = read_u32_le(&tcp_table, offset + tcp_pid_offset);
                counts.entry(pid).or_default().tcp += 1;
            }
        }

        let (udp_row_size, udp_pid_offset) = if address_family == AF_INET {
            (12usize, 8usize)
        } else {
            (28usize, 24usize)
        };
        let udp_table = fetch_ip_table(false, address_family);
        if udp_table.len() >= 4 {
            let row_count = usize::try_from(read_u32_le(&udp_table, 0)).unwrap_or(0);
            for i in 0..row_count {
                let offset = 4 + i * udp_row_size;
                if offset + udp_row_size > udp_table.len() {
                    break;
                }
                let pid = read_u32_le(&udp_table, offset + udp_pid_offset);
                counts.entry(pid).or_default().udp += 1;
            }
        }
    }
    counts
}
