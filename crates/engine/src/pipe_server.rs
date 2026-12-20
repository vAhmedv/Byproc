//! Named-pipe IPC server (`\\.\pipe\byproc-ipc`).
//!
//! Security posture (critical): the engine runs elevated (admin /
//! `LocalSystem`) while the tray is an unprivileged interactive user. The
//! pipe therefore gets an explicit SDDL — SYSTEM and Administrators full
//! access, Interactive Users read/write, nobody else (in particular no
//! network clients: `PIPE_REJECT_REMOTE_CLIENTS` plus no `BUILTIN\Everyone`
//! entry). Without this the tray would get `ERROR_ACCESS_DENIED`.
//!
//! Robustness: one JSON object per line, hard 256 KB line limit, malformed
//! input answered with an error response — a broken or half-closed client
//! must never take the engine down.

use crate::runtime::EngineState;
use byproc_core::{decode_request, encode_response, IpcResponse, Request, Response};
use std::error::Error;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES,
};

/// Byte-mode with SYSTEM + Administrators full, Interactive Users rw.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

/// Hard cap for one JSON-lines request.
pub const MAX_LINE_BYTES: usize = 256 * 1024;

const ERROR_PIPE_CONNECTED: u32 = 535;

#[derive(Debug)]
pub struct PipeServer {
    pipe_name: String,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<std::thread::JoinHandle<()>>,
}

impl PipeServer {
    /// Start accepting connections on `pipe_name` in a background thread.
    pub fn start(state: Arc<EngineState>, pipe_name: &str) -> Result<Self, Box<dyn Error>> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_flag = Arc::clone(&stop_flag);
        let thread_name = pipe_name.to_string();
        let accept_thread = std::thread::Builder::new()
            .name("byproc-pipe-accept".to_string())
            .spawn(move || accept_loop(state, &thread_name, thread_flag))
            .map_err(|e| -> Box<dyn Error> { Box::new(e) })?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            stop_flag,
            accept_thread: Some(accept_thread),
        })
    }

    /// Stop accepting and join the accept thread. A dummy client
    /// connection wakes the blocking `ConnectNamedPipe`.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Wake the accept thread blocked in ConnectNamedPipe.
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe_name);
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// RAII owner for a security descriptor built from an SDDL string.
struct SecurityDescriptor {
    ptr: *mut c_void,
}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, Box<dyn Error>> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: wide is NUL-terminated; ptr receives an owned descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1, // SDDL_REVISION_1
                std::ptr::addr_of_mut!(ptr),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(Box::new(io::Error::last_os_error()));
        }
        Ok(Self { ptr })
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: ptr came from ConvertStringSecurityDescriptor*.
            unsafe {
                LocalFree(self.ptr);
            }
        }
    }
}

fn create_listener(pipe_name: &str, sd: &SecurityDescriptor) -> io::Result<HANDLE> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: sd.ptr,
        bInheritHandle: 0,
    };
    // SAFETY: all pointers reference live locals for the call duration;
    // the returned handle is owned by the caller.
    let handle = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            std::ptr::addr_of!(attributes),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(handle)
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "moved into the accept thread; cloned per client connection"
)]
fn accept_loop(state: Arc<EngineState>, pipe_name: &str, stop_flag: Arc<AtomicBool>) {
    let sd = match SecurityDescriptor::from_sddl(PIPE_SDDL) {
        Ok(sd) => sd,
        Err(e) => {
            error!(error = %e, "failed to build pipe SDDL; pipe server exiting");
            return;
        }
    };
    while !stop_flag.load(Ordering::SeqCst) {
        let listener = match create_listener(pipe_name, &sd) {
            Ok(h) => h,
            Err(e) => {
                warn!(error = %e, pipe = %pipe_name, "CreateNamedPipeW failed; retrying");
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
        };
        // SAFETY: listener is a fresh pipe instance handle.
        let connected = unsafe { ConnectNamedPipe(listener, std::ptr::null_mut()) };
        // SAFETY: GetLastError only reads thread-local error state.
        let last_error = unsafe { GetLastError() };
        if connected == 0 && last_error != ERROR_PIPE_CONNECTED {
            // SAFETY: handle still owned by this loop iteration.
            unsafe {
                CloseHandle(listener);
            }
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            continue;
        }
        if stop_flag.load(Ordering::SeqCst) {
            // Woken by our own dummy connection during shutdown.
            // SAFETY: handle still owned by this loop iteration.
            unsafe {
                CloseHandle(listener);
            }
            break;
        }
        // SAFETY: connected pipe handle transfers ownership to File.
        let file = unsafe { File::from_raw_handle(listener) };
        let client_state = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("byproc-pipe-client".to_string())
            .spawn(move || handle_client(file, client_state));
    }
    debug!("pipe accept loop exited");
}

enum LineRead {
    Line(String),
    TooLarge,
    Eof,
}

fn read_line_limited(reader: &mut BufReader<File>) -> io::Result<LineRead> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let (chunk, newline_found, eof) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                (Vec::new(), false, true)
            } else if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                (available[..=pos].to_vec(), true, false)
            } else {
                (available.to_vec(), false, false)
            }
        };
        let consumed = chunk.len();
        line.extend_from_slice(&chunk);
        reader.consume(consumed);
        if line.len() > MAX_LINE_BYTES {
            return Ok(LineRead::TooLarge);
        }
        if newline_found {
            return Ok(LineRead::Line(String::from_utf8_lossy(&line).into_owned()));
        }
        if eof {
            return Ok(if line.is_empty() {
                LineRead::Eof
            } else {
                LineRead::Line(String::from_utf8_lossy(&line).into_owned())
            });
        }
    }
}

/// Discard input until the end of the current line (or EOF), bounded so a
/// hostile client cannot make us read forever. Called before answering an
/// oversized request: replying while the client is still writing deadlocks
/// on a blocking pipe (server stops reading, client stops writing).
fn drain_to_newline(reader: &mut BufReader<File>) -> io::Result<()> {
    const MAX_DRAIN: usize = 8 * 1024 * 1024;
    let mut drained = 0usize;
    loop {
        let (consumed, done) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                (0, true)
            } else if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                (pos + 1, true)
            } else {
                (available.len(), false)
            }
        };
        drained += consumed;
        reader.consume(consumed);
        if done || drained > MAX_DRAIN {
            return Ok(());
        }
    }
}

fn write_response(writer: &mut File, id: u64, response: Response) -> bool {
    let envelope = IpcResponse { id, response };
    match encode_response(&envelope) {
        Ok(line) => writer.write_all(line.as_bytes()).is_ok(),
        Err(_) => false,
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "file and state are moved into the per-client worker thread"
)]
fn handle_client(file: File, state: Arc<EngineState>) {
    let Ok(mut writer) = file.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(8192, file);
    info!("pipe client connected");
    loop {
        match read_line_limited(&mut reader) {
            Ok(LineRead::Line(line)) => {
                if line.trim().is_empty() {
                    continue;
                }
                match decode_request(&line) {
                    Ok(envelope) => {
                        let is_shutdown = matches!(envelope.request, Request::Shutdown);
                        let response = state.handle_request(&envelope.request);
                        if !write_response(&mut writer, envelope.id, response) {
                            break;
                        }
                        if is_shutdown {
                            // Ack first, then trigger the shared shutdown.
                            state.request_shutdown();
                            break;
                        }
                    }
                    Err(e) => {
                        // Malformed input must never take the engine down:
                        // answer with an error (id 0 = unparseable) and
                        // keep serving this connection.
                        warn!(error = %e, "malformed IPC request");
                        let ok = write_response(
                            &mut writer,
                            0,
                            Response::Error {
                                message: format!("malformed request: {e}"),
                            },
                        );
                        if !ok {
                            break;
                        }
                    }
                }
            }
            Ok(LineRead::TooLarge) => {
                warn!("oversized IPC request rejected");
                // Drain the rest of the oversized line first: answering
                // while the client is still writing would deadlock.
                let _ = drain_to_newline(&mut reader);
                let _ = write_response(
                    &mut writer,
                    0,
                    Response::Error {
                        message: "request too large".to_string(),
                    },
                );
                break;
            }
            Ok(LineRead::Eof) | Err(_) => break,
        }
    }
    debug!("pipe client disconnected");
}
