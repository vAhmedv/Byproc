//! Unix Domain Socket IPC server (`/run/byproc/byproc.sock`).
//!
//! Mirrors Windows `pipe_server::PipeServer` with identical JSON-lines
//! framing, 256 KB per-line cap, and fail-safe cleanup:
//! - Creates the parent directory with `0755` if missing, binds the socket,
//!   and restricts socket permissions to `0660` (owner + group).
//! - On `Drop` / shutdown, flips `stop_flag`, wakes the blocking `accept()`
//!   with a short self-connect, joins the thread, and unlinks the socket file.

use crate::runtime::EngineState;
use byproc_core::{
    decode_request, decode_response, encode_request, encode_response, IpcRequest, IpcResponse,
    Request, Response,
};
use std::error::Error;
use std::ffi::CString;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{debug, error, info, warn};

/// Hard cap for one JSON-lines request (matches Windows `pipe_server`).
pub const MAX_LINE_BYTES: usize = 256 * 1024;

#[derive(Debug)]
pub struct PipeServer {
    socket_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<std::thread::JoinHandle<()>>,
}

impl PipeServer {
    /// Bind `socket_path` and accept client connections in a background thread.
    pub fn start(state: Arc<EngineState>, socket_path: &str) -> Result<Self, Box<dyn Error>> {
        let path = PathBuf::from(socket_path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Remove stale socket file left behind by an ungraceful crash.
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)?;
        restrict_socket_mode(&path);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_flag = Arc::clone(&stop_flag);
        let thread_path = path.clone();
        let accept_thread = std::thread::Builder::new()
            .name("byproc-unix-ipc".to_string())
            .spawn(move || accept_loop(listener, state, &thread_path, thread_flag))
            .map_err(|e| -> Box<dyn Error> { Box::new(e) })?;
        Ok(Self {
            socket_path: path,
            stop_flag,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Wake blocking accept() cleanly.
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn restrict_socket_mode(path: &Path) {
    let Some(s) = path.to_str() else {
        return;
    };
    let Ok(cpath) = CString::new(s) else {
        return;
    };
    // SAFETY: cpath is NUL-terminated UTF-8 pointing to the freshly bound socket.
    let rc = unsafe { libc::chmod(cpath.as_ptr(), 0o660) };
    if rc != 0 {
        warn!(path = %path.display(), "chmod(0660) on IPC socket failed");
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "accept thread owns listener, engine state and stop flag"
)]
fn accept_loop(
    listener: UnixListener,
    state: Arc<EngineState>,
    path: &Path,
    stop: Arc<AtomicBool>,
) {
    info!(socket = %path.display(), "unix IPC server listening");
    for incoming in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match incoming {
            Ok(stream) => {
                let conn_state = Arc::clone(&state);
                let _ = std::thread::Builder::new()
                    .name("byproc-unix-client".to_string())
                    .spawn(move || handle_client(stream, &conn_state));
            }
            Err(e) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                error!(error = %e, "unix IPC accept error");
            }
        }
    }
    debug!("unix IPC accept loop exited");
}

fn handle_client(stream: UnixStream, state: &Arc<EngineState>) {
    let Ok(write_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut writer = write_half;
    let mut line = String::new();
    loop {
        line.clear();
        match read_line_capped(&mut reader, &mut line, MAX_LINE_BYTES) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let _ = write_response(
                    &mut writer,
                    0,
                    Response::Error {
                        message: "request line exceeds 256 KB limit".to_string(),
                    },
                );
                break;
            }
            Err(e) => {
                debug!(error = %e, "unix IPC client read ended");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (id, response, is_shutdown) = match decode_request(trimmed) {
            Ok(req) => {
                let is_shutdown = matches!(req.request, Request::Shutdown);
                let resp = state.handle_request(&req.request);
                (req.id, resp, is_shutdown)
            }
            Err(e) => (
                0,
                Response::Error {
                    message: format!("invalid request: {e}"),
                },
                false,
            ),
        };
        if write_response(&mut writer, id, response).is_err() {
            break;
        }
        if is_shutdown {
            state.request_shutdown();
            break;
        }
    }
}

fn read_line_capped<R: BufRead>(reader: &mut R, out: &mut String, cap: usize) -> io::Result<usize> {
    let mut total = 0usize;
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        let nl = available.iter().position(|&b| b == b'\n');
        let take = nl.map_or(available.len(), |idx| idx + 1);
        total = total.saturating_add(take);
        if total > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC line exceeds cap",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if nl.is_some() {
            break;
        }
    }
    if buf.is_empty() {
        return Ok(0);
    }
    let decoded = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPC request is not UTF-8"))?;
    let len = decoded.len();
    out.push_str(&decoded);
    Ok(len)
}

fn write_response<W: Write>(writer: &mut W, id: u64, response: Response) -> io::Result<()> {
    let env = IpcResponse { id, response };
    let encoded = encode_response(&env).map_err(|e| io::Error::other(e.to_string()))?;
    writer.write_all(encoded.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Send one JSON-lines IPC request over the Unix Domain Socket and return the
/// decoded response. Used by the built-in CLI flags (`--status`, `--autotune`, etc.).
pub fn send_cli_request(socket_path: &str, request: Request) -> Result<Response, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("cannot connect to {socket_path}: {e}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let req = IpcRequest { id: 1, request };
    let encoded = encode_request(&req).map_err(|e| format!("encode error: {e}"))?;
    stream
        .write_all(encoded.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("IPC write failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = read_line_capped(&mut reader, &mut line, MAX_LINE_BYTES)
        .map_err(|e| format!("IPC read failed: {e}"))?;
    if n == 0 {
        return Err("engine closed connection without replying".to_string());
    }
    let env = decode_response(line.trim()).map_err(|e| format!("decode error: {e}"))?;
    Ok(env.response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_line_capped_enforces_limit_and_handles_newlines() {
        let input = b"{\"ok\":true}\n";
        let mut cursor = io::Cursor::new(&input[..]);
        let mut out = String::new();
        let n = read_line_capped(&mut cursor, &mut out, 64).expect("read fits cap");
        assert_eq!(n, input.len());
        assert_eq!(out, "{\"ok\":true}\n");

        let mut too_big = io::Cursor::new(&input[..]);
        let mut out2 = String::new();
        assert!(read_line_capped(&mut too_big, &mut out2, 4).is_err());
    }
}
