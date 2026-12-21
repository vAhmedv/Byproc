//! Named-pipe client to the engine.
//!
//! Live protocol (JSON-lines over `\\.\pipe\byproc-ipc`): requests are
//! written with incrementing ids, responses matched by id. Connection
//! establishment honors a timeout (`WaitNamedPipeW`) and the poll loop
//! reconnects with exponential backoff (500 ms → 5 s), so a dead engine
//! costs ~0% CPU and the tray never crashes when the engine is down.

use byproc_core::{
    decode_response, encode_request, IpcRequest, Request, Response, ENGINE_PIPE_NAME,
};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;
use tracing::{debug, warn};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Connected,
    Disconnected,
}

const BACKOFF_MIN_MS: u64 = 500;
const BACKOFF_MAX_MS: u64 = 5000;

pub struct EngineClient {
    pipe_name: String,
    state: ClientState,
    reader: Option<BufReader<File>>,
    writer: Option<File>,
    next_id: u64,
    backoff_ms: u64,
}

impl EngineClient {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            state: ClientState::Disconnected,
            reader: None,
            writer: None,
            next_id: 0,
            backoff_ms: BACKOFF_MIN_MS,
        }
    }

    pub fn with_default_pipe() -> Self {
        Self::new(ENGINE_PIPE_NAME)
    }

    #[cfg(test)]
    pub fn state(&self) -> ClientState {
        self.state
    }

    pub fn is_connected(&self) -> bool {
        self.state == ClientState::Connected
    }

    /// Advance reconnect backoff (500ms doubling to 5s) after a failed attempt.
    pub fn next_backoff(&mut self) -> Duration {
        let wait = Duration::from_millis(self.backoff_ms);
        self.backoff_ms = (self.backoff_ms * 2).min(BACKOFF_MAX_MS);
        wait
    }

    /// Current reconnect backoff (diagnostics/tests).
    #[expect(dead_code, reason = "used by diagnostics and future tests")]
    pub fn backoff_ms(&self) -> u64 {
        self.backoff_ms
    }

    pub fn disconnect(&mut self) {
        self.reader = None;
        self.writer = None;
        self.state = ClientState::Disconnected;
    }

    /// One connect attempt waiting at most `timeout` for an instance.
    /// Returns true when connected. Failure never panics.
    pub fn connect_once(&mut self, timeout: Duration) -> bool {
        if self.is_connected() {
            return true;
        }
        let wide: Vec<u16> = self
            .pipe_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: wide is NUL-terminated and outlives the call.
        let available = unsafe {
            WaitNamedPipeW(
                wide.as_ptr(),
                u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
            )
        };
        if available == 0 {
            debug!(pipe = %self.pipe_name, "WaitNamedPipeW: no instance available");
            self.state = ClientState::Disconnected;
            return false;
        }
        match OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe_name)
        {
            Ok(file) => match file.try_clone() {
                Ok(writer) => {
                    self.reader = Some(BufReader::with_capacity(8192, file));
                    self.writer = Some(writer);
                    self.state = ClientState::Connected;
                    self.backoff_ms = BACKOFF_MIN_MS;
                    true
                }
                Err(_) => false,
            },
            Err(e) => {
                warn!(pipe = %self.pipe_name, error = %e, "pipe open failed");
                self.state = ClientState::Disconnected;
                false
            }
        }
    }

    /// Block until connected, sleeping with exponential backoff
    /// (500 ms doubling to a 5 s cap) between attempts. Poll-thread only.
    #[expect(dead_code, reason = "kept for blocking callers and tests")]
    pub fn connect_with_backoff(&mut self) -> bool {
        loop {
            if self.connect_once(Duration::from_millis(300)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(self.backoff_ms));
            self.backoff_ms = (self.backoff_ms * 2).min(BACKOFF_MAX_MS);
        }
    }

    /// Send one request and await its response (matched by envelope id).
    pub fn request(&mut self, request: Request) -> Result<Response, String> {
        if !self.is_connected() {
            return Err("not connected".to_string());
        }
        self.next_id += 1;
        let id = self.next_id;
        let envelope = IpcRequest { id, request };
        let line = encode_request(&envelope).map_err(|e| e.to_string())?;
        if self.reader.is_none() || self.writer.is_none() {
            self.disconnect();
            return Err("not connected".to_string());
        }
        let Some(reader) = self.reader.as_mut() else {
            return Err("not connected".to_string());
        };
        let Some(writer) = self.writer.as_mut() else {
            return Err("not connected".to_string());
        };
        if let Err(e) = writer
            .write_all(line.as_bytes())
            .and_then(|()| writer.flush())
        {
            self.disconnect();
            return Err(format!("write failed: {e}"));
        }
        let mut response_line = String::new();
        match reader.read_line(&mut response_line) {
            Ok(0) => {
                self.disconnect();
                Err("engine closed the connection".to_string())
            }
            Ok(_) => match decode_response(&response_line) {
                Ok(resp) if resp.id == id => Ok(resp.response),
                Ok(resp) => {
                    self.disconnect();
                    Err(format!(
                        "response id mismatch: expected {id}, got {}",
                        resp.id
                    ))
                }
                Err(e) => {
                    self.disconnect();
                    Err(format!("malformed response: {e}"))
                }
            },
            Err(e) => {
                self.disconnect();
                Err(format!("read failed: {e}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_engine_means_disconnected_not_a_crash() {
        let mut client = EngineClient::new(r"\\.\pipe\byproc-tray-test-nonexistent-pipe");
        assert!(!client.is_connected());
        let connected = client.connect_once(Duration::from_millis(50));
        assert!(!connected);
        assert_eq!(client.state(), ClientState::Disconnected);
        // Requests while disconnected fail cleanly instead of panicking.
        assert!(client.request(Request::GetStatus).is_err());
    }
}
