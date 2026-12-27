//! Bounded in-memory diagnostic ring log with optional size-capped file
//! backing (`engine.log` beside the active config). Gives users running the
//! silent `ByprocService` full visibility into Auto-Tune steps and `WinDivert`
//! errors without spawning unbounded log files.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LINES: usize = 200;
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Whether disk writes to `engine.log` are enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileLogMode {
    Disabled,
    Enabled,
}

impl FileLogMode {
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl From<bool> for FileLogMode {
    fn from(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

#[derive(Debug)]
struct Inner {
    lines: VecDeque<String>,
    file_path: Option<PathBuf>,
    file_mode: FileLogMode,
}

#[derive(Debug)]
pub struct DiagLog {
    inner: Mutex<Inner>,
}

impl Default for DiagLog {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DiagLog {
    pub fn new(file_path: Option<PathBuf>) -> Self {
        let mode = FileLogMode::from(file_path.is_some());
        Self::with_file_mode(file_path, mode)
    }

    /// Construct a ring log whose disk file backing starts enabled or disabled.
    /// When `file_mode` is [`FileLogMode::Disabled`], nothing is written to disk
    /// (and no file is created) while the bounded in-memory ring buffer stays live.
    pub fn with_file_mode(file_path: Option<PathBuf>, file_mode: FileLogMode) -> Self {
        Self {
            inner: Mutex::new(Inner {
                lines: VecDeque::with_capacity(MAX_LINES),
                file_path,
                file_mode,
            }),
        }
    }

    /// Dynamically enable or disable writing log lines to `engine.log`.
    pub fn set_file_mode(&self, mode: FileLogMode) {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.file_mode = mode;
    }

    pub fn file_enabled(&self) -> bool {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.file_mode.is_enabled()
    }

    pub fn info(&self, msg: impl AsRef<str>) {
        self.push("INFO", msg.as_ref());
    }

    pub fn warn(&self, msg: impl AsRef<str>) {
        self.push("WARN", msg.as_ref());
    }

    pub fn error(&self, msg: impl AsRef<str>) {
        self.push("ERR ", msg.as_ref());
    }

    pub fn snapshot(&self) -> Vec<String> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.lines.iter().cloned().collect()
    }

    fn push(&self, level: &str, msg: &str) {
        let line = format!("[{}] [{level}] {msg}", format_uptime_stamp());
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if guard.lines.len() >= MAX_LINES {
            let _ = guard.lines.pop_front();
        }
        guard.lines.push_back(line.clone());
        if guard.file_mode.is_enabled() {
            if let Some(path) = guard.file_path.as_deref() {
                append_capped(path, &line);
            }
        }
    }
}

fn format_uptime_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let min = (day_secs % 3_600) / 60;
    let sec = day_secs % 60;
    format!("{hour:02}:{min:02}:{sec:02}Z")
}

fn append_capped(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let oversized = fs::metadata(path).is_ok_and(|m| m.len() >= MAX_FILE_BYTES);
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if oversized {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    if let Ok(mut file) = opts.open(path) {
        let _ = writeln!(file, "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_at_max_lines() {
        let log = DiagLog::new(None);
        for i in 0..(MAX_LINES + 25) {
            log.info(format!("line-{i}"));
        }
        let snap = log.snapshot();
        assert_eq!(snap.len(), MAX_LINES);
        assert!(snap[0].contains("line-25"));
        assert!(snap[MAX_LINES - 1].contains(&format!("line-{}", MAX_LINES + 24)));
    }

    #[test]
    fn file_backing_writes_and_rotates() {
        let dir = std::env::temp_dir().join(format!("byproc-diag-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("engine.log");
        let log = DiagLog::new(Some(path.clone()));
        log.warn("hello diag");
        let content = fs::read_to_string(&path).expect("log file created");
        assert!(content.contains("[WARN] hello diag"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn opt_in_file_backing_skips_disk_until_enabled() {
        let dir =
            std::env::temp_dir().join(format!("byproc-diag-optin-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("engine.log");
        let log = DiagLog::with_file_mode(Some(path.clone()), FileLogMode::Disabled);

        log.info("memory only");
        assert!(!path.exists(), "disabled log must not create engine.log");
        assert_eq!(log.snapshot().len(), 1);
        assert!(!log.file_enabled());

        log.set_file_mode(FileLogMode::Enabled);
        assert!(log.file_enabled());
        log.warn("persisted");
        let content = fs::read_to_string(&path).expect("log file created after opt-in");
        assert!(content.contains("[WARN] persisted"));
        assert!(!content.contains("memory only"));

        log.set_file_mode(FileLogMode::Disabled);
        log.error("after disable");
        let after = fs::read_to_string(&path).expect("existing log readable");
        assert!(!after.contains("after disable"));
        assert_eq!(log.snapshot().len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
