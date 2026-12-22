//! byproc-engine library: live process tracking, IPC server, and the shared
//! console/service runtime across Windows (`WinDivert` + Named Pipe + SCM) and
//! Linux (`nftables`/`NFQUEUE` + Unix Domain Socket + `systemd`).

pub mod autotune;
pub mod backend;
pub mod capture;
#[cfg(unix)]
pub mod cli_unix;
pub mod diag;
pub mod dns;
pub mod flow;
#[cfg(unix)]
pub mod ipc_unix;
#[cfg(unix)]
pub mod linux_dns;
#[cfg(unix)]
pub mod linux_net;
#[cfg(unix)]
pub mod linux_service;
#[cfg(windows)]
pub mod pipe_server;
#[cfg(unix)]
pub mod proc_tracker;
pub mod runtime;
#[cfg(windows)]
pub mod service_ctrl;
pub mod shutdown;
#[cfg(windows)]
pub mod sys;
pub mod tracker;
#[cfg(windows)]
pub mod windivert;

pub use runtime::{run_engine, CaptureBackend, EngineOptions, EngineState};
pub use shutdown::ShutdownSignal;
