//! byproc-engine library: live process tracking, named-pipe IPC server,
//! and the shared console/service runtime. The `byproc-engine` binary is a
//! thin CLI over [`run_engine`]; integration tests drive the pipe server
//! through this library with a unique test pipe name.

pub mod autotune;
pub mod backend;
pub mod capture;
pub mod diag;
pub mod dns;
pub mod pipe_server;
pub mod runtime;
pub mod service_ctrl;
pub mod shutdown;
pub mod sys;
pub mod tracker;
pub mod windivert;

pub use runtime::{run_engine, CaptureBackend, EngineOptions, EngineState};
pub use shutdown::ShutdownSignal;
