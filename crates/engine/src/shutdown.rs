//! Shutdown signaling (Phase 0: console Ctrl+C; Phase 1 adds SCM stop).
//!
//! The signal lives in a channel so `wait()` unblocks identically for
//! Ctrl+C, a service-stop event, or all senders going away — every path
//! then unwinds through the same RAII cleanup in `main`.

use std::sync::mpsc::{channel, Receiver, Sender};
use tracing::info;

#[derive(Debug)]
pub struct ShutdownSignal {
    rx: Receiver<()>,
}

impl ShutdownSignal {
    pub fn channel() -> (Self, Sender<()>) {
        let (tx, rx) = channel();
        (Self { rx }, tx)
    }

    /// Block until a shutdown signal arrives or every sender is dropped.
    pub fn wait(&self) {
        if self.rx.recv().is_ok() {
            info!("shutdown signal received; stopping");
        } else {
            info!("shutdown channel closed; stopping");
        }
    }
}

/// Forward console Ctrl+C into `tx`. Can only be installed once per process.
pub fn install_ctrlc_handler(tx: Sender<()>) -> Result<(), String> {
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .map_err(|e| format!("failed to install Ctrl+C handler: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_drop_unblocks_wait() {
        let (signal, tx) = ShutdownSignal::channel();
        drop(tx);
        // Must return immediately instead of hanging the test suite.
        signal.wait();
    }

    #[test]
    fn explicit_signal_unblocks_wait() {
        let (signal, tx) = ShutdownSignal::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(());
        });
        signal.wait();
        handle.join().expect("sender thread");
    }
}
