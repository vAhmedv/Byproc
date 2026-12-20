//! Packet-capture abstraction.
//!
//! Phase 0 ships a mock only. Phase 2 binds `WinDivert` 2.2 `FLOW` (observe
//! only: pid <-> flow mapping) + `NETWORK` (divert only matched flows)
//! behind this same trait — see ARCHITECTURE.md.

use tracing::debug;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureLayer {
    /// Flow tracking without diverting application traffic.
    Flow,
    /// Packet divert/reinject (touches only flows the filter selects).
    Network,
}

pub trait PacketCapture: Send {
    fn start(&mut self, layers: &[CaptureLayer]) -> Result<(), String>;
    fn stop(&mut self);
    fn is_active(&self) -> bool;
}

/// In-memory stub used in Phase 0 and in tests. Never touches a packet.
#[derive(Debug, Default)]
pub struct MockPacketCapture {
    active: bool,
    starts: usize,
    stops: usize,
}

impl MockPacketCapture {
    pub fn starts(&self) -> usize {
        self.starts
    }

    pub fn stops(&self) -> usize {
        self.stops
    }
}

impl PacketCapture for MockPacketCapture {
    fn start(&mut self, layers: &[CaptureLayer]) -> Result<(), String> {
        if self.active {
            return Err("capture already active".to_string());
        }
        self.active = true;
        self.starts += 1;
        debug!(layers = ?layers, "mock capture started (Phase 0 stub)");
        Ok(())
    }

    fn stop(&mut self) {
        if self.active {
            self.active = false;
            self.stops += 1;
            debug!("mock capture stopped");
        }
    }

    fn is_active(&self) -> bool {
        self.active
    }
}

/// RAII owner for a running capture. Dropping the guard stops the capture,
/// so no exit path — normal, error, or panic unwind — can leak a live
/// packet handle. Phase 2's `WinDivert` handle will live behind the same
/// pattern, guaranteeing zero driver footprint once the engine stops.
#[expect(
    missing_debug_implementations,
    reason = "holds &mut dyn PacketCapture, which is not Debug"
)]
pub struct CaptureGuard<'a> {
    capture: &'a mut dyn PacketCapture,
}

impl<'a> CaptureGuard<'a> {
    pub fn new(
        capture: &'a mut dyn PacketCapture,
        layers: &[CaptureLayer],
    ) -> Result<Self, String> {
        capture.start(layers)?;
        Ok(Self { capture })
    }
}

impl Drop for CaptureGuard<'_> {
    fn drop(&mut self) {
        self.capture.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_stop_toggles_active() {
        let mut capture = MockPacketCapture::default();
        assert!(!capture.is_active());
        capture.start(&[CaptureLayer::Flow]).expect("start");
        assert!(capture.is_active());
        capture.stop();
        assert!(!capture.is_active());
        assert_eq!(capture.starts(), 1);
        assert_eq!(capture.stops(), 1);
    }

    #[test]
    fn double_start_is_an_error() {
        let mut capture = MockPacketCapture::default();
        capture
            .start(&[CaptureLayer::Network])
            .expect("first start");
        assert!(capture.start(&[CaptureLayer::Network]).is_err());
        capture.stop();
    }

    #[test]
    fn guard_drop_stops_capture() {
        let mut capture = MockPacketCapture::default();
        {
            let _guard =
                CaptureGuard::new(&mut capture, &[CaptureLayer::Flow, CaptureLayer::Network])
                    .expect("guard start");
        } // guard dropped here: capture must be stopped by RAII alone
        assert!(!capture.is_active());
        assert_eq!(capture.stops(), 1);
    }
}
