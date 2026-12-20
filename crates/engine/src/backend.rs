//! Traffic-backend abstraction: what happens to matched traffic.
//!
//! Phase 0: a stub that accepts DPI-bypass rules and loudly does nothing.
//! Phase 2 implements real TLS fragmentation/desync; SOCKS5/HTTP/WireGuard
//! backends slot in behind this trait in Phase 3.

use byproc_core::RouteMode;
use tracing::warn;

pub trait TrafficBackend: Send {
    fn name(&self) -> &'static str;
    fn supports(&self, mode: &RouteMode) -> bool;
    fn apply(&mut self, mode: &RouteMode) -> Result<(), String>;
    fn stop(&mut self);
    fn is_active(&self) -> bool;
}

/// Phase 0 stub backend. `apply` records intent and logs a warning; it
/// never touches a packet, a driver, or any system setting.
#[derive(Debug, Default)]
pub struct StubTrafficBackend {
    active: bool,
    applied_kind: Option<&'static str>,
}

impl TrafficBackend for StubTrafficBackend {
    fn name(&self) -> &'static str {
        "dpi-bypass-stub (Phase 0)"
    }

    fn supports(&self, mode: &RouteMode) -> bool {
        matches!(mode, RouteMode::DpiBypass(_))
    }

    fn apply(&mut self, mode: &RouteMode) -> Result<(), String> {
        if !self.supports(mode) {
            return Err(format!(
                "backend '{}' does not support mode '{}'",
                self.name(),
                mode.kind()
            ));
        }
        self.active = true;
        self.applied_kind = Some(mode.kind());
        warn!(
            mode = %mode.kind(),
            "stub backend: no packets touched (Phase 0)"
        );
        Ok(())
    }

    fn stop(&mut self) {
        self.active = false;
        self.applied_kind = None;
    }

    fn is_active(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use byproc_core::{DpiProfile, ProxyConfig, WgConfig};

    #[test]
    fn supports_only_dpi_bypass() {
        let backend = StubTrafficBackend::default();
        assert!(backend.supports(&RouteMode::DpiBypass(DpiProfile::default())));
        assert!(!backend.supports(&RouteMode::Socks5(ProxyConfig {
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
        })));
        assert!(!backend.supports(&RouteMode::WireGuard(WgConfig {
            config_path: "wg.conf".into(),
            interface_name: None,
        })));
    }

    #[test]
    fn apply_unsupported_mode_errors_and_stays_inactive() {
        let mut backend = StubTrafficBackend::default();
        let result = backend.apply(&RouteMode::Socks5(ProxyConfig {
            host: "127.0.0.1".into(),
            port: 1080,
            username: None,
            password: None,
        }));
        assert!(result.is_err());
        assert!(!backend.is_active());
    }

    #[test]
    fn apply_dpi_activates_until_stop() {
        let mut backend = StubTrafficBackend::default();
        backend
            .apply(&RouteMode::DpiBypass(DpiProfile::default()))
            .expect("dpi apply must succeed");
        assert!(backend.is_active());
        backend.stop();
        assert!(!backend.is_active());
    }
}
