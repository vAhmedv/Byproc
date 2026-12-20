//! `WinDivert` DLL FFI validation without administrator rights:
//! dynamically load the vendored `WinDivert.dll` and prove the real DLL
//! accepts both production filter strings via `WinDivertHelperCompileFilter`.
//! (Opening live handles needs elevation and is covered by the manual
//! admin smoke test documented in the Phase 2 report.)

use byproc_engine::windivert::{
    network_filter, WinDivertDll, FLOW_FILTER, LAYER_FLOW, LAYER_NETWORK, NETWORK_FILTER,
};
use std::path::PathBuf;

fn vendor_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("vendor/windivert")
}

#[test]
fn vendored_dll_loads_and_compiles_both_filters() {
    let dir = vendor_dir();
    let dll_path = dir.join("WinDivert.dll");
    assert!(
        dll_path.exists(),
        "vendored DLL missing at {}",
        dll_path.display()
    );

    let dll = WinDivertDll::load(Some(&dir)).expect("DLL must load dynamically");

    dll.compile_filter(FLOW_FILTER, LAYER_FLOW)
        .expect("FLOW filter must compile in the real DLL");
    dll.compile_filter(NETWORK_FILTER, LAYER_NETWORK)
        .expect("NETWORK filter must compile in the real DLL");

    // Phase 3 dynamic branches: SYN-ACK observation (always), voice UDP
    // fake branch, and DNS recovery branch — every combination must compile.
    for (udp_fake, dns) in [(false, false), (true, false), (false, true), (true, true)] {
        let filter = network_filter(udp_fake, dns);
        dll.compile_filter(&filter, LAYER_NETWORK)
            .unwrap_or_else(|e| {
                panic!("NETWORK variant udp={udp_fake} dns={dns} must compile: {e}")
            });
    }
}

#[test]
fn invalid_filter_is_rejected_with_position() {
    let dir = vendor_dir();
    let dll = WinDivertDll::load(Some(&dir)).expect("DLL must load dynamically");
    let err = dll
        .compile_filter("this is not a valid filter &&&", LAYER_NETWORK)
        .expect_err("garbage filter must be rejected");
    assert!(
        err.contains("position"),
        "error must report position: {err}"
    );
}
