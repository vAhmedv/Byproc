//! Linux `systemd` service integration (`byproc.service`).
//!
//! Uses `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` and an unconditional
//! `ExecStopPost=-<abs_nft_path> delete table inet byproc` so even a hard crash
//! leaves the system network untouched across Debian/Ubuntu/Fedora/Arch/openSUSE.

use crate::linux_net::{find_nft_bin, NFT_TABLE_NAME};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SERVICE_NAME: &str = "byproc.service";
pub const SERVICE_UNIT_PATH: &str = "/etc/systemd/system/byproc.service";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/byproc/config.toml";
pub const INSTALLED_BIN_PATH: &str = "/usr/local/bin/byproc-engine";

const DEFAULT_LINUX_CONFIG_TOML: &str = r#"version = 1

[[rules]]
id = "discord"
name = "Discord"
enabled = true
include_children = true
match_criteria = { type = "any", patterns = [{ type = "glob", pattern = '**/discord' }, { type = "glob", pattern = '**/discordcanary' }, { type = "glob", pattern = '**/discordptb' }] }
mode = { type = "dpi_bypass", config = { split_sni = true, split_mode = { payload_offset = 2 }, reverse_order = true, seqovl = 1, quic_policy = "drop_initial" } }
"#;

pub fn etc_config_path() -> PathBuf {
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

/// Render the hardened `systemd` unit file for `byproc-engine`.
pub fn render_unit_file(bin_path: &Path, config_path: &Path, nft_path: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Byproc Split-Tunnel DPI-Bypass Engine\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} --console --config {cfg}\n\
         ExecStopPost=-{nft} delete table inet {table}\n\
         AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n\
         NoNewPrivileges=true\n\
         RuntimeDirectory=byproc\n\
         RuntimeDirectoryMode=0755\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        bin = bin_path.display(),
        cfg = config_path.display(),
        nft = nft_path.display(),
        table = NFT_TABLE_NAME,
    )
}

fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run systemctl: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "systemctl {} failed ({}): {}",
            args.join(" "),
            output.status,
            stderr.trim()
        ))
    }
}

/// Copy `src` to `dst` atomically via temp file + rename so upgrading a
/// currently executing binary never hits `ETXTBSY`.
fn atomic_install_bin(src: &Path, dst: &Path) -> Result<(), String> {
    let tmp = dst.with_extension("new");
    fs::copy(src, &tmp).map_err(|e| format!("copy engine binary failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    }
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace {} failed: {e}", dst.display())
    })
}

pub fn install_service() -> Result<String, String> {
    let src_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let dst_exe = Path::new(INSTALLED_BIN_PATH);
    if let Some(parent) = dst_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    if src_exe != dst_exe {
        atomic_install_bin(&src_exe, dst_exe)?;
    }
    let cfg_path = Path::new(DEFAULT_CONFIG_PATH);
    if !cfg_path.exists() {
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(cfg_path, DEFAULT_LINUX_CONFIG_TOML)
            .map_err(|e| format!("write default config failed: {e}"))?;
    }
    let nft_bin = find_nft_bin();
    let unit = render_unit_file(dst_exe, cfg_path, &nft_bin);
    fs::write(SERVICE_UNIT_PATH, unit).map_err(|e| format!("write {SERVICE_UNIT_PATH}: {e}"))?;
    run_systemctl(&["daemon-reload"])?;
    run_systemctl(&["enable", SERVICE_NAME])?;
    // `restart` ensures upgrades launch the freshly replaced binary immediately.
    run_systemctl(&["restart", SERVICE_NAME])?;
    Ok(format!("installed and started {SERVICE_NAME}"))
}

pub fn uninstall_service() -> Result<String, String> {
    let _ = run_systemctl(&["disable", "--now", SERVICE_NAME]);
    let _ = fs::remove_file(SERVICE_UNIT_PATH);
    let _ = run_systemctl(&["daemon-reload"]);
    crate::linux_net::delete_nft_table();
    Ok(format!("removed {SERVICE_NAME} and cleaned nftables table"))
}

pub fn start_service() -> Result<String, String> {
    run_systemctl(&["start", SERVICE_NAME])?;
    Ok(format!("started {SERVICE_NAME}"))
}

pub fn stop_service() -> Result<String, String> {
    run_systemctl(&["stop", SERVICE_NAME])?;
    crate::linux_net::delete_nft_table();
    Ok(format!("stopped {SERVICE_NAME}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_file_includes_capabilities_and_failsafe_cleanup() {
        let unit = render_unit_file(
            Path::new(INSTALLED_BIN_PATH),
            Path::new(DEFAULT_CONFIG_PATH),
            Path::new("/usr/sbin/nft"),
        );
        assert!(unit.contains("CAP_NET_ADMIN"));
        assert!(unit.contains("CAP_NET_RAW"));
        assert!(unit.contains("ExecStopPost=-/usr/sbin/nft delete table inet byproc"));
        assert!(unit.contains("RuntimeDirectory=byproc"));
    }
}
