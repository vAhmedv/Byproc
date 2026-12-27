//! byproc-engine CLI (thin wrapper over the library runtime).
//!
//! Modes:
//! - `--console [--dry-run]`: foreground loop with live tracker + pipe
//!   server; exits cleanly on Ctrl+C.
//! - `--dry-run` (alone): load/validate config, print summary, exit 0.
//! - `--service` or bare invocation: SCM dispatcher (bare run outside the
//!   SCM prints a hint and exits).
//! - `--install-service` / `--uninstall-service`: SCM registration.

#[cfg(unix)]
use byproc_engine::cli_unix::{self, CliAction};
#[cfg(unix)]
use byproc_engine::linux_service;
use byproc_engine::runtime::{load_config_file, resolve_config_path};
#[cfg(windows)]
use byproc_engine::service_ctrl;
use byproc_engine::{EngineOptions, ShutdownSignal};
use clap::Parser;
#[cfg(unix)]
use clap::Subcommand;
use std::error::Error;
use std::path::PathBuf;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "byproc-engine",
    version,
    about = "Byproc split-tunnel engine (service / console)"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "clap mode flags are mutually exclusive and dispatched in run()"
)]
struct Args {
    /// Run in foreground console mode; exits cleanly on Ctrl+C.
    #[arg(long)]
    console: bool,
    /// Run as Windows Service (normally launched by the SCM; also the
    /// default when invoked without other flags by the service host).
    #[arg(long)]
    service: bool,
    /// Validate config and print a summary. Combined with --console the
    /// engine still runs (tracker + IPC live); without --console it exits.
    #[arg(long)]
    dry_run: bool,
    /// Path to TOML config. Default: %APPDATA%\Byproc\config.toml, else
    /// %ProgramData%\Byproc\config.toml when present.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Directory containing WinDivert.dll (live capture). Default: next to
    /// the executable, then ./vendor/windivert/.
    #[arg(long)]
    windivert_dir: Option<PathBuf>,
    /// Diagnose live capture: load the DLL and probe-open each layer,
    /// printing raw Win32 error codes, loaded paths, and elevation state.
    #[arg(long)]
    diag_capture: bool,
    /// Passive packet sniffer fordiagnosis: log every TCP/443 packet summary
    /// for N seconds (used for GoodbyeDPI-vs-Byproc A/B comparison).
    #[arg(long)]
    diag_sniff: Option<u64>,
    /// Install the Windows Service (`ByprocService`) and start it. Elevated.
    #[arg(long)]
    install_service: bool,
    /// Stop and remove the Windows Service. Elevated.
    #[arg(long)]
    uninstall_service: bool,
    /// Start the installed Windows Service (`ByprocService`). Elevated.
    #[arg(long)]
    start_service: bool,
    /// Stop the running Windows Service (`ByprocService`). Elevated.
    #[arg(long)]
    stop_service: bool,
    /// Stop known conflicting DPI services (e.g. `GoodbyeDPI`) and remove any
    /// foreign-signed `WinDivert` driver registration. Elevated.
    #[arg(long)]
    clean_driver_conflict: bool,
    /// Copy runtime files into `%ProgramFiles%\Byproc` and install/start the
    /// silent service (used by the standalone single-file `Byproc.exe`). Elevated.
    #[arg(long)]
    install_bundle: bool,
    /// Optional path to the standalone `Byproc.exe` to copy into `%ProgramFiles%\Byproc`.
    #[arg(long)]
    ui_source: Option<PathBuf>,
    /// Optional IPC socket override (Unix CLI commands).
    #[cfg(unix)]
    #[arg(long)]
    socket: Option<String>,
    /// Interactive control commands talking to the running engine over IPC (Unix).
    #[cfg(unix)]
    #[command(subcommand)]
    cmd: Option<ControlCmd>,
}

#[cfg(unix)]
#[derive(Subcommand, Debug)]
enum ControlCmd {
    /// Show engine status, active profile, and DNS state.
    Status,
    /// Show per-rule live counters.
    Metrics,
    /// List configured rules.
    Rules,
    /// Add a new DPI-bypass rule for an executable name.
    Add { exe: String },
    /// Remove a rule by id or name.
    Remove { target: String },
    /// Enable or disable a rule by id or name.
    Toggle { target: String },
    /// Pause packet interception (zero footprint).
    Pause,
    /// Resume packet interception.
    Resume,
    /// Trigger an Auto-Tune scan.
    Autotune,
    /// Print recent diagnostic log lines.
    Logs,
    /// Print a full plain-text support report (status, rules, logs).
    Report,
    /// List active running applications.
    Apps,
    /// Gracefully shut down the running engine.
    Shutdown,
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn log_config_summary(args: &Args) -> Result<(), Box<dyn Error>> {
    let path = resolve_config_path(args.config.as_deref());
    let config = load_config_file(&path, args.config.is_some())?;
    let enabled_count = config.rules.iter().filter(|r| r.enabled).count();
    info!(
        config_version = config.version,
        config_path = %path.display(),
        total_rules = config.rules.len(),
        enabled_rules = enabled_count,
        "config loaded"
    );
    for rule in config.rules.iter().filter(|r| r.enabled) {
        info!(
            rule_id = %rule.id,
            rule_name = %rule.name,
            mode = %rule.mode.kind(),
            include_children = rule.include_children,
            "enabled rule"
        );
    }
    Ok(())
}

fn try_service_cmd(args: &Args) -> Option<Result<(), Box<dyn Error>>> {
    let result = if args.install_service {
        #[cfg(windows)]
        {
            service_ctrl::install_service()
        }
        #[cfg(unix)]
        {
            linux_service::install_service()
        }
    } else if args.uninstall_service {
        #[cfg(windows)]
        {
            service_ctrl::uninstall_service()
        }
        #[cfg(unix)]
        {
            linux_service::uninstall_service()
        }
    } else if args.start_service {
        #[cfg(windows)]
        {
            service_ctrl::start_service()
        }
        #[cfg(unix)]
        {
            linux_service::start_service()
        }
    } else if args.stop_service {
        #[cfg(windows)]
        {
            service_ctrl::stop_service()
        }
        #[cfg(unix)]
        {
            linux_service::stop_service()
        }
    } else {
        return None;
    };
    Some(match result {
        Ok(message) => {
            info!("{message}");
            Ok(())
        }
        Err(e) => Err(e.into()),
    })
}

fn try_diag_cmd(args: &Args) -> Option<Result<(), Box<dyn Error>>> {
    #[cfg(windows)]
    if let Some(seconds) = args.diag_sniff {
        return Some(
            byproc_engine::windivert::sniff_capture(args.windivert_dir.as_deref(), seconds)
                .map_err(|e| -> Box<dyn Error> { e.into() }),
        );
    }
    #[cfg(unix)]
    if args.diag_sniff.is_some() {
        return Some(Err("--diag-sniff is Windows/WinDivert only".into()));
    }
    #[cfg(windows)]
    if args.diag_capture {
        let (lines, ok) = byproc_engine::windivert::diagnose(args.windivert_dir.as_deref());
        for line in &lines {
            info!("{line}");
        }
        return Some(if ok {
            Ok(())
        } else {
            Err("diag-capture: at least one layer failed to open".into())
        });
    }
    #[cfg(unix)]
    if args.diag_capture {
        return Some(Err("--diag-capture is Windows/WinDivert only".into()));
    }
    None
}

fn maybe_clean_conflict(args: &Args) -> Result<bool, Box<dyn Error>> {
    if !args.clean_driver_conflict {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        let msg =
            service_ctrl::clean_driver_conflict().map_err(|e| -> Box<dyn Error> { e.into() })?;
        info!("{msg}");
        Ok(!args.install_bundle && !args.install_service && !args.start_service)
    }
    #[cfg(unix)]
    {
        Err("--clean-driver-conflict is Windows/WinDivert only".into())
    }
}

fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    #[cfg(unix)]
    if let Some(cmd) = &args.cmd {
        let action = match cmd {
            ControlCmd::Status => CliAction::Status,
            ControlCmd::Metrics => CliAction::Metrics,
            ControlCmd::Rules => CliAction::Rules,
            ControlCmd::Add { exe } => CliAction::AddRule(exe.clone()),
            ControlCmd::Remove { target } => CliAction::RemoveRule(target.clone()),
            ControlCmd::Toggle { target } => CliAction::ToggleRule(target.clone()),
            ControlCmd::Pause => CliAction::Pause,
            ControlCmd::Resume => CliAction::Resume,
            ControlCmd::Autotune => CliAction::AutoTune,
            ControlCmd::Logs => CliAction::Logs,
            ControlCmd::Report => CliAction::Report,
            ControlCmd::Apps => CliAction::Apps,
            ControlCmd::Shutdown => CliAction::Shutdown,
        };
        let sock = args.socket.as_deref().unwrap_or(cli_unix::default_socket());
        return cli_unix::run_cli_action(sock, action).map_err(|e| -> Box<dyn Error> { e.into() });
    }
    if let Some(res) = try_diag_cmd(args) {
        return res;
    }
    if maybe_clean_conflict(args)? {
        return Ok(());
    }
    #[cfg(windows)]
    if args.install_bundle {
        let message = service_ctrl::install_bundle_to_program_files(args.ui_source.as_deref())
            .map_err(|e| -> Box<dyn Error> { e.into() })?;
        info!("{message}");
        return Ok(());
    }
    #[cfg(unix)]
    if args.install_bundle {
        return Err("--install-bundle is Windows only; use --install-service on Linux".into());
    }
    if let Some(res) = try_service_cmd(args) {
        return res;
    }
    if args.service {
        #[cfg(windows)]
        return service_ctrl::run_as_service();
        #[cfg(unix)]
        {
            let (signal, tx) = ShutdownSignal::channel();
            let opts = EngineOptions {
                config: args.config.clone(),
                pipe_name: byproc_core::ENGINE_PIPE_NAME.to_string(),
                dry_run: false,
                install_ctrlc: true,
                windivert_dir: None,
            };
            return byproc_engine::run_engine(opts, signal, tx);
        }
    }
    if args.console {
        let (signal, tx) = ShutdownSignal::channel();
        let opts = EngineOptions {
            config: args.config.clone(),
            pipe_name: byproc_core::ENGINE_PIPE_NAME.to_string(),
            dry_run: args.dry_run,
            install_ctrlc: true,
            windivert_dir: args.windivert_dir.clone(),
        };
        return byproc_engine::run_engine(opts, signal, tx);
    }
    if args.dry_run {
        log_config_summary(args)?;
        info!(
            "dry-run complete: config valid, nothing was touched. \
             Pass --console --dry-run to run with live IPC."
        );
        return Ok(());
    }
    // Bare invocation: Windows enters SCM dispatcher; Unix hints --console / systemd.
    #[cfg(windows)]
    match service_ctrl::run_as_service() {
        Ok(()) => Ok(()),
        Err(e) => {
            warn!(
                error = %e,
                "not running under the Windows Service Control Manager. \
                 Use --console for development or --install-service to register."
            );
            Ok(())
        }
    }
    #[cfg(unix)]
    {
        warn!("use --console to run interactively or --install-service to register systemd unit");
        Ok(())
    }
}

fn main() {
    let args = Args::parse();
    init_tracing();
    let code = match run(&args) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("fatal: {e}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn base_args(config: Option<PathBuf>) -> Args {
        Args {
            console: false,
            service: false,
            dry_run: true,
            config,
            windivert_dir: None,
            diag_capture: false,
            diag_sniff: None,
            install_service: false,
            uninstall_service: false,
            start_service: false,
            stop_service: false,
            clean_driver_conflict: false,
            install_bundle: false,
            ui_source: None,
            #[cfg(unix)]
            socket: None,
            #[cfg(unix)]
            cmd: None,
        }
    }

    fn write_temp_config(contents: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("byproc-engine-test-{}.toml", std::process::id()));
        fs::write(&path, contents).expect("write temp config");
        path
    }

    #[test]
    fn dry_run_loads_config_and_exits() {
        let path = write_temp_config(
            "version = 1\n[[rules]]\nid = \"x\"\nname = \"X\"\n\
             match_criteria = { type = \"exact_name\", exe_name = \"X.exe\" }\n\
             mode = { type = \"dpi_bypass\", config = {} }\n",
        );
        let args = base_args(Some(path.clone()));
        run(&args).expect("dry-run must succeed");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn dry_run_with_missing_config_file_errors() {
        let args = base_args(Some(PathBuf::from("byproc-test-no-such-config-file.toml")));
        assert!(run(&args).is_err());
    }
}
