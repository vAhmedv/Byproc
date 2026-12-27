//! Lightweight Unix CLI commands talking to the running `byproc-engine`
//! over `/run/byproc/byproc.sock` (no separate GUI binary required).

use crate::ipc_unix::send_cli_request;
use byproc_core::{AppRule, MatchCriteria, Request, Response, RouteMode, ENGINE_PIPE_NAME};

/// Parsed Unix CLI action (at most one active per invocation).
#[derive(Debug, Clone)]
pub enum CliAction {
    Status,
    Metrics,
    Rules,
    AddRule(String),
    RemoveRule(String),
    ToggleRule(String),
    Pause,
    Resume,
    AutoTune,
    Logs,
    Report,
    Apps,
    Shutdown,
}

/// Dispatch one CLI action against `socket_path`, printing concise output.
pub fn run_cli_action(socket_path: &str, action: CliAction) -> Result<(), String> {
    match action {
        CliAction::Status => print_status(socket_path),
        CliAction::Metrics => print_metrics(socket_path),
        CliAction::Rules => print_rules(socket_path),
        CliAction::AddRule(exe) => add_rule(socket_path, &exe),
        CliAction::RemoveRule(id_or_name) => remove_rule(socket_path, &id_or_name),
        CliAction::ToggleRule(id_or_name) => toggle_rule(socket_path, &id_or_name),
        CliAction::Pause => send_simple_ack(socket_path, Request::ToggleEngine { enabled: false }),
        CliAction::Resume => send_simple_ack(socket_path, Request::ToggleEngine { enabled: true }),
        CliAction::AutoTune => send_simple_ack(socket_path, Request::RunAutoTune),
        CliAction::Logs => print_logs(socket_path),
        CliAction::Report => print_report(socket_path),
        CliAction::Apps => print_apps(socket_path),
        CliAction::Shutdown => send_simple_ack(socket_path, Request::Shutdown),
    }
}

pub fn default_socket() -> &'static str {
    ENGINE_PIPE_NAME
}

fn send_simple_ack(socket_path: &str, req: Request) -> Result<(), String> {
    match send_cli_request(socket_path, req)? {
        Response::Ack { message } => {
            println!("{message}");
            Ok(())
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

fn print_status(socket_path: &str) -> Result<(), String> {
    match send_cli_request(socket_path, Request::GetStatus)? {
        Response::Status {
            engine_running,
            capture_active,
            capture_backend,
            active_profile_name,
            dns_status,
            last_diagnosis,
            rules_count,
            active_rules_count,
            uptime_secs,
            engine_version,
            ..
        } => {
            let state = if engine_running { "running" } else { "paused" };
            println!("Byproc v{engine_version} ({state}, backend={capture_backend}, capture={capture_active})");
            println!(
                "Profile : {}",
                if active_profile_name.is_empty() {
                    "-"
                } else {
                    &active_profile_name
                }
            );
            println!("DNS     : {dns_status}");
            println!("Rules   : {active_rules_count}/{rules_count} enabled");
            println!("Uptime  : {uptime_secs}s");
            if !last_diagnosis.is_empty() {
                println!("Diag    : {last_diagnosis}");
            }
            Ok(())
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

fn print_metrics(socket_path: &str) -> Result<(), String> {
    match send_cli_request(socket_path, Request::GetMetrics)? {
        Response::Metrics {
            per_rule,
            packets_seen,
            active_flows,
            ..
        } => {
            println!("packets_seen={packets_seen} active_flows={active_flows}");
            for m in per_rule {
                println!(
                    "  {} flows={} mod={} quic={} udp={} fail={}",
                    m.rule_id,
                    m.active_flows,
                    m.packets_modified,
                    m.quic_dropped,
                    m.udp_fakes_sent,
                    m.send_failures
                );
            }
            Ok(())
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

fn print_rules(socket_path: &str) -> Result<(), String> {
    match send_cli_request(socket_path, Request::GetRules)? {
        Response::Rules { config } => {
            for r in config.rules {
                let flag = if r.enabled { "on" } else { "off" };
                let ch = if r.include_children { "+children" } else { "" };
                println!("{} [{}] {} ({}) {ch}", r.id, flag, r.name, r.mode.kind());
            }
            Ok(())
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

fn add_rule(socket_path: &str, exe_name: &str) -> Result<(), String> {
    let trimmed = exe_name.trim();
    if trimmed.is_empty() {
        return Err("exe_name cannot be empty".to_string());
    }
    let mut config = match send_cli_request(socket_path, Request::GetRules)? {
        Response::Rules { config } => config,
        Response::Error { message } => return Err(message),
        other => return Err(format!("unexpected response: {other:?}")),
    };
    let id = trimmed
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let rule_id = if id.is_empty() { "app".to_string() } else { id };
    if config
        .rules
        .iter()
        .any(|r| r.id.eq_ignore_ascii_case(&rule_id))
    {
        return Err(format!("rule '{rule_id}' already exists"));
    }
    // Inherit the active DPI profile from the first enabled DPI rule if present.
    let profile = config
        .rules
        .iter()
        .find_map(|r| match &r.mode {
            RouteMode::DpiBypass(p) if r.enabled => Some(p.clone()),
            _ => None,
        })
        .unwrap_or_default();
    config.rules.push(AppRule {
        id: rule_id.clone(),
        name: trimmed.to_string(),
        enabled: true,
        include_children: true,
        match_criteria: MatchCriteria::ExactName {
            exe_name: trimmed.to_string(),
        },
        mode: RouteMode::DpiBypass(profile),
    });
    send_simple_ack(socket_path, Request::SetRules { config })?;
    println!("added rule '{rule_id}' for '{trimmed}'");
    Ok(())
}

fn remove_rule(socket_path: &str, target: &str) -> Result<(), String> {
    let mut config = match send_cli_request(socket_path, Request::GetRules)? {
        Response::Rules { config } => config,
        Response::Error { message } => return Err(message),
        other => return Err(format!("unexpected response: {other:?}")),
    };
    let before = config.rules.len();
    config
        .rules
        .retain(|r| !r.id.eq_ignore_ascii_case(target) && !r.name.eq_ignore_ascii_case(target));
    if config.rules.len() == before {
        return Err(format!("rule '{target}' not found"));
    }
    send_simple_ack(socket_path, Request::SetRules { config })
}

fn toggle_rule(socket_path: &str, target: &str) -> Result<(), String> {
    let mut config = match send_cli_request(socket_path, Request::GetRules)? {
        Response::Rules { config } => config,
        Response::Error { message } => return Err(message),
        other => return Err(format!("unexpected response: {other:?}")),
    };
    let Some(rule) = config
        .rules
        .iter_mut()
        .find(|r| r.id.eq_ignore_ascii_case(target) || r.name.eq_ignore_ascii_case(target))
    else {
        return Err(format!("rule '{target}' not found"));
    };
    rule.enabled = !rule.enabled;
    let state = if rule.enabled { "enabled" } else { "disabled" };
    send_simple_ack(socket_path, Request::SetRules { config })?;
    println!("rule '{target}' {state}");
    Ok(())
}

fn print_logs(socket_path: &str) -> Result<(), String> {
    match send_cli_request(socket_path, Request::GetLogs)? {
        Response::Logs {
            lines,
            autotune_running,
            autotune_step,
            autotune_total,
            autotune_current,
            ..
        } => {
            if autotune_running {
                println!(
                    "[auto-tune running: {autotune_step}/{autotune_total} {autotune_current}]"
                );
            }
            for line in lines {
                println!("{line}");
            }
            Ok(())
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

fn print_report(socket_path: &str) -> Result<(), String> {
    println!("=== Byproc Destek Raporu (Linux) ===");
    print_status(socket_path)?;
    match send_cli_request(socket_path, Request::GetRules)? {
        Response::Rules { config } => {
            println!(
                "FileLog : {}",
                if config.diagnostics_log { "on" } else { "off" }
            );
            println!("Rules   : {}", config.rules.len());
            for r in config.rules {
                let flag = if r.enabled { "on" } else { "off" };
                let ch = if r.include_children { "+children" } else { "" };
                println!("  {} [{}] {} ({}) {ch}", r.id, flag, r.name, r.mode.kind());
            }
        }
        Response::Error { message } => return Err(message),
        other => return Err(format!("unexpected response: {other:?}")),
    }
    println!("=== Engine Logs ===");
    print_logs(socket_path)
}

fn print_apps(socket_path: &str) -> Result<(), String> {
    match send_cli_request(
        socket_path,
        Request::ListActiveProcesses {
            include_system: false,
        },
    )? {
        Response::ActiveProcesses { apps } => {
            for app in apps {
                let tag = app.matched_rule_id.as_deref().map_or("", |id| {
                    if id.is_empty() {
                        ""
                    } else {
                        " [matched]"
                    }
                });
                println!(
                    "{} ({} pids){tag} {}",
                    app.exe_name,
                    app.pids.len(),
                    app.exe_path
                );
            }
            Ok(())
        }
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected response: {other:?}")),
    }
}
