//! Live named-pipe IPC integration tests: real `PipeServer` <-> raw client
//! over unique test pipes (`\\.\pipe\byproc-ipc-test-<pid>-<suffix>`),
//! covering status/metrics, toggle capture release/reacquire, atomic
//! `SetRules` persistence, malformed-input resilience, and
//! oversized-request rejection.

use byproc_core::{
    decode_response, encode_request, AppConfig, AppRule, IpcRequest, MatchCriteria, Request,
    Response, RouteMode,
};
use byproc_engine::capture::{MockPacketCapture, PacketCapture};
use byproc_engine::pipe_server::PipeServer;
use byproc_engine::tracker::MockProcessTracker;
use byproc_engine::{CaptureBackend, EngineState, ShutdownSignal};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct RawClient {
    reader: BufReader<std::fs::File>,
    writer: std::fs::File,
    next_id: u64,
}

impl RawClient {
    fn connect(pipe_name: &str) -> Self {
        let mut last_err = None;
        for _ in 0..50 {
            match OpenOptions::new().read(true).write(true).open(pipe_name) {
                Ok(file) => {
                    let writer = file.try_clone().expect("clone pipe writer");
                    return Self {
                        reader: BufReader::new(file),
                        writer,
                        next_id: 0,
                    };
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        panic!("could not connect to test pipe {pipe_name}: {last_err:?}");
    }

    fn request(&mut self, request: Request) -> Response {
        self.next_id += 1;
        let id = self.next_id;
        let line = encode_request(&IpcRequest { id, request }).expect("encode");
        self.writer
            .write_all(line.as_bytes())
            .expect("write request");
        self.writer.flush().expect("flush request");
        let mut response_line = String::new();
        let read = self
            .reader
            .read_line(&mut response_line)
            .expect("read response");
        assert!(read > 0, "server closed connection unexpectedly");
        let decoded = decode_response(&response_line).expect("decode response");
        assert_eq!(decoded.id, id, "response id must echo request id");
        decoded.response
    }

    fn send_raw(&mut self, raw: &str) -> String {
        self.writer.write_all(raw.as_bytes()).expect("write raw");
        self.writer.flush().expect("flush raw");
        let mut line = String::new();
        self.reader.read_line(&mut line).expect("read raw response");
        line
    }
}

fn make_rule(id: &str, exe_name: &str) -> AppRule {
    AppRule {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        match_criteria: MatchCriteria::ExactName {
            exe_name: exe_name.to_string(),
        },
        include_children: false,
        mode: RouteMode::default(),
    }
}

struct Fixture {
    server: PipeServer,
    client: RawClient,
    dir: PathBuf,
    config_path: PathBuf,
    capture: Arc<Mutex<MockPacketCapture>>,
}

impl Fixture {
    fn start(suffix: &str) -> Self {
        let pid = std::process::id();
        let pipe_name = format!(r"\\.\pipe\byproc-ipc-test-{pid}-{suffix}");
        let dir = std::env::temp_dir().join(format!("byproc-ipc-test-{pid}-{suffix}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let config_path = dir.join("config.toml");

        let processes = vec![
            byproc_core::ProcessSnapshot {
                pid: 100,
                parent_pid: None,
                exe_name: "Discord.exe".to_string(),
                exe_path: PathBuf::from(r"C:\Apps\Discord\Discord.exe"),
            },
            byproc_core::ProcessSnapshot {
                pid: 200,
                parent_pid: None,
                exe_name: "Game.exe".to_string(),
                exe_path: PathBuf::from(r"C:\Games\Game.exe"),
            },
        ];
        let config = AppConfig::new(vec![make_rule("discord", "Discord.exe")]);
        let tracker = Arc::new(MockProcessTracker::new(processes, config.rules.clone()));
        let capture = Arc::new(Mutex::new(MockPacketCapture::default()));
        let (signal, tx) = ShutdownSignal::channel();
        let _ = signal; // state machine only; server shutdown via stop()
        let state = Arc::new(EngineState::new(
            config_path.clone(),
            config,
            tracker,
            CaptureBackend::mock(Arc::clone(&capture)),
            tx,
            byproc_engine::dns::DnsStatus::Clean,
            String::new(),
        ));
        state.reconcile_capture();
        assert!(state.capture_active(), "capture acquired at startup");

        let server = PipeServer::start(state, &pipe_name).expect("start pipe server");
        let client = RawClient::connect(&pipe_name);
        Self {
            server,
            client,
            dir,
            config_path,
            capture,
        }
    }

    fn status(&mut self) -> Response {
        self.client.request(Request::GetStatus)
    }

    fn finish(self) {
        self.server.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn expect_status(response: Response) -> (bool, bool, usize) {
    match response {
        Response::Status {
            engine_running,
            capture_active,
            active_rules_count,
            ..
        } => (engine_running, capture_active, active_rules_count),
        other => panic!("unexpected GetStatus response: {other:?}"),
    }
}

#[test]
fn pipe_status_toggle_and_metrics() {
    let mut fx = Fixture::start("toggle");

    let (running, capture_active, active) = expect_status(fx.status());
    assert!(running);
    assert!(capture_active);
    assert_eq!(active, 1);

    match fx.client.request(Request::GetRules) {
        Response::Rules { config } => assert_eq!(config.rules.len(), 1),
        other => panic!("unexpected GetRules response: {other:?}"),
    }

    match fx.client.request(Request::ListActiveProcesses {
        include_system: false,
    }) {
        Response::ActiveProcesses { apps } => {
            let discord = apps
                .iter()
                .find(|a| a.exe_name == "Discord.exe")
                .expect("discord listed");
            assert_eq!(discord.matched_rule_id.as_deref(), Some("discord"));
            assert!(discord.has_rule);
            let game = apps
                .iter()
                .find(|a| a.exe_name == "Game.exe")
                .expect("game listed");
            assert!(!game.has_rule);
            assert!(game.matched_rule_id.is_none());
        }
        other => panic!("unexpected ListActiveProcesses response: {other:?}"),
    }

    match fx.client.request(Request::GetMetrics) {
        Response::Metrics { per_rule, .. } => {
            let discord = per_rule
                .iter()
                .find(|r| r.rule_id == "discord")
                .expect("discord metrics");
            assert_eq!(discord.active_processes, 1);
        }
        other => panic!("unexpected GetMetrics response: {other:?}"),
    }

    // Pause: capture handle released immediately (zero footprint).
    match fx.client.request(Request::ToggleEngine { enabled: false }) {
        Response::Ack { .. } => {}
        other => panic!("unexpected ToggleEngine response: {other:?}"),
    }
    let (running, capture_active, _) = expect_status(fx.status());
    assert!(!running);
    assert!(!capture_active, "capture must be released when paused");
    {
        let capture = fx.capture.lock().expect("capture lock");
        assert_eq!(capture.starts(), 1);
        assert_eq!(capture.stops(), 1);
    }

    // Resume: re-acquired.
    match fx.client.request(Request::ToggleEngine { enabled: true }) {
        Response::Ack { .. } => {}
        other => panic!("unexpected ToggleEngine response: {other:?}"),
    }
    let (_, capture_active, _) = expect_status(fx.status());
    assert!(capture_active);
    {
        let capture = fx.capture.lock().expect("capture lock");
        assert_eq!(capture.starts(), 2, "capture reacquired on resume");
        assert!(capture.is_active());
    }

    fx.finish();
}

#[test]
fn pipe_setrules_atomic_and_malformed_robustness() {
    let mut fx = Fixture::start("rules");

    // SetRules persisted atomically and visible via GetRules.
    let new_config = AppConfig::new(vec![
        make_rule("discord", "Discord.exe"),
        make_rule("game", "Game.exe"),
    ]);
    match fx.client.request(Request::SetRules {
        config: new_config.clone(),
    }) {
        Response::Ack { .. } => {}
        other => panic!("unexpected SetRules response: {other:?}"),
    }
    let on_disk = AppConfig::from_toml_str(
        &std::fs::read_to_string(&fx.config_path).expect("config file must exist"),
    )
    .expect("persisted config must parse");
    assert_eq!(
        on_disk, new_config,
        "atomic write must store the new config"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&fx.dir)
        .expect("read temp dir")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "no temp files may remain: {leftovers:?}"
    );

    // Duplicate rule ids are rejected and the file stays untouched.
    let dup_config = AppConfig::new(vec![make_rule("dup", "A.exe"), make_rule("dup", "B.exe")]);
    match fx.client.request(Request::SetRules { config: dup_config }) {
        Response::Error { .. } => {}
        other => panic!("duplicate ids must be rejected, got: {other:?}"),
    }
    let on_disk_after = AppConfig::from_toml_str(
        &std::fs::read_to_string(&fx.config_path).expect("config file must exist"),
    )
    .expect("persisted config must parse");
    assert_eq!(on_disk_after, new_config);

    // Malformed JSON: error response, server unharmed.
    let garbage_reply = fx.client.send_raw("{this is not json\n");
    let garbage_decoded = decode_response(&garbage_reply).expect("error envelope");
    assert!(
        matches!(garbage_decoded.response, Response::Error { .. }),
        "garbage must yield Error response"
    );
    let _ = expect_status(fx.status());

    // Oversized line: rejected, that connection closes, server survives.
    let mut oversized = "a".repeat(300 * 1024);
    oversized.push('\n');
    let big_reply = fx.client.send_raw(&oversized);
    let big_decoded = decode_response(&big_reply).expect("error envelope");
    assert!(
        matches!(big_decoded.response, Response::Error { .. }),
        "oversized request must yield Error response"
    );

    let pipe_name = format!(r"\\.\pipe\byproc-ipc-test-{}-rules", std::process::id());
    let mut client2 = RawClient::connect(&pipe_name);
    let _ = expect_status(client2.request(Request::GetStatus));
    drop(client2);

    fx.finish();
}
