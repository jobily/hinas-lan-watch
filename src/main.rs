//! lan_watch — zero-dependency LAN device monitor and NAS Web console.
//!
//! Module layout:
//! - `common`     : JSON/URL/HTML codecs, command runner and shared helpers
//! - `config`     : CLI configuration, device model and state persistence
//! - `scanner`    : ARP / ICMP / TCP LAN discovery
//! - `http`       : HTTP request parsing and top-level router
//! - `frp`        : FRP server/client configuration
//! - `wireguard`  : WireGuard server and peer management
//! - `fs_browser` : h5ai-style file browser, text editor and ZIP streaming
//! - `sysmon`     : CPU / memory / disk / process / service telemetry
//! - `web_ui`     : embedded single-page UI asset (`web/index.html`)

mod common;
mod config;
mod fs_browser;
mod http;
mod platform;
mod scanner;
mod sysmon;
mod web_ui;
#[cfg(windows)]
mod sysmon_win;
mod frp_toml;
#[cfg(unix)]
mod frp;
#[cfg(unix)]
mod wireguard;
#[cfg(windows)]
mod frp_win;
#[cfg(windows)]
mod wireguard_win;
#[cfg(windows)]
mod win_svc;

use std::net::TcpListener;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use crate::config::{detect_default_subnet, load_state, load_subnet, state_path_default, AppState, Config};
use crate::http::handle_client;
use crate::scanner::run_scan;

type SharedState = Arc<Mutex<AppState>>;
type ScanTrigger = Arc<(Mutex<bool>, Condvar)>;

fn parse_args() -> Config {
    let mut cfg = Config {
        port: 18090,
        subnet: String::new(),
        interval: 30,
        data: state_path_default(),
        title: "内网设备监控 · 比特米盒".to_string(),
        fs_root: String::new(),
    };
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--port" => cfg.port = args[i + 1].parse().unwrap_or(18090),
            "--subnet" => cfg.subnet = args[i + 1].clone(),
            "--interval" => cfg.interval = args[i + 1].parse().unwrap_or(30),
            "--data" => cfg.data = args[i + 1].clone(),
            "--title" => cfg.title = args[i + 1].clone(),
            "--root" => cfg.fs_root = args[i + 1].clone(),
            _ => {}
        }
        i += 2;
    }
    if cfg.subnet.is_empty() {
        #[cfg(windows)]
        {
            cfg.subnet = load_subnet(&cfg.data)
                .or_else(detect_default_subnet)
                .unwrap_or_else(|| "192.168.1".to_string());
        }
        #[cfg(not(windows))]
        {
            cfg.subnet = "192.168.1".to_string();
        }
    }
    cfg
}

fn spawn_scanner(st: SharedState, trigger: ScanTrigger, data_path: &str, interval: u64) {
    let data_path = data_path.to_string();
    thread::spawn(move || loop {
        run_scan(&st, &data_path);
        let (lock, cvar) = &*trigger;
        let guard = lock.lock().unwrap();
        let _ = cvar.wait_timeout(guard, Duration::from_secs(interval)).unwrap();
    });
}

fn main() {
    let cfg = Arc::new(parse_args());
    let subnet_pinned = load_subnet(&cfg.data).is_some();
    let st: SharedState = Arc::new(Mutex::new(AppState {
        devices: load_state(&cfg.data),
        last_scan: 0,
        scanning: false,
        scan_count: 0,
        subnet: cfg.subnet.clone(),
        subnet_pinned,
        interval: cfg.interval,
    }));
    let trigger: ScanTrigger = Arc::new((Mutex::new(false), Condvar::new()));

    spawn_scanner(Arc::clone(&st), Arc::clone(&trigger), &cfg.data, cfg.interval);

    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = TcpListener::bind(&addr).expect("failed to bind listen address");
    println!("lan_watch listening on http://{} (subnet {}.0/24, interval {}s)", addr, cfg.subnet, cfg.interval);
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            let st = Arc::clone(&st);
            let cfg = Arc::clone(&cfg);
            let trig = Arc::clone(&trigger);
            thread::spawn(move || handle_client(stream, &st, &cfg, &trig));
        }
    }
}
