//! homelab — zero-dependency all-in-one home lab Web console (v2.0).
//!
//! Module layout:
//! - `common`     : JSON/URL/HTML codecs, command runner and shared helpers
//! - `config`     : CLI configuration, device model and state persistence
//! - `scanner`    : ARP / ICMP / TCP LAN discovery
//! - `net_detect` / `oui` / `oui_data` / `name_discovery` : adapter detection,
//!   IEEE vendor registry, NetBIOS/mDNS names and device classification
//! - `events`     : change-event de-duplication and webhook notifications
//! - `http`       : HTTP request parsing and top-level router
//! - `frp`        : FRP server/client configuration
//! - `wireguard`  : WireGuard server and peer management
//! - `fs_browser` : h5ai-style file browser, text editor and ZIP streaming
//! - `sysmon`     : CPU / memory / disk / process / service telemetry
//! - `web_ui`     : embedded single-page UI asset (`web/index.html`)
//! - `nav`        : application navigation links and custom shortcuts
//! - `db`         : SQLite / MySQL / MariaDB connection console
//! - `auth`       : login sessions (HMAC cookie) and bcrypt credentials
//! - `crypto` / `bcrypt` / `blowfish_tables` : zero-dependency SHA-256/HMAC/
//!   base64url and bcrypt (ported from pigallery2-rust)

mod auth;
mod bcrypt;
mod blowfish_tables;
mod common;
mod crypto;
mod config;
mod db;
mod events;
mod fs_browser;
mod http;
mod name_discovery;
mod nav;
mod net_detect;
mod oui;
mod oui_data;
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

use crate::config::{load_state, state_path_default, AppState, Config};
use crate::events::load_alert_state;
use crate::net_detect::detect_lan_subnet;
use crate::http::handle_client;
use crate::scanner::run_scan;

type SharedState = Arc<Mutex<AppState>>;
type ScanTrigger = Arc<(Mutex<bool>, Condvar)>;

fn parse_args() -> Config {
    let mut cfg = Config {
        port: 18090,
        subnet: String::new(),
        subnet_manual: false,
        interval: 30,
        data: state_path_default(),
        title: "homelab · 家庭实验室控制台".to_string(),
        fs_root: String::new(),
    };
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--port" => cfg.port = args[i + 1].parse().unwrap_or(18090),
            "--subnet" => { cfg.subnet = args[i + 1].clone(); cfg.subnet_manual = true; }
            "--interval" => cfg.interval = args[i + 1].parse().unwrap_or(30),
            "--data" => cfg.data = args[i + 1].clone(),
            "--title" => cfg.title = args[i + 1].clone(),
            "--root" => cfg.fs_root = args[i + 1].clone(),
            _ => {}
        }
        i += 2;
    }
    if !cfg.subnet_manual {
        if let Some((sub, ip)) = detect_lan_subnet() {
            cfg.subnet = sub;
            println!("auto-detected LAN adapter {} -> subnet {}.0/24", ip, cfg.subnet);
        } else {
            cfg.subnet = "192.168.1".to_string();
        }
    }
    cfg
}

fn spawn_scanner(st: SharedState, trigger: ScanTrigger, data_path: &str, interval: u64, subnet_manual: bool) {
    let data_path = data_path.to_string();
    thread::spawn(move || loop {
        run_scan(&st, &data_path, subnet_manual);
        let (lock, cvar) = &*trigger;
        let guard = lock.lock().unwrap();
        let _ = cvar.wait_timeout(guard, Duration::from_secs(interval)).unwrap();
    });
}

fn main() {
    let cfg = Arc::new(parse_args());
    auth::init(&cfg.data);
    auth::track_path(&cfg.data);
    let st: SharedState = Arc::new(Mutex::new(AppState {
        devices: load_state(&cfg.data),
        last_scan: 0,
        scanning: false,
        scan_count: 0,
        subnet: cfg.subnet.clone(),
        interval: cfg.interval,
        alerts: load_alert_state(&cfg.data),
    }));
    let trigger: ScanTrigger = Arc::new((Mutex::new(false), Condvar::new()));

    spawn_scanner(Arc::clone(&st), Arc::clone(&trigger), &cfg.data, cfg.interval, cfg.subnet_manual);

    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = TcpListener::bind(&addr).expect("failed to bind listen address");
    println!("homelab 2.0 listening on http://{} (subnet {}.0/24, interval {}s)", addr, cfg.subnet, cfg.interval);
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            let st = Arc::clone(&st);
            let cfg = Arc::clone(&cfg);
            let trig = Arc::clone(&trigger);
            thread::spawn(move || handle_client(stream, &st, &cfg, &trig));
        }
    }
}
