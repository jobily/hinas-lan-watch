mod common;
mod config;
mod fs_browser;
mod frp;
mod http;
mod scanner;
mod sysmon;
mod web_ui;
mod wireguard;

use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;
use std::net::TcpListener;

use crate::common::*;
use crate::config::*;
use crate::http::handle_client;
use crate::scanner::{run_scan, state_path_global};

fn main() {
    let mut cfg = Config {
        port: 18090,
        subnet: "192.168.1".to_string(),
        interval: 30,
        data: state_path_global().to_string(),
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

    let devices = load_state(&cfg.data);
    let st = Arc::new(Mutex::new(AppState {
        devices, last_scan: 0, scanning: false, scan_count: 0,
        subnet: cfg.subnet.clone(), interval: cfg.interval,
    }));
    let trigger = Arc::new((Mutex::new(false), Condvar::new()));
    let cfg = Arc::new(cfg);

    {
        let st = Arc::clone(&st);
        let trig = Arc::clone(&trigger);
        let subnet = cfg.subnet.clone();
        let data_path = cfg.data.clone();
        let interval = cfg.interval;
        thread::spawn(move || loop {
            run_scan(&st, &subnet, &data_path);
            let (lock, cvar) = &*trig;
            let guard = lock.lock().unwrap();
            let _ = cvar.wait_timeout(guard, Duration::from_secs(interval)).unwrap();
        });
    }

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
