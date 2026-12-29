//! HTTP/1.1 request parsing and top-level router.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::common::*;
use crate::config::*;
#[cfg(unix)]
use crate::frp::handle_frp_api;
#[cfg(windows)]
use crate::frp_win::handle_frp_api_win;
use crate::fs_browser::handle_fs_api;
use crate::sysmon::handle_sys_api;
use crate::web_ui::INDEX_HTML;
#[cfg(unix)]
use crate::wireguard::handle_wg_api;
#[cfg(windows)]
use crate::wireguard_win::handle_wg_api_win;

#[cfg(unix)]
fn platform_name() -> &'static str { "linux" }
#[cfg(windows)]
fn platform_name() -> &'static str { "windows" }

const MAX_BODY_BYTES: u64 = 1024 * 1024;
const READ_TIMEOUT_SECS: u64 = 15;
const UPLOAD_TIMEOUT_SECS: u64 = 120;

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    content_length: u64,
    body: String,
}

/// Parses request line and headers, returning the reader positioned at the body start.
/// Binary upload bodies are left unread so the caller can stream them to disk.
fn parse_request(stream: &TcpStream) -> Option<(HttpRequest, BufReader<TcpStream>)> {
    let cloned = stream.try_clone().ok()?;
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.trim().is_empty() { return None; }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 { return None; }
    let target = parts[1];
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut content_length = 0u64;
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 { break; }
        let t = line.trim();
        if t.is_empty() { break; }
        if let Some((k, v)) = t.split_once(':') {
            let kl = k.trim().to_lowercase();
            if kl == "content-length" {
                content_length = v.trim().parse().unwrap_or(0);
            }
            headers.insert(kl, v.trim().to_string());
        }
    }
    let is_stream_upload = parts[0] == "POST" && path == "/api/fs/upload";
    let mut body = String::new();
    if !is_stream_upload && content_length > 0 {
        if content_length > MAX_BODY_BYTES { return None; }
        let mut buf = vec![0u8; content_length as usize];
        if reader.read_exact(&mut buf).is_err() { return None; }
        body = String::from_utf8_lossy(&buf).into_owned();
    }
    Some((HttpRequest {
        method: parts[0].to_string(),
        path,
        query,
        headers,
        content_length,
        body,
    }, reader))
}

fn handle_devices_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body: &str,
    st: &Arc<Mutex<AppState>>,
    cfg: &Config,
    trigger: &Arc<(Mutex<bool>, Condvar)>,
) {
    match (method, path) {
        ("GET", "/api/devices") => {
            let json = st.lock().unwrap().to_json();
            http_response(stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        ("POST", "/api/rename") => {
            let parsed = parse_json(body);
            let mac = parsed.as_ref().and_then(|v| v.get("mac"))
                .and_then(|m| m.as_str()).unwrap_or("").to_lowercase();
            let mut name = parsed.as_ref().and_then(|v| v.get("name"))
                .and_then(|n| n.as_str()).unwrap_or("").trim().to_string();
            if name.chars().count() > 60 { name = name.chars().take(60).collect(); }
            if mac.is_empty() {
                http_response(stream, "400 Bad Request", "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"missing mac\"}");
                return;
            }
            let mut found = false;
            let snapshot = {
                let mut g = st.lock().unwrap();
                if let Some(d) = g.devices.get_mut(&mac) {
                    d.name = name;
                    found = true;
                }
                g.to_json()
            };
            if found {
                let tmp = format!("{}.tmp", cfg.data);
                if fs::write(&tmp, snapshot.as_bytes()).is_ok() {
                    let _ = fs::rename(&tmp, &cfg.data);
                }
                http_response(stream, "200 OK", "application/json; charset=utf-8", b"{\"ok\":true}");
            } else {
                http_response(stream, "404 Not Found", "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"device not found\"}");
            }
        }
        ("POST", "/api/scan") => {
            let (lock, cvar) = &**trigger;
            let mut flag = lock.lock().unwrap();
            *flag = true;
            cvar.notify_all();
            http_response(stream, "200 OK", "application/json; charset=utf-8", b"{\"ok\":true}");
        }
        ("POST", "/api/subnet") => {
            let parsed = parse_json(body);
            let subnet = parsed.as_ref().and_then(|v| v.get("subnet"))
                .and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            if !valid_subnet(&subnet) {
                http_response(stream, "400 Bad Request", "application/json; charset=utf-8",
                    b"{\"ok\":false,\"error\":\"invalid subnet, expected a.b.c (e.g. 172.18.16)\"}");
                return;
            }
            {
                let mut g = st.lock().unwrap();
                g.subnet = subnet.clone();
                g.subnet_pinned = true;
                let snapshot = g.to_json();
                let tmp = format!("{}.tmp", cfg.data);
                if fs::write(&tmp, snapshot.as_bytes()).is_ok() {
                    let _ = fs::rename(&tmp, &cfg.data);
                }
            }
            let (lock, cvar) = &**trigger;
            {
                let mut flag = lock.lock().unwrap();
                *flag = true;
                cvar.notify_all();
            }
            let resp = format!("{{\"ok\":true,\"subnet\":\"{}\"}}", json_esc(&subnet));
            http_response(stream, "200 OK", "application/json; charset=utf-8", resp.as_bytes());
        }
        _ => http_response(stream, "404 Not Found", "application/json; charset=utf-8",
            b"{\"ok\":false,\"error\":\"not found\"}"),
    }
}

pub(crate) fn handle_client(
    mut stream: TcpStream,
    st: &Arc<Mutex<AppState>>,
    cfg: &Config,
    trigger: &Arc<(Mutex<bool>, Condvar)>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(READ_TIMEOUT_SECS)));
    let (req, mut reader) = match parse_request(&stream) { Some(v) => v, None => return };
    if req.path == "/api/fs/upload" {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(UPLOAD_TIMEOUT_SECS)));
    }
    let method = req.method.as_str();
    let path = req.path.as_str();

    // Feature-module routers (each owns its own /api/<feature>/ namespace)
    if path.starts_with("/api/frp/") || path.starts_with("/api/wg/") {
        #[cfg(unix)]
        if path.starts_with("/api/frp/") {
            handle_frp_api(&mut stream, method, path, &req.body);
        } else {
            handle_wg_api(&mut stream, method, path, &req.query, &req.body);
        }
        #[cfg(windows)]
        if path.starts_with("/api/frp/") {
            handle_frp_api_win(&mut stream, method, path, &req.body);
        } else {
            handle_wg_api_win(&mut stream, method, path, &req.query, &req.body);
        }
    } else if path.starts_with("/api/sys/") {
        handle_sys_api(&mut stream, method, path, &req.query);
    } else if path.starts_with("/api/fs/") {
        handle_fs_api(&mut stream, method, path, &req.query, &req.body, req.content_length, &mut reader, cfg, &req.headers);
    } else {
        match (method, path) {
            ("GET", "/") => {
                let html = INDEX_HTML
                    .replace("__PAGE_TITLE__", &html_esc(&cfg.title))
                    .replace("__PLATFORM__", platform_name());
                http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes());
            }
            ("GET", "/api/health") => {
                http_response(&mut stream, "200 OK", "text/plain; charset=utf-8", b"ok");
            }
            _ => handle_devices_api(&mut stream, method, path, &req.body, st, cfg, trigger),
        }
    }
}