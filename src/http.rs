use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use crate::common::*;
use crate::config::*;
use crate::frp::*;
use crate::wireguard::*;
use crate::fs_browser::*;
use crate::sysmon::*;
use crate::web_ui::*;

pub(crate) fn handle_client(mut stream: TcpStream, st: &Arc<Mutex<AppState>>, cfg: &Config, trigger: &Arc<(Mutex<bool>, Condvar)>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let cloned = match stream.try_clone() { Ok(c) => c, Err(_) => return };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.trim().is_empty() { return; }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 { return; }
    let method = parts[0].to_string();
    let path = parts[1].split('?').next().unwrap_or("/").to_string();
    let query = if let Some(pos) = parts[1].find('?') { parts[1][pos + 1..].to_string() } else { String::new() };

    let mut content_length = 0usize;
    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 { break; }
        let t = line.trim();
        if t.is_empty() { break; }
        if let Some((k, v)) = t.split_once(':') {
            let kl = k.trim().to_lowercase();
            if kl == "content-length" {
                content_length = v.trim().parse().unwrap_or(0).min(1024 * 1024);
            }
            headers.insert(kl, v.trim().to_string());
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        if reader.read_exact(&mut body).is_err() { return; }
    }
    let body_str = String::from_utf8_lossy(&body).to_string();

    if path.starts_with("/api/frp/") {
        handle_frp_api(&mut stream, method.as_str(), &path, &body_str);
        return;
    }
    if path.starts_with("/api/wg/") {
        handle_wg_api(&mut stream, method.as_str(), &path, &query, &body_str);
        return;
    }
    if path.starts_with("/api/sys/") {
        handle_sys_api(&mut stream, method.as_str(), &path, &query);
        return;
    }
    if path.starts_with("/api/fs/") {
        handle_fs_api(&mut stream, method.as_str(), &path, &query, &body_str, &cfg, &headers);
        return;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let html = INDEX_HTML.replace("__PAGE_TITLE__", &html_esc(&cfg.title));
            http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes());
        }
        ("GET", "/api/health") => {
            http_response(&mut stream, "200 OK", "text/plain; charset=utf-8", b"ok");
        }
        ("GET", "/api/devices") => {
            let json = st.lock().unwrap().to_json();
            http_response(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes());
        }
        ("POST", "/api/rename") => {
            let parsed = parse_json(&body_str);
            let mac = parsed.as_ref().and_then(|v| v.get("mac")).and_then(|m| m.as_str()).unwrap_or("").to_lowercase();
            let mut name: String = parsed.as_ref().and_then(|v| v.get("name")).and_then(|n| n.as_str()).unwrap_or("").trim().to_string();
            if name.chars().count() > 60 {
                name = name.chars().take(60).collect();
            }
            if mac.is_empty() {
                http_response(&mut stream, "400 Bad Request", "application/json; charset=utf-8", b"{\"ok\":false,\"error\":\"missing mac\"}");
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
                http_response(&mut stream, "200 OK", "application/json; charset=utf-8", b"{\"ok\":true}");
            } else {
                http_response(&mut stream, "404 Not Found", "application/json; charset=utf-8", b"{\"ok\":false,\"error\":\"device not found\"}");
            }
        }
        ("POST", "/api/scan") => {
            let (lock, cvar) = &**trigger;
            let mut flag = lock.lock().unwrap();
            *flag = true;
            cvar.notify_all();
            http_response(&mut stream, "200 OK", "application/json; charset=utf-8", b"{\"ok\":true}");
        }
        _ => {
            http_response(&mut stream, "404 Not Found", "application/json; charset=utf-8", b"{\"ok\":false,\"error\":\"not found\"}");
        }
    }
}
