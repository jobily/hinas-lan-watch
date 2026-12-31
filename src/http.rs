//! HTTP/1.1 request parsing and top-level router.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::auth;
use crate::common::*;
use crate::config::*;
use crate::db::handle_db_api;
use crate::events::*;
#[cfg(unix)]
use crate::frp::handle_frp_api;
#[cfg(windows)]
use crate::frp_win::handle_frp_api_win;
use crate::fs_browser::handle_fs_api;
use crate::nav::handle_nav_api;
use crate::sysmon::handle_sys_api;
use crate::web_ui::{INDEX_HTML, LOGIN_HTML};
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
        _ => http_response(stream, "404 Not Found", "application/json; charset=utf-8",
            b"{\"ok\":false,\"error\":\"not found\"}"),
    }
}

fn handle_alerts_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body: &str,
    st: &Arc<Mutex<AppState>>,
    cfg: &Config,
) {
    match (method, path) {
        ("GET", "/api/alerts") => {
            let json = {
                let g = st.lock().unwrap();
                let evs: Vec<String> = g.alerts.events.iter().map(|e| e.to_json()).collect();
                format!("{{\"ok\":true,\"config\":{},\"stats\":{},\"events\":[{}]}}",
                    g.alerts.config.to_json(), g.alerts.summary_json(), evs.join(","))
            };
            api_json(stream, "200 OK", &json);
        }
        ("POST", "/api/alerts/config") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON 配置")); return; }
            };
            let mut g = st.lock().unwrap();
            let was_enabled = g.alerts.config.enabled;
            let mut new_cfg = g.alerts.config.clone();
            if let Err(e) = new_cfg.apply_patch(&v) {
                api_json(stream, "400 Bad Request", &j_err(&e));
                return;
            }
            g.alerts.config = new_cfg;
            if !was_enabled && g.alerts.config.enabled { g.alerts.skip_scans = 1; }
            save_alert_state(&g.alerts, &cfg.data);
            let out = g.alerts.config.to_json();
            drop(g);
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"config\":{}}}", out));
        }
        ("POST", "/api/alerts/test") => {
            let (ev, acfg) = {
                let mut g = st.lock().unwrap();
                let ev = EventRec {
                    ts: now_ts(), kind: "test".to_string(), mac: String::new(), ip: String::new(),
                    old_ip: String::new(), name: String::new(), hostname: String::new(),
                    vendor: String::new(), device_type: String::new(),
                    message: "Webhook 连通性测试".to_string(), delivered: false, error: String::new(),
                };
                g.alerts.events.insert(0, ev.clone());
                if g.alerts.events.len() > MAX_EVENTS { g.alerts.events.truncate(MAX_EVENTS); }
                (ev, g.alerts.config.clone())
            };
            let (delivered, error) = if acfg.webhooks.is_empty() {
                (false, "未配置 Webhook 地址".to_string())
            } else {
                let payload = build_payload(&acfg, &ev);
                let mut errs = Vec::new();
                for url in &acfg.webhooks {
                    if let Err(e) = post_webhook(url, &acfg.token, &payload, &acfg.format) {
                        errs.push(format!("{} -> {}", url, e));
                    }
                }
                (errs.is_empty(), errs.join("; "))
            };
            {
                let mut g = st.lock().unwrap();
                if let Some(rec) = g.alerts.events.iter_mut().find(|x| x.ts == ev.ts && x.kind == "test") {
                    rec.delivered = delivered;
                    rec.error = error.clone();
                }
                save_alert_state(&g.alerts, &cfg.data);
            }
            api_json(stream, "200 OK", &format!(
                "{{\"ok\":{},\"delivered\":{},\"error\":\"{}\"}}", delivered, delivered, json_esc(&error)
            ));
        }
        ("POST", "/api/alerts/clear") => {
            let mut g = st.lock().unwrap();
            g.alerts.events.clear();
            g.alerts.suppressed = 0;
            save_alert_state(&g.alerts, &cfg.data);
            drop(g);
            api_json(stream, "200 OK", &j_ok("事件记录已清空"));
        }
        ("POST", "/api/alerts/dedup/clear") => {
            let mut g = st.lock().unwrap();
            g.alerts.dedup.clear();
            save_alert_state(&g.alerts, &cfg.data);
            drop(g);
            api_json(stream, "200 OK", &j_ok("去重缓存已清空"));
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

/// HTTP response with additional raw headers (e.g. `Set-Cookie`).
fn http_response_extra(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, String)],
) {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}\r\n",
        status,
        content_type,
        body.len(),
        extra.iter().map(|(k, v)| format!("{}: {}\r\n", k, v)).collect::<String>()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    let _ = std::io::Write::write_all(stream, &out);
}

/// Login, logout and password-change endpoints (public namespace `/api/auth/`).
fn handle_auth_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body: &str,
    cookie_header: &str,
) {
    const JSON: &str = "application/json; charset=utf-8";
    match (method, path) {
        ("POST", "/api/auth/login") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; }
            };
            let user = json_str(&v, "user");
            let password = json_str(&v, "password");
            match auth::verify_login(&user, &password) {
                Some(name) => http_response_extra(stream, "200 OK", JSON,
                    format!("{{\"ok\":true,\"user\":\"{}\"}}", json_esc(&name)).as_bytes(),
                    &[("Set-Cookie", auth::cookie_for(&name))]),
                None => http_response(stream, "401 Unauthorized", JSON,
                    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_esc("用户名或密码错误")).as_bytes()),
            }
        }
        ("GET", "/api/auth/me") => {
            match auth::current_user(cookie_header) {
                Some(name) => api_json(stream, "200 OK",
                    &format!("{{\"ok\":true,\"user\":\"{}\"}}", json_esc(&name))),
                None => api_json(stream, "401 Unauthorized",
                    &"{\"ok\":false,\"error\":\"未登录\",\"auth\":true}"),
            }
        }
        ("POST", "/api/auth/logout") => {
            http_response_extra(stream, "200 OK", JSON, b"{\"ok\":true}",
                &[("Set-Cookie", auth::clear_cookie())]);
        }
        ("POST", "/api/auth/password") => {
            let Some(user) = auth::current_user(cookie_header) else {
                api_json(stream, "401 Unauthorized", &"{\"ok\":false,\"error\":\"未登录\",\"auth\":true}");
                return;
            };
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON")); return; }
            };
            match auth::change_password(&user, &json_str(&v, "old"), &json_str(&v, "new")) {
                Ok(()) => api_json(stream, "200 OK", &j_ok("密码已修改，请重新登录")),
                Err(e) => api_json(stream, "200 OK", &j_err(&e)),
            }
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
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
    let cookie_header = req.headers.get("cookie").cloned().unwrap_or_default();
    let auth_user = auth::current_user(&cookie_header);

    // Auth namespace is public (login / logout / me / password change).
    if path.starts_with("/api/auth/") {
        handle_auth_api(&mut stream, method, path, &req.body, &cookie_header);
        return;
    }

    // Pages: without a session only the login page is served.
    if path == "/" || path == "/login" {
        if path == "/login" && auth_user.is_some() {
            http_response_extra(&mut stream, "302 Found", "text/plain; charset=utf-8",
                b"redirecting", &[("Location", "/".to_string())]);
            return;
        }
        if path == "/" && auth_user.is_some() {
            let html = INDEX_HTML
                .replace("__PAGE_TITLE__", &html_esc(&cfg.title))
                .replace("__PLATFORM__", platform_name());
            http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes());
            return;
        }
        let html = LOGIN_HTML.replace("__PAGE_TITLE__", &html_esc(&cfg.title));
        http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes());
        return;
    }

    // Every other API requires a valid session (health probe stays public).
    if path.starts_with("/api/") && path != "/api/health" && auth_user.is_none() {
        api_json(&mut stream, "401 Unauthorized", &"{\"ok\":false,\"error\":\"未登录\",\"auth\":true}");
        return;
    }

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
    } else if path.starts_with("/api/nav") {
        handle_nav_api(&mut stream, method, path, &req.body, &req.headers, cfg);
    } else if path.starts_with("/api/db/") {
        handle_db_api(&mut stream, method, path, &req.query, &req.body, cfg);
    } else if path.starts_with("/api/alerts") {
        handle_alerts_api(&mut stream, method, path, &req.body, st, cfg);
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