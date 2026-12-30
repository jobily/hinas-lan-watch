//! Change-event detection, de-duplication and webhook delivery.
//!
//! Zero third-party dependencies: plain HTTP/1.1 via `std::net::TcpStream`, and
//! HTTPS delegated to the system `curl` (curl.exe on Windows 10+, curl on Linux).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::common::*;
use crate::config::AppState;
use crate::oui::{mac_kind, vendor_for_mac, MacKind};

pub(crate) const MAX_EVENTS: usize = 300;
pub(crate) const MAX_DEDUP_KEYS: usize = 500;
pub(crate) const DEFAULT_DEDUP_SECS: u64 = 600;

// ---------------- Model ----------------

#[derive(Clone)]
pub(crate) struct AlertConfig {
    pub(crate) enabled: bool,
    pub(crate) webhooks: Vec<String>,
    pub(crate) token: String,
    pub(crate) format: String, // "json" | "markdown" | "wecom" | "wecom_text" | "serverchan"
    pub(crate) unknown_online: bool,
    pub(crate) known_offline: bool,
    pub(crate) ip_change: bool,
    pub(crate) offline_named_only: bool,
    pub(crate) ignore_self: bool,
    pub(crate) ignore_virtual: bool,
    pub(crate) dedup_secs: u64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhooks: Vec::new(),
            token: String::new(),
            format: "json".to_string(),
            unknown_online: true,
            known_offline: true,
            ip_change: true,
            offline_named_only: true,
            ignore_self: true,
            ignore_virtual: true,
            dedup_secs: DEFAULT_DEDUP_SECS,
        }
    }
}

impl AlertConfig {
    pub(crate) fn to_json(&self) -> String {
        let urls: Vec<String> = self.webhooks.iter().map(|u| jstr(u)).collect();
        format!(
            "{{\"enabled\":{},\"webhooks\":[{}],\"webhook_url\":\"{}\",\"token\":\"{}\",\"format\":\"{}\",\"unknown_online\":{},\"known_offline\":{},\"ip_change\":{},\"offline_named_only\":{},\"ignore_self\":{},\"ignore_virtual\":{},\"dedup_secs\":{}}}",
            self.enabled, urls.join(","), json_esc(&self.webhooks.join("\n")), json_esc(&self.token),
            json_esc(&self.format), self.unknown_online, self.known_offline, self.ip_change,
            self.offline_named_only, self.ignore_self, self.ignore_virtual, self.dedup_secs
        )
    }

    /// Patch only the keys present in `v`, leaving omitted fields untouched.
    pub(crate) fn apply_patch(&mut self, v: &JVal) -> Result<(), String> {
        if let Some(x) = v.get("enabled").and_then(|x| x.as_bool()) { self.enabled = x; }
        if let Some(a) = v.get("webhooks").and_then(|x| x.as_arr()) {
            self.webhooks = a.iter().filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        } else if let Some(s) = v.get("webhook_url").and_then(|x| x.as_str()) {
            self.webhooks = s.split(|ch: char| ch == '\n' || ch == ',')
                .map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(x) = v.get("token").and_then(|x| x.as_str()) { self.token = x.trim().to_string(); }
        if let Some(x) = v.get("format").and_then(|x| x.as_str()) {
            let f = x.trim().to_lowercase();
            if !matches!(f.as_str(), "json" | "markdown" | "wecom" | "wecom_text" | "serverchan") {
                return Err("format 仅支持 json / markdown / wecom / wecom_text / serverchan".to_string());
            }
            self.format = f;
        }
        if let Some(x) = v.get("unknown_online").and_then(|x| x.as_bool()) { self.unknown_online = x; }
        if let Some(x) = v.get("known_offline").and_then(|x| x.as_bool()) { self.known_offline = x; }
        if let Some(x) = v.get("ip_change").and_then(|x| x.as_bool()) { self.ip_change = x; }
        if let Some(x) = v.get("offline_named_only").and_then(|x| x.as_bool()) { self.offline_named_only = x; }
        if let Some(x) = v.get("ignore_self").and_then(|x| x.as_bool()) { self.ignore_self = x; }
        if let Some(x) = v.get("ignore_virtual").and_then(|x| x.as_bool()) { self.ignore_virtual = x; }
        if v.get("dedup_secs").is_some() {
            let n = json_num(v, "dedup_secs").unwrap_or(-1);
            if n < 0 || n > 86400 { return Err("dedup_secs 需在 0 ~ 86400 之间".to_string()); }
            self.dedup_secs = n as u64;
        }
        for url in &self.webhooks { validate_webhook_url(url)?; }
        if self.token.chars().any(|c| c.is_control()) {
            return Err("Token 含非法字符".to_string());
        }
        Ok(())
    }

    pub(crate) fn from_json(v: &JVal) -> Self {
        let mut c = Self::default();
        if let Some(x) = v.get("enabled").and_then(|x| x.as_bool()) { c.enabled = x; }
        let urls = v.get("webhooks").and_then(|x| x.as_arr())
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>());
        c.webhooks = urls.unwrap_or_else(|| {
            let raw = json_str(v, "webhook_url");
            raw.split(|ch: char| ch == '\n' || ch == ',')
                .map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
        });
        c.token = json_str(v, "token");
        let fmt = json_str(v, "format").to_lowercase();
        if matches!(fmt.as_str(), "json" | "markdown" | "wecom" | "wecom_text" | "serverchan") { c.format = fmt; }
        if let Some(x) = v.get("unknown_online").and_then(|x| x.as_bool()) { c.unknown_online = x; }
        if let Some(x) = v.get("known_offline").and_then(|x| x.as_bool()) { c.known_offline = x; }
        if let Some(x) = v.get("ip_change").and_then(|x| x.as_bool()) { c.ip_change = x; }
        if let Some(x) = v.get("offline_named_only").and_then(|x| x.as_bool()) { c.offline_named_only = x; }
        if let Some(x) = v.get("ignore_self").and_then(|x| x.as_bool()) { c.ignore_self = x; }
        if let Some(x) = v.get("ignore_virtual").and_then(|x| x.as_bool()) { c.ignore_virtual = x; }
        if let Some(x) = json_num(v, "dedup_secs") {
            c.dedup_secs = (x.max(0) as u64).clamp(0, 86400);
        }
        c
    }
}

#[derive(Clone)]
pub(crate) struct EventRec {
    pub(crate) ts: i64,
    pub(crate) kind: String,
    pub(crate) mac: String,
    pub(crate) ip: String,
    pub(crate) old_ip: String,
    pub(crate) name: String,
    pub(crate) hostname: String,
    pub(crate) vendor: String,
    pub(crate) device_type: String,
    pub(crate) message: String,
    pub(crate) delivered: bool,
    pub(crate) error: String,
}

impl EventRec {
    pub(crate) fn to_json(&self) -> String {
        format!(
            "{{\"ts\":{},\"kind\":\"{}\",\"mac\":\"{}\",\"ip\":\"{}\",\"old_ip\":\"{}\",\"name\":\"{}\",\"hostname\":\"{}\",\"vendor\":\"{}\",\"device_type\":\"{}\",\"message\":\"{}\",\"delivered\":{},\"error\":\"{}\"}}",
            self.ts, json_esc(&self.kind), json_esc(&self.mac), json_esc(&self.ip), json_esc(&self.old_ip),
            json_esc(&self.name), json_esc(&self.hostname), json_esc(&self.vendor), json_esc(&self.device_type),
            json_esc(&self.message), self.delivered, json_esc(&self.error)
        )
    }
    pub(crate) fn from_json(v: &JVal) -> Option<Self> {
        Some(Self {
            ts: json_num(v, "ts").unwrap_or(0),
            kind: json_str(v, "kind"),
            mac: json_str(v, "mac"),
            ip: json_str(v, "ip"),
            old_ip: json_str(v, "old_ip"),
            name: json_str(v, "name"),
            hostname: json_str(v, "hostname"),
            vendor: json_str(v, "vendor"),
            device_type: json_str(v, "device_type"),
            message: json_str(v, "message"),
            delivered: v.get("delivered").and_then(|x| x.as_bool()).unwrap_or(false),
            error: json_str(v, "error"),
        })
    }
}

pub(crate) struct AlertState {
    pub(crate) config: AlertConfig,
    pub(crate) events: Vec<EventRec>, // newest first
    pub(crate) dedup: HashMap<String, i64>, // "<kind>|<mac>" -> last alert timestamp
    pub(crate) suppressed: u64,
    pub(crate) skip_scans: u32, // baseline scan after startup / enabling
}

impl Default for AlertState {
    fn default() -> Self {
        Self {
            config: AlertConfig::default(),
            events: Vec::new(),
            dedup: HashMap::new(),
            suppressed: 0,
            skip_scans: 0,
        }
    }
}

impl AlertState {
    pub(crate) fn to_json(&self) -> String {
        let events: Vec<String> = self.events.iter().map(|e| e.to_json()).collect();
        let mut keys: Vec<&String> = self.dedup.keys().collect();
        keys.sort();
        let dedup: Vec<String> = keys.iter().map(|k| format!("{}:{}", jstr(k), self.dedup[*k])).collect();
        format!(
            "{{\"config\":{},\"events\":[{}],\"dedup\":{{{}}},\"suppressed\":{}}}",
            self.config.to_json(), events.join(","), dedup.join(","), self.suppressed
        )
    }

    pub(crate) fn summary_json(&self) -> String {
        let now = now_ts();
        let day = now.saturating_sub(86400);
        let ok = self.events.iter().filter(|e| e.delivered).count();
        let fail = self.events.iter().filter(|e| !e.delivered && e.kind != "test").count();
        let recent = self.events.iter().filter(|e| e.ts >= day).count();
        format!(
            "{{\"total\":{},\"recent_24h\":{},\"delivered\":{},\"failed\":{},\"suppressed\":{},\"dedup_keys\":{},\"skip_scans\":{}}}",
            self.events.len(), recent, ok, fail, self.suppressed, self.dedup.len(), self.skip_scans
        )
    }
}

pub(crate) fn alerts_path(data_path: &str) -> String {
    if let Some(base) = data_path.strip_suffix(".json") {
        format!("{}.alerts.json", base)
    } else {
        format!("{}.alerts.json", data_path)
    }
}

pub(crate) fn load_alert_state(data_path: &str) -> AlertState {
    let mut al = AlertState::default();
    if let Ok(content) = fs::read_to_string(alerts_path(data_path)) {
        if let Some(v) = parse_json(&content) {
            if let Some(c) = v.get("config") { al.config = AlertConfig::from_json(c); }
            if let Some(arr) = v.get("events").and_then(|x| x.as_arr()) {
                al.events = arr.iter().filter_map(EventRec::from_json).collect();
            }
            if let Some(m) = v.get("dedup").and_then(|x| x.as_obj()) {
                for (k, val) in m {
                    if let Some(ts) = val.as_i64() { al.dedup.insert(k.clone(), ts); }
                }
            }
            al.suppressed = json_num(&v, "suppressed").unwrap_or(0).max(0) as u64;
        }
    }
    // First scan after startup establishes a baseline; never replay historical alerts.
    if al.config.enabled { al.skip_scans = 1; }
    al
}

pub(crate) fn save_alert_state(al: &AlertState, data_path: &str) {
    let tmp = format!("{}.tmp", alerts_path(data_path));
    if fs::write(&tmp, al.to_json().as_bytes()).is_ok() {
        let _ = fs::rename(&tmp, alerts_path(data_path));
    }
}

// ---------------- Human-readable time (no chrono dependency) ----------------

fn local_offset_secs() -> i64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct TimeZoneInformation {
            bias: i32,
            standard_name: [u16; 32],
            standard_date: [u16; 8],
            standard_bias: i32,
            daylight_name: [u16; 32],
            daylight_date: [u16; 8],
            daylight_bias: i32,
        }
        extern "system" { fn GetTimeZoneInformation(tz: *mut TimeZoneInformation) -> u32; }
        let mut tz: TimeZoneInformation = unsafe { std::mem::zeroed() };
        let rid = unsafe { GetTimeZoneInformation(&mut tz) };
        let bias = tz.bias + if rid == 2 { tz.daylight_bias } else { tz.standard_bias };
        return -(bias as i64) * 60;
    }
    #[cfg(unix)]
    {
        // `date +%z` gives e.g. +0800; cached to avoid spawning per event.
        let s = cached_cmd(60000, "date", &["+%z"]);
        let s = s.trim();
        if s.len() >= 5 {
            let sign = if s.starts_with('-') { -1 } else { 1 };
            let digits: String = s.trim_start_matches(|c| c == '+' || c == '-').chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() >= 4 {
                if let (Ok(h), Ok(m)) = (digits[0..2].parse::<i64>(), digits[2..4].parse::<i64>()) {
                    return sign * (h * 3600 + m * 60);
                }
            }
        }
        0
    }
    #[cfg(not(any(unix, windows)))]
    { 0 }
}

pub(crate) fn fmt_time(ts: i64) -> String {
    fmt_time_offset(ts, local_offset_secs())
}

pub(crate) fn fmt_time_offset(ts: i64, offset: i64) -> String {
    if ts <= 0 { return "-".to_string(); }
    let z = ts + offset;
    let days = z.div_euclid(86400);
    let rem = z.rem_euclid(86400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Howard Hinnant civil_from_days: days since 1970-01-01 -> (y, m, d)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{}:{:02}", y, m, d, hh, mm, ss)
}

pub(crate) fn event_title(kind: &str) -> &'static str {
    match kind {
        "unknown_online" => "陌生设备上线",
        "known_offline" => "已知设备离线",
        "ip_change" => "设备 IP 变动",
        "test" => "Webhook 连通性测试",
        _ => "设备事件",
    }
}

fn device_label(name: &str, hostname: &str, vendor: &str, mac: &str) -> String {
    if !name.is_empty() { name.to_string() }
    else if !hostname.is_empty() { hostname.to_string() }
    else if !vendor.is_empty() { vendor.to_string() }
    else { mac.to_string() }
}

// ---------------- Detection ----------------

/// `before`: mac -> (was_online, ip, custom_name) captured before the scan updates `devices`.
pub(crate) fn detect_events(
    st: &mut AppState,
    before: &BTreeMap<String, (bool, String, String)>,
    now: i64,
) -> Vec<EventRec> {
    let cfg = &st.alerts.config;
    if !cfg.enabled || st.alerts.skip_scans > 0 {
        if st.alerts.skip_scans > 0 { st.alerts.skip_scans -= 1; }
        return Vec::new();
    }
    let mut produced = Vec::new();
    for (mac, dev) in &st.devices {
        if cfg.ignore_self && dev.is_self { continue; }
        if cfg.ignore_virtual && mac_kind(mac) == MacKind::Virtual { continue; }
        let prev = before.get(mac);
        let vendor = vendor_for_mac(mac);
        let label = device_label(&dev.name, &dev.hostname, &vendor, mac);
        let mut candidates: Vec<(&str, String, String)> = Vec::new();

        if cfg.unknown_online && prev.is_none() && dev.online {
            candidates.push((
                "unknown_online",
                String::new(),
                format!("发现新设备 {} 上线（{} / {}）", label, dev.ip, mac),
            ));
        }
        if cfg.ip_change && dev.online {
            if let Some((true, old_ip, _)) = prev {
                if !old_ip.is_empty() && old_ip.as_str() != dev.ip.as_str() {
                    candidates.push((
                        "ip_change",
                        old_ip.clone(),
                        format!("{} 的 IP 由 {} 变为 {}", label, old_ip, dev.ip),
                    ));
                }
            }
        }
        if cfg.known_offline && !dev.online {
            if let Some((true, _, _)) = prev {
                let known = !cfg.offline_named_only || !dev.name.is_empty() || !dev.hostname.is_empty();
                if known {
                    candidates.push((
                        "known_offline",
                        String::new(),
                        format!("{} 已离线（最后 IP {}）", label, dev.ip),
                    ));
                }
            }
        }

        for (kind, old_ip, message) in candidates {
            let key = format!("{}|{}", kind, mac);
            let window = cfg.dedup_secs as i64;
            if let Some(last) = st.alerts.dedup.get(&key) {
                if now - *last <= window {
                    st.alerts.suppressed += 1;
                    continue;
                }
            }
            st.alerts.dedup.insert(key, now);
            produced.push(EventRec {
                ts: now,
                kind: kind.to_string(),
                mac: mac.clone(),
                ip: dev.ip.clone(),
                old_ip,
                name: dev.name.clone(),
                hostname: dev.hostname.clone(),
                vendor: vendor.clone(),
                device_type: dev.device_type.clone(),
                message,
                delivered: false,
                error: String::new(),
            });
        }
    }
    if st.alerts.dedup.len() > MAX_DEDUP_KEYS {
        let mut keys: Vec<String> = st.alerts.dedup.keys().cloned().collect();
        keys.sort_by_key(|k| st.alerts.dedup[k].clone());
        let n = st.alerts.dedup.len() - MAX_DEDUP_KEYS;
        for k in keys.into_iter().take(n) { st.alerts.dedup.remove(&k); }
    }
    // Newest first in the persisted log; keep `produced` for delivery.
    for ev in produced.iter().rev() {
        st.alerts.events.insert(0, ev.clone());
    }
    if st.alerts.events.len() > MAX_EVENTS {
        st.alerts.events.truncate(MAX_EVENTS);
    }
    produced.sort_by_key(|e| e.ts); // deliver in chronological order
    produced
}

// ---------------- Webhook payload & transport ----------------

pub(crate) fn build_payload(cfg: &AlertConfig, ev: &EventRec) -> String {
    let title = event_title(&ev.kind);
    let time = fmt_time(ev.ts);
    let lines = format!(
        "### 内网设备提醒 · {}\n- 时间：{}\n- 设备：{}\n- IP：{}{}\n- MAC：{}\n- 厂商：{}\n- 类型：{}\n- 详情：{}",
        title, time,
        device_label(&ev.name, &ev.hostname, &ev.vendor, &ev.mac),
        ev.ip,
        if ev.old_ip.is_empty() { String::new() } else { format!("（原 {}）", ev.old_ip) },
        ev.mac,
        if ev.vendor.is_empty() { "未知".to_string() } else { ev.vendor.clone() },
        if ev.device_type.is_empty() { "-" } else { &ev.device_type },
        ev.message
    );
    let subject = format!("内网设备提醒 · {}", title);
    match cfg.format.as_str() {
        "markdown" => format!(
            "{{\"msgtype\":\"markdown\",\"markdown\":{{\"title\":\"{}\",\"text\":\"{}\"}}}}",
            json_esc(&subject), json_esc(&lines)
        ),
        "wecom" => format!(
            "{{\"msgtype\":\"markdown\",\"markdown\":{{\"content\":\"{}\"}}}}",
            json_esc(&lines)
        ),
        "wecom_text" => {
            // 企业微信文本消息：纯文本，不带 Markdown 标记。
            let plain = format!(
                "【{}】\n时间：{}\n设备：{}\nIP：{}{}\nMAC：{}\n厂商：{}\n类型：{}\n详情：{}",
                subject, time,
                device_label(&ev.name, &ev.hostname, &ev.vendor, &ev.mac),
                ev.ip,
                if ev.old_ip.is_empty() { String::new() } else { format!("（原 {}）", ev.old_ip) },
                ev.mac,
                if ev.vendor.is_empty() { "未知".to_string() } else { ev.vendor.clone() },
                if ev.device_type.is_empty() { "-" } else { &ev.device_type },
                ev.message
            );
            format!("{{\"msgtype\":\"text\",\"text\":{{\"content\":\"{}\"}}}}", json_esc(&plain))
        }
        "serverchan" => {
            // Server酱 Turbo: POST JSON {title, desp}; desp supports Markdown.
            // Drop the redundant first heading line since it is already in `title`.
            let desp = lines.split_once('\n').map(|(_, rest)| rest.trim_start()).unwrap_or(&lines);
            format!(
                "{{\"title\":\"{}\",\"desp\":\"{}\"}}",
                json_esc(&subject), json_esc(desp)
            )
        }
        _ => format!(
            "{{\"event\":\"{}\",\"event_name\":\"{}\",\"title\":\"{}\",\"desp\":\"{}\",\"ts\":{},\"time\":\"{}\",\"mac\":\"{}\",\"ip\":\"{}\",\"old_ip\":\"{}\",\"name\":\"{}\",\"hostname\":\"{}\",\"vendor\":\"{}\",\"device_type\":\"{}\",\"message\":\"{}\"}}",
            json_esc(&ev.kind), json_esc(title), json_esc(&subject), json_esc(&lines),
            ev.ts, json_esc(&time), json_esc(&ev.mac),
            json_esc(&ev.ip), json_esc(&ev.old_ip), json_esc(&ev.name), json_esc(&ev.hostname),
            json_esc(&ev.vendor), json_esc(&ev.device_type), json_esc(&ev.message)
        ),
    }
}

pub(crate) fn validate_webhook_url(url: &str) -> Result<(), String> {
    if url.len() > 1024 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL 含非法字符或过长".to_string());
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("仅支持 http:// 或 https://".to_string());
    }
    let rest = &url[url.find("://").unwrap() + 3..];
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return Err("URL 主机部分无效".to_string());
    }
    Ok(())
}

fn post_http(token: &str, payload: &str, host: &str, path: &str) -> Result<String, String> {
    let addr = host.to_socket_addrs().map_err(|e| format!("域名解析失败: {}", e))?.next()
        .ok_or_else(|| "域名无可用地址".to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("连接失败: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(8)));
    let token_hdr = if token.is_empty() { String::new() }
        else { format!("X-LanWatch-Token: {}\r\n", token) };
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nUser-Agent: lan-watch/1.0\r\nAccept: application/json\r\n{}Connection: close\r\n\r\n{}",
        path, host, payload.len(), token_hdr, payload
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("发送失败: {}", e))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| format!("读取响应失败: {}", e))?;
    let code = line.split_whitespace().nth(1).unwrap_or("0").parse::<u16>().unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(format!("HTTP {}", code));
    }
    let mut content_len: usize = 0;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).map_err(|e| format!("读取响应失败: {}", e))? == 0 { break; }
        if h == "\r\n" || h == "\n" { break; }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    let mut body = String::new();
    if content_len > 0 {
        let _ = reader.take(content_len as u64).read_to_string(&mut body);
    }
    Ok(body)
}

fn post_https(url: &str, token: &str, payload: &str) -> Result<String, String> {
    let bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(bin);
    cmd.args(["-sS", "--connect-timeout", "5", "--max-time", "8", "-X", "POST",
        "-H", "Content-Type: application/json", "-H", "User-Agent: lan-watch/1.0",
        "-w", "\n%{http_code}", "--data-binary", "@-"])
        .arg(url)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !token.is_empty() {
        cmd.arg("-H").arg(format!("X-LanWatch-Token: {}", token));
    }
    let mut child = cmd.spawn().map_err(|e| format!("HTTPS 推送需要 curl: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("等待 curl 失败: {}", e))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let code = text.trim().rsplit('\n').next().unwrap_or("0").trim().parse::<u16>().unwrap_or(0);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { format!("curl 退出码 {}", out.status) } else { err });
    }
    if !(200..300).contains(&code) {
        return Err(format!("HTTP {}", code));
    }
    let body = match text.rsplit_once('\n') {
        Some((b, _)) => b.to_string(),
        None => String::new(),
    };
    Ok(body)
}

pub(crate) fn post_webhook(url: &str, token: &str, payload: &str, format: &str) -> Result<(), String> {
    validate_webhook_url(url)?;
    if token.chars().any(|c| c.is_control()) {
        return Err("Token 含非法字符".to_string());
    }
    let rest = &url[url.find("://").unwrap() + 3..];
    let (authority, path) = match rest.find('/') {
        Some(p) => (&rest[..p], &rest[p..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "端口无效".to_string())?),
        None => (authority, if url.starts_with("https://") { 443 } else { 80 }),
    };
    let host_hdr = if port == 80 || port == 443 { host.to_string() } else { format!("{}:{}", host, port) };
    let body = if url.starts_with("https://") { post_https(url, token, payload)? }
    else { post_http(token, payload, &host_hdr, path)? };
    // Some providers report logical errors with HTTP 200 plus a JSON status code.
    if let Some(v) = parse_json(&body) {
        if format == "serverchan" {
            if let Some(code) = v.get("code").and_then(|x| x.as_i64()) {
                if code != 0 {
                    let msg = json_str(&v, "message");
                    return Err(if msg.is_empty() { format!("Server酱 code={}", code) }
                        else { format!("Server酱 code={}: {}", code, msg) });
                }
            }
        } else if format == "wecom" || format == "wecom_text" {
            if let Some(code) = v.get("errcode").and_then(|x| x.as_i64()) {
                if code != 0 {
                    let msg = json_str(&v, "errmsg");
                    return Err(if msg.is_empty() { format!("企业微信 errcode={}", code) }
                        else { format!("企业微信 errcode={}: {}", code, msg) });
                }
            }
        }
    }
    Ok(())
}

fn mark_result(st: &Arc<Mutex<AppState>>, ev: &EventRec, delivered: bool, error: &str, data_path: &str) {
    let mut g = st.lock().unwrap();
    if let Some(rec) = g.alerts.events.iter_mut().find(|x| {
        x.ts == ev.ts && x.kind == ev.kind && x.mac == ev.mac && x.message == ev.message
    }) {
        rec.delivered = delivered;
        rec.error = error.to_string();
    }
    save_alert_state(&g.alerts, data_path);
}

/// Sends a batch of events in a background thread so the scanner never blocks on HTTP.
pub(crate) fn deliver_events(st: Arc<Mutex<AppState>>, events: Vec<EventRec>, data_path: &str) {
    if events.is_empty() { return; }
    let data_path = data_path.to_string();
    thread::spawn(move || {
        for ev in events {
            let cfg = { st.lock().unwrap().alerts.config.clone() };
            if !cfg.enabled {
                mark_result(&st, &ev, false, "提醒已停用", &data_path);
                continue;
            }
            if cfg.webhooks.is_empty() {
                mark_result(&st, &ev, false, "未配置 Webhook 地址", &data_path);
                continue;
            }
            let payload = build_payload(&cfg, &ev);
            let mut errs = Vec::new();
            for url in &cfg.webhooks {
                if let Err(e) = post_webhook(url, &cfg.token, &payload, &cfg.format) {
                    errs.push(format!("{} -> {}", url, e));
                }
            }
            if errs.is_empty() { mark_result(&st, &ev, true, "", &data_path); }
            else { mark_result(&st, &ev, false, &errs.join("; "), &data_path); }
        }
    });
}

// ---------------- Unit tests ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Device;

    fn state() -> AppState {
        AppState {
            devices: BTreeMap::new(),
            last_scan: 0,
            scanning: false,
            scan_count: 0,
            subnet: "172.18.16".to_string(),
            interval: 30,
            alerts: AlertState::default(),
        }
    }

    #[test]
    fn dedup_and_event_kinds() {
        let mut st = state();
        st.alerts.config.enabled = true;
        st.alerts.config.dedup_secs = 600;
        let mac = "00:11:22:33:44:55";
        let mut d = Device::new(mac.to_string(), "172.18.16.50".to_string(), 1000, false);
        d.online = true; d.name = "NAS".to_string();
        st.devices.insert(mac.to_string(), d.clone());
        let before: BTreeMap<String, (bool, String, String)> = BTreeMap::new();
        let evs = detect_events(&mut st, &before, 1000);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, "unknown_online");

        // Same MAC within dedup window is suppressed.
        let evs2 = detect_events(&mut st, &before, 1100);
        assert!(evs2.is_empty());
        assert_eq!(st.alerts.suppressed, 1);

        // IP change is a distinct event kind.
        let mut before2 = BTreeMap::new();
        before2.insert(mac.to_string(), (true, "172.18.16.50".to_string(), "NAS".to_string()));
        d.ip = "172.18.16.60".to_string();
        st.devices.insert(mac.to_string(), d.clone());
        let evs3 = detect_events(&mut st, &before2, 1700);
        assert_eq!(evs3.len(), 1);
        assert_eq!(evs3[0].kind, "ip_change");
        assert_eq!(evs3[0].old_ip, "172.18.16.50");

        // Known named device going offline.
        d.online = false;
        st.devices.insert(mac.to_string(), d);
        let evs4 = detect_events(&mut st, &before2, 1701);
        assert_eq!(evs4.len(), 1);
        assert_eq!(evs4[0].kind, "known_offline");
    }

    #[test]
    fn baseline_skips_first_scan() {
        let mut st = state();
        st.alerts.config.enabled = true;
        st.alerts.skip_scans = 1;
        let mut d = Device::new("00:11:22:33:44:66".to_string(), "172.18.16.51".to_string(), 1000, false);
        d.online = true;
        st.devices.insert(d.mac.clone(), d);
        let before = BTreeMap::new();
        assert!(detect_events(&mut st, &before, 1000).is_empty());
        assert_eq!(st.alerts.skip_scans, 0);
        // Second scan reports it.
        assert_eq!(detect_events(&mut st, &before, 1030).len(), 1);
    }

    #[test]
    fn payload_formats_and_url_validation() {
        let cfg = AlertConfig::default();
        let ev = EventRec {
            ts: 1798525983, kind: "unknown_online".to_string(), mac: "aa:bb:cc:dd:ee:ff".to_string(),
            ip: "172.18.16.9".to_string(), old_ip: String::new(), name: "测试\"设备".to_string(),
            hostname: String::new(), vendor: "Dell Inc.".to_string(), device_type: "computer".to_string(),
            message: "发现新设备".to_string(), delivered: false, error: String::new(),
        };
        let p = build_payload(&cfg, &ev);
        assert!(p.contains("\"event\":\"unknown_online\""));
        assert!(p.contains("测试\\\"设备"));
        let pv = parse_json(&p).unwrap();
        assert!(pv.get("title").and_then(|x| x.as_str()).unwrap().contains("陌生设备上线"));
        assert!(pv.get("desp").and_then(|x| x.as_str()).unwrap().contains("测试\"设备"));
        let mut md = cfg.clone(); md.format = "markdown".to_string();
        assert!(parse_json(&build_payload(&md, &ev)).is_some());
        md.format = "wecom".to_string();
        assert!(parse_json(&build_payload(&md, &ev)).is_some());
        md.format = "wecom_text".to_string();
        let wt = build_payload(&md, &ev);
        let wtv = parse_json(&wt).unwrap();
        assert_eq!(wtv.get("msgtype").and_then(|x| x.as_str()), Some("text"));
        let content = wtv.get("text").and_then(|x| x.get("content")).and_then(|x| x.as_str()).unwrap();
        assert!(content.starts_with("【内网设备提醒 · 陌生设备上线】"));
        assert!(content.contains("时间："));
        assert!(content.contains("测试\"设备"));
        assert!(!content.contains("###"));
        assert!(!content.contains("- 时间："));
        md.format = "serverchan".to_string();
        let sc = build_payload(&md, &ev);
        let scv = parse_json(&sc).unwrap();
        assert_eq!(scv.get("title").and_then(|x| x.as_str()),
            Some("内网设备提醒 · 陌生设备上线"));
        let desp = scv.get("desp").and_then(|x| x.as_str()).unwrap();
        assert!(desp.starts_with("- 时间："));
        assert!(desp.contains("测试\"设备"));
        assert!(sc.contains("测试\\\"设备"));
        assert!(scv.get("event").is_none());
        let mut patch = JVal::Obj(BTreeMap::new());
        if let JVal::Obj(ref mut m) = patch { m.insert("format".to_string(), JVal::Str("serverchan".to_string())); }
        assert!(md.apply_patch(&patch).is_ok());
        if let JVal::Obj(ref mut m) = patch { m.insert("format".to_string(), JVal::Str("wecom_text".to_string())); }
        assert!(md.apply_patch(&patch).is_ok());
        assert!(validate_webhook_url("https://oapi.dingtalk.com/robot/send?access_token=abc").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8080/hook").is_ok());
        assert!(validate_webhook_url("file:///etc/passwd").is_err());
        assert!(validate_webhook_url("https://a.com/\r\nX-Evil: 1").is_err());
    }

    #[test]
    fn fmt_time_basics() {
        assert_eq!(fmt_time_offset(0, 0), "-");
        assert_eq!(fmt_time_offset(1798525983, 0), "2026-12-29 06:33:03");
        assert_eq!(fmt_time_offset(1798525983, 8 * 3600), "2026-12-29 14:33:03");
    }
}
