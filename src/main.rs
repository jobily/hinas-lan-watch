use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HISTORY: usize = 200;
const OFFLINE_AFTER_MISSES: u32 = 4;

fn now_ts() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------------- Minimal JSON parser ----------------
#[derive(Clone, Debug)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn get(&self, k: &str) -> Option<&JVal> {
        match self { JVal::Obj(m) => m.get(k), _ => None }
    }
    fn as_str(&self) -> Option<&str> {
        match self { JVal::Str(s) => Some(s.as_str()), _ => None }
    }
    fn as_i64(&self) -> Option<i64> {
        match self { JVal::Num(n) => Some(*n as i64), _ => None }
    }
    fn as_bool(&self) -> Option<bool> {
        match self { JVal::Bool(b) => Some(*b), _ => None }
    }
    fn as_arr(&self) -> Option<&Vec<JVal>> {
        match self { JVal::Arr(a) => Some(a), _ => None }
    }
}

struct JParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JParser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        if self.i + 4 > self.b.len() { return None; }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).ok()?;
        self.i += 4;
        u32::from_str_radix(s, 16).ok()
    }
    fn parse_str(&mut self) -> Option<String> {
        if self.b.get(self.i) != Some(&b'"') { return None; }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let e = *self.b.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let h1 = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&h1) && self.b.get(self.i) == Some(&b'\\') && self.b.get(self.i + 1) == Some(&b'u') {
                                self.i += 2;
                                let h2 = self.hex4()?;
                                if (0xDC00..=0xDFFF).contains(&h2) {
                                    let code = 0x10000 + ((h1 - 0xD800) << 10) + (h2 - 0xDC00);
                                    out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                                } else {
                                    out.push(char::REPLACEMENT_CHARACTER);
                                }
                            } else {
                                out.push(char::from_u32(h1).unwrap_or(char::REPLACEMENT_CHARACTER));
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {
                    let start = self.i - 1;
                    let mut end = self.i;
                    while end < self.b.len() && self.b[end] >= 0x20 && self.b[end] != b'"' && self.b[end] != b'\\' {
                        end += 1;
                    }
                    if let Ok(s) = std::str::from_utf8(&self.b[start..end]) {
                        out.push_str(s);
                    }
                    self.i = end;
                }
            }
        }
        None
    }
    fn val(&mut self) -> Option<JVal> {
        self.ws();
        let c = *self.b.get(self.i)?;
        match c {
            b'"' => self.parse_str().map(JVal::Str),
            b'{' => {
                self.i += 1;
                let mut m = BTreeMap::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') { self.i += 1; return Some(JVal::Obj(m)); }
                loop {
                    self.ws();
                    let k = self.parse_str()?;
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') { return None; }
                    self.i += 1;
                    let v = self.val()?;
                    m.insert(k, v);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => { self.i += 1; }
                        Some(b'}') => { self.i += 1; return Some(JVal::Obj(m)); }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') { self.i += 1; return Some(JVal::Arr(a)); }
                loop {
                    a.push(self.val()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => { self.i += 1; }
                        Some(b']') => { self.i += 1; return Some(JVal::Arr(a)); }
                        _ => return None,
                    }
                }
            }
            b't' if self.b[self.i..].starts_with(b"true") => { self.i += 4; Some(JVal::Bool(true)) }
            b'f' if self.b[self.i..].starts_with(b"false") => { self.i += 5; Some(JVal::Bool(false)) }
            b'n' if self.b[self.i..].starts_with(b"null") => { self.i += 4; Some(JVal::Null) }
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                while self.i < self.b.len() && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).ok()?;
                s.parse::<f64>().ok().map(JVal::Num)
            }
            _ => None,
        }
    }
}

fn parse_json(s: &str) -> Option<JVal> {
    let mut p = JParser { b: s.as_bytes(), i: 0 };
    p.val()
}

// ---------------- Model ----------------
#[derive(Clone)]
struct Session {
    ip: String,
    start: i64,
    end: i64, // 0 = still online
}

impl Session {
    fn to_json(&self) -> String {
        format!("{{\"ip\":\"{}\",\"start\":{},\"end\":{}}}", json_esc(&self.ip), self.start, self.end)
    }
    fn from_json(v: &JVal) -> Option<Self> {
        Some(Self {
            ip: v.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            start: v.get("start").and_then(|x| x.as_i64()).unwrap_or(0),
            end: v.get("end").and_then(|x| x.as_i64()).unwrap_or(0),
        })
    }
}

#[derive(Clone)]
struct Device {
    mac: String,
    name: String,
    ip: String,
    online: bool,
    is_self: bool,
    first_seen: i64,
    last_seen: i64,
    current_start: i64,
    last_offline: i64,
    miss_count: u32,
    history: Vec<Session>,
}

impl Device {
    fn new(mac: String, ip: String, now: i64, is_self: bool) -> Self {
        Self {
            mac, name: String::new(), ip, online: false, is_self,
            first_seen: now, last_seen: now, current_start: 0, last_offline: 0, miss_count: 0, history: Vec::new(),
        }
    }
    fn to_json(&self) -> String {
        let hist: Vec<String> = self.history.iter().map(|s| s.to_json()).collect();
        format!(
            "{{\"mac\":\"{}\",\"name\":\"{}\",\"vendor\":\"{}\",\"ip\":\"{}\",\"online\":{},\"is_self\":{},\"first_seen\":{},\"last_seen\":{},\"current_start\":{},\"last_offline\":{},\"miss_count\":{},\"history\":[{}]}}",
            json_esc(&self.mac), json_esc(&self.name), json_esc(&guess_vendor(&self.mac)), json_esc(&self.ip),
            self.online, self.is_self, self.first_seen, self.last_seen, self.current_start, self.last_offline,
            self.miss_count, hist.join(",")
        )
    }
    fn from_json(v: &JVal) -> Option<Self> {
        let mac = v.get("mac")?.as_str()?.to_string();
        let mut history: Vec<Session> = v.get("history").and_then(|h| h.as_arr())
            .map(|arr| arr.iter().filter_map(Session::from_json).collect()).unwrap_or_default();
        let mut dev = Self {
            mac,
            name: v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ip: v.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            online: v.get("online").and_then(|x| x.as_bool()).unwrap_or(false),
            is_self: v.get("is_self").and_then(|x| x.as_bool()).unwrap_or(false),
            first_seen: v.get("first_seen").and_then(|x| x.as_i64()).unwrap_or(0),
            last_seen: v.get("last_seen").and_then(|x| x.as_i64()).unwrap_or(0),
            current_start: v.get("current_start").and_then(|x| x.as_i64()).unwrap_or(0),
            last_offline: v.get("last_offline").and_then(|x| x.as_i64()).unwrap_or(0),
            miss_count: 0,
            history: Vec::new(),
        };
        if !dev.online {
            for s in history.iter_mut() { if s.end == 0 { s.end = dev.last_seen.max(s.start); } }
        }
        dev.history = history;
        Some(dev)
    }
}

struct AppState {
    devices: BTreeMap<String, Device>,
    last_scan: i64,
    scanning: bool,
    scan_count: u64,
    subnet: String,
    interval: u64,
}

impl AppState {
    fn to_json(&self) -> String {
        let devs: Vec<String> = self.devices.values().map(|d| d.to_json()).collect();
        format!(
            "{{\"now\":{},\"last_scan\":{},\"scanning\":{},\"scan_count\":{},\"subnet\":\"{}\",\"interval\":{},\"devices\":[{}]}}",
            now_ts(), self.last_scan, self.scanning, self.scan_count, json_esc(&self.subnet), self.interval, devs.join(",")
        )
    }
}

fn load_state(path: &str) -> BTreeMap<String, Device> {
    let mut map = BTreeMap::new();
    if let Ok(content) = fs::read_to_string(path) {
        if let Some(v) = parse_json(&content) {
            if let Some(arr) = v.get("devices").and_then(|d| d.as_arr()) {
                for dv in arr {
                    if let Some(d) = Device::from_json(dv) {
                        map.insert(d.mac.clone(), d);
                    }
                }
            }
        }
    }
    map
}

fn save_state(st: &AppState, path: &str) {
    let json = st.to_json();
    let tmp = format!("{}.tmp", path);
    if fs::write(&tmp, json.as_bytes()).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

fn guess_vendor(mac: &str) -> String {
    let m = mac.to_lowercase();
    let table: &[(&str, &str)] = &[
        ("dc:d8:7c", "京东云网络设备"),
        ("10:04:c1", "京东云网络设备"),
        ("70:03:9f", "乐鑫ESP(智能家居)"),
        ("c4:4f:33", "乐鑫ESP(智能家居)"),
        ("c8:2b:96", "乐鑫ESP(智能家居)"),
        ("84:f3:eb", "乐鑫ESP(智能家居)"),
        ("cc:50:e3", "乐鑫ESP(智能家居)"),
        ("78:0f:77", "博联Broadlink"),
        ("b8:b1:ea", "荣耀 Honor"),
        ("00:e0:fc", "华为"), ("4c:1f:cc", "华为"), ("88:25:93", "华为"),
        ("28:6c:07", "小米"), ("50:ec:50", "小米"), ("64:b4:73", "小米"), ("9c:99:a0", "小米"),
        ("14:cc:20", "TP-Link"), ("5c:63:bf", "TP-Link"), ("ec:08:6b", "TP-Link"),
        ("a4:83:e7", "Apple"), ("f0:18:98", "Apple"), ("3c:22:fb", "Apple"),
        ("3c:97:0e", "TP-Link"), ("48:5d:60", "三星"),
    ];
    for (prefix, name) in table {
        if m.starts_with(prefix) { return name.to_string(); }
    }
    if let Ok(first) = u8::from_str_radix(&m[..2.min(m.len())], 16) {
        if first & 0x02 != 0 { return "随机MAC(隐私地址)".to_string(); }
    }
    "未知厂商".to_string()
}

// ---------------- Scanning ----------------
fn ping_ip(ip: &str) -> bool {
    Command::new("ping")
        .args(["-c", "1", "-W", "1", ip])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false)
}

fn tcp_probe(ip: &str) -> bool {
    for p in [80u16, 8080, 22, 443, 5357, 554] {
        if let Ok(addr) = format!("{}:{}", ip, p).parse::<SocketAddr>() {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
                return true;
            }
        }
    }
    false
}

fn parallel_filter(items: Vec<String>, batch: usize, f: fn(&str) -> bool) -> HashSet<String> {
    let mut result = HashSet::new();
    for chunk in items.chunks(batch) {
        let handles: Vec<_> = chunk.iter().map(|ip| {
            let ip = ip.clone();
            thread::spawn(move || if f(&ip) { Some(ip) } else { None })
        }).collect();
        for h in handles {
            if let Ok(Some(ip)) = h.join() { result.insert(ip); }
        }
    }
    result
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
        && mac != "00:00:00:00:00:00"
        && mac != "ff:ff:ff:ff:ff:ff"
}

fn read_arp(subnet: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/proc/net/arp") {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 { continue; }
            let flags = u32::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let mac = parts[3].to_lowercase();
            if flags & 0x2 != 0 && parts[0].starts_with(&format!("{}.", subnet)) && valid_mac(&mac) {
                map.insert(parts[0].to_string(), mac);
            }
        }
    }
    map
}

fn local_net_info() -> (Option<String>, Option<String>) {
    let mut local_ip = None;
    let mut iface = None;
    if let Ok(content) = fs::read_to_string("/proc/net/route") {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() > 2 && parts[1] == "00000000" {
                iface = Some(parts[0].to_string());
                break;
            }
        }
    }
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.168.1.1:80").is_ok() {
            local_ip = sock.local_addr().ok().map(|a| a.ip().to_string());
        }
    }
    let mut local_mac = None;
    let candidates: Vec<String> = iface.clone().into_iter().chain(vec!["wlan0".to_string(), "eth0".to_string()]).collect();
    for name in candidates {
        if let Ok(addr) = fs::read_to_string(format!("/sys/class/net/{}/address", name)) {
            let addr = addr.trim().to_lowercase();
            if valid_mac(&addr) { local_mac = Some(addr); break; }
        }
    }
    (local_ip, local_mac)
}

fn run_scan(st: &Arc<Mutex<AppState>>, subnet: &str, data_path: &str) {
    {
        let mut g = st.lock().unwrap();
        if g.scanning { return; }
        g.scanning = true;
    }
    let ips: Vec<String> = (1..=254u8).map(|i| format!("{}.{}", subnet, i)).collect();
    let ping_ok = parallel_filter(ips, 64, ping_ip);
    let arp = read_arp(subnet);
    let not_ping: Vec<String> = arp.keys().filter(|ip| !ping_ok.contains(*ip)).cloned().collect();
    let tcp_ok = parallel_filter(not_ping, 64, tcp_probe);
    let mut online_ips = ping_ok;
    online_ips.extend(tcp_ok);

    let (self_ip, self_mac) = local_net_info();
    if let Some(sip) = &self_ip { online_ips.insert(sip.clone()); }

    let mut found: HashMap<String, String> = HashMap::new();
    for ip in &online_ips {
        if let Some(mac) = arp.get(ip) {
            found.insert(mac.clone(), ip.clone());
        }
    }
    if let (Some(sip), Some(smac)) = (&self_ip, &self_mac) {
        found.insert(smac.clone(), sip.clone());
    }

    let now = now_ts();
    {
        let mut g = st.lock().unwrap();
        for (mac, ip) in &found {
            let is_self = self_mac.as_deref() == Some(mac.as_str());
            let entry = g.devices.entry(mac.clone()).or_insert_with(|| Device::new(mac.clone(), ip.clone(), now, is_self));
            entry.is_self = is_self;
            entry.ip = ip.clone();
            entry.last_seen = now;
            entry.miss_count = 0;
            if !entry.online {
                entry.online = true;
                entry.current_start = now;
                for s in entry.history.iter_mut() { if s.end == 0 { s.end = now; } }
                entry.history.push(Session { ip: ip.clone(), start: now, end: 0 });
            } else if entry.current_start == 0 {
                entry.current_start = now;
            }
            let has_open = entry.history.last().map(|s| s.end == 0).unwrap_or(false);
            if !has_open {
                entry.history.push(Session { ip: ip.clone(), start: entry.current_start, end: 0 });
            }
        }
        for (mac, dev) in g.devices.iter_mut() {
            if found.contains_key(mac) { continue; }
            if dev.online {
                dev.miss_count += 1;
                if dev.miss_count >= OFFLINE_AFTER_MISSES {
                    dev.online = false;
                    dev.last_offline = now;
                    dev.current_start = 0;
                    for s in dev.history.iter_mut() { if s.end == 0 { s.end = now; } }
                }
            }
        }
        for dev in g.devices.values_mut() {
            if dev.history.len() > MAX_HISTORY {
                let n = dev.history.len() - MAX_HISTORY;
                dev.history.drain(0..n);
            }
        }
        g.last_scan = now;
        g.scanning = false;
        g.scan_count += 1;
        save_state(&g, data_path);
    }
}

fn state_path_global() -> &'static str {
    "/mnt/sda1/lan_watch/state.json"
}

// ---------------- HTTP Server ----------------
fn http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status, content_type, body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

struct Config {
    port: u16,
    subnet: String,
    interval: u64,
    data: String,
}

fn handle_client(mut stream: TcpStream, st: &Arc<Mutex<AppState>>, cfg: &Config, trigger: &Arc<(Mutex<bool>, Condvar)>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let cloned = match stream.try_clone() { Ok(c) => c, Err(_) => return };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).is_err() || req_line.trim().is_empty() { return; }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 { return; }
    let method = parts[0].to_string();
    let path = parts[1].split('?').next().unwrap_or("/").to_string();

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 { break; }
        let t = line.trim();
        if t.is_empty() { break; }
        if let Some((k, v)) = t.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0).min(1024 * 1024);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        if reader.read_exact(&mut body).is_err() { return; }
    }
    let body_str = String::from_utf8_lossy(&body).to_string();

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            http_response(&mut stream, "200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes());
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

const INDEX_HTML: &str = r###"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>内网设备监控 · 比特米盒</title>
<style>
:root{--bg:#f3f5f8;--card:#fff;--ink:#1f2937;--muted:#6b7280;--line:#e5e7eb;--blue:#2563eb;--green:#16a34a;--gray:#9ca3af}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--ink)}
header{background:#1e293b;color:#fff;padding:16px 24px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}
header h1{font-size:19px;margin:0;font-weight:600}
.badges{display:flex;gap:10px;flex-wrap:wrap;align-items:center;font-size:13px}
.badge{background:rgba(255,255,255,.12);padding:4px 10px;border-radius:999px}
.badge.on{background:rgba(34,197,94,.25);color:#bbf7d0}
.badge.scan{background:#f59e0b;color:#111827}
main{padding:20px 24px;max-width:1500px;margin:0 auto}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:14px}
button{background:var(--blue);color:#fff;border:none;padding:7px 14px;border-radius:6px;cursor:pointer;font-size:13px}
button.secondary{background:#e2e8f0;color:#1e293b}
button.small{padding:4px 10px;font-size:12px}
input.search{padding:7px 12px;border:1px solid var(--line);border-radius:6px;font-size:13px;width:220px}
.card{background:var(--card);border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.06);overflow:hidden}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px;min-width:1080px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:middle;white-space:nowrap}
th{background:#f8fafc;color:var(--muted);font-weight:600;font-size:12px;position:sticky;top:0}
tr.offline td{color:#6b7280;background:#fafbfc}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.dot.on{background:var(--green);box-shadow:0 0 0 3px rgba(22,163,74,.15)}
.dot.off{background:var(--gray)}
.tag{display:inline-block;background:#eef2ff;color:#4338ca;font-size:11px;padding:1px 6px;border-radius:4px;margin-left:5px}
.tag.self{background:#dcfce7;color:#166534}
.name-cell{display:flex;align-items:center;gap:6px}
.name-cell input{width:170px;padding:5px 8px;border:1px solid transparent;border-radius:5px;font-size:13px;background:transparent}
.name-cell input:hover,.name-cell input:focus{border-color:var(--blue);background:#fff;outline:none}
.muted{color:var(--muted);font-size:12px}
.hist-box{padding:10px 20px;background:#f8fafc}
.hist-box table{min-width:auto;background:#fff;border-radius:6px;overflow:hidden;box-shadow:0 0 0 1px var(--line)}
.toast{position:fixed;bottom:24px;right:24px;background:#111827;color:#fff;padding:10px 18px;border-radius:8px;opacity:0;transition:opacity .2s;pointer-events:none;font-size:13px}
.toast.show{opacity:.92}
</style>
</head>
<body>
<header>
  <h1>内网设备监控 · 比特米盒</h1>
  <div class="badges">
    <span id="b-online" class="badge on">在线 -</span>
    <span id="b-total" class="badge">共 -</span>
    <span id="b-scan" class="badge">扫描状态</span>
    <span id="b-last" class="badge">最后扫描 -</span>
  </div>
</header>
<main>
  <div class="toolbar">
    <button onclick="triggerScan()">立即扫描</button>
    <select id="filter" onchange="render()" style="padding:6px 10px;border-radius:6px;border:1px solid var(--line);font-size:13px">
      <option value="all">全部设备</option>
      <option value="online" selected>仅在线</option>
      <option value="offline">仅离线</option>
    </select>
    <input class="search" id="q" placeholder="搜索名称 / IP / MAC" oninput="render()">
    <label class="muted"><input type="checkbox" id="auto" checked> 自动刷新(10秒)</label>
    <span class="muted" id="meta"></span>
  </div>
  <div class="card table-wrap">
    <table>
      <thead><tr>
        <th>状态</th><th>设备名称（可编辑）</th><th>IP 地址</th><th>MAC 地址</th><th>类型参考</th>
        <th>本次上线时间</th><th>最近下线时间</th><th>时长</th><th>历史记录</th>
      </tr></thead>
      <tbody id="rows"><tr><td colspan="9" style="text-align:center;padding:30px">加载中…</td></tr></tbody>
    </table>
  </div>
</main>
<div id="toast" class="toast"></div>
<script>
let DATA=null, expanded=new Set(), editing=false, editingMac=null;
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function fmt(ts){if(!ts)return '-';const d=new Date(ts*1000);const p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`}
function dur(sec){if(sec<0)sec=0;const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60),s=Math.floor(sec%60);if(d>0)return `${d}天${h}小时`;if(h>0)return `${h}小时${m}分`;if(m>0)return `${m}分${s}秒`;return `${s}秒`}
function toast(msg){const t=document.getElementById('toast');t.textContent=msg;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),1800)}
async function refresh(){
  try{
    const r=await fetch('/api/devices');const d=await r.json();
    DATA=d;
    const on=d.devices.filter(x=>x.online).length;
    document.getElementById('b-online').textContent='在线 '+on;
    document.getElementById('b-total').textContent='共 '+d.devices.length;
    document.getElementById('b-scan').textContent=d.scanning?'扫描中…':'空闲';
    document.getElementById('b-scan').className='badge '+(d.scanning?'scan':'');
    document.getElementById('b-last').textContent='最后扫描 '+fmt(d.last_scan);
    document.getElementById('meta').textContent=`网段 ${d.subnet}.0/24 · 间隔 ${d.interval}s · 连续4轮未见判离线`;
    if(!editing) render();
  }catch(e){console.error(e)}
}
function render(){
  if(!DATA)return;
  const f=document.getElementById('filter').value, q=document.getElementById('q').value.trim().toLowerCase();
  const now=Math.floor(Date.now()/1000);
  let devs=DATA.devices.slice().sort((a,b)=>{
    if(a.online!==b.online)return a.online?-1:1;
    return a.ip.split('.').map(Number).reduce((acc,n,i)=>acc+n*Math.pow(256,3-i),0)-b.ip.split('.').map(Number).reduce((acc,n,i)=>acc+n*Math.pow(256,3-i),0);
  });
  let html='';
  for(const d of devs){
    if(f==='online'&&!d.online)continue;
    if(f==='offline'&&d.online)continue;
    if(q&&!(d.name||'').toLowerCase().includes(q)&&!d.ip.includes(q)&&!d.mac.includes(q))continue;
    const isOpen=d.online;
    const tLabel=isOpen?`<span class="muted">本次已在线</span> ${dur(now-d.current_start)}`:(d.last_offline?`<span class="muted">已离线</span> ${dur(now-d.last_offline)}`:'-');
    const label=d.name?esc(d.name):`<span class="muted">${esc(d.vendor)}</span>`;
    html+=`<tr class="${isOpen?'':'offline'}">
      <td><span class="dot ${isOpen?'on':'off'}"></span>${isOpen?'在线':'离线'}</td>
      <td><div class="name-cell">
        <input id="in-${esc(d.mac)}" value="${esc(d.name)}" placeholder="${esc(d.vendor)}" data-mac="${esc(d.mac)}" onfocus="editing=true;editingMac='${esc(d.mac)}'" onblur="setTimeout(()=>{editing=false},150)" onkeydown="if(event.key==='Enter')saveName('${esc(d.mac)}')">
        <button class="small secondary" onclick="saveName('${esc(d.mac)}')">保存</button>
        ${d.is_self?'<span class="tag self">本机</span>':''}
      </div></td>
      <td>${esc(d.ip)}</td>
      <td class="muted">${esc(d.mac)}</td>
      <td class="muted">${esc(d.vendor)}</td>
      <td>${isOpen?fmt(d.current_start):'-'}</td>
      <td>${d.last_offline?fmt(d.last_offline):'-'}</td>
      <td>${tLabel}</td>
      <td><button class="small secondary" onclick="toggleHist('${esc(d.mac)}')">${expanded.has(d.mac)?'收起':'历史('+d.history.length+')'}</button></td>
    </tr>`;
    if(expanded.has(d.mac)){
      const h=d.history.slice().reverse();
      let hh='';
      for(const s of h){
        const end=s.end?fmt(s.end):'至今在线';
        const dsec=(s.end||now)-s.start;
        hh+=`<tr><td>${fmt(s.start)}</td><td>${end}</td><td>${dur(dsec)}</td><td>${esc(s.ip)}</td></tr>`;
      }
      html+=`<tr><td colspan="9" class="hist-box"><div class="muted" style="margin-bottom:6px">上线 / 下线历史（最近 ${h.length} 条，最多保留 200 条）</div><table><thead><tr><th>上线时间</th><th>下线时间</th><th>持续时长</th><th>当时 IP</th></tr></thead><tbody>${hh||'<tr><td colspan="4">暂无记录</td></tr>'}</tbody></table></td></tr>`;
    }
  }
  if(!html)html='<tr><td colspan="9" style="text-align:center;padding:30px" class="muted">没有匹配的设备</td></tr>';
  document.getElementById('rows').innerHTML=html;
}
function toggleHist(mac){if(expanded.has(mac))expanded.delete(mac);else expanded.add(mac);render()}
async function saveName(mac){
  const inp=document.getElementById('in-'+mac);if(!inp)return;
  const name=inp.value.trim();
  const r=await fetch('/api/rename',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac,name})});
  const j=await r.json();
  if(j.ok){editing=false;toast('名称已保存');await refresh();}else toast('保存失败');
}
async function triggerScan(){
  await fetch('/api/scan',{method:'POST'});toast('已触发扫描，稍后刷新查看');
  setTimeout(refresh,500);setTimeout(refresh,6000);setTimeout(refresh,12000);
}
refresh();
setInterval(()=>{if(document.getElementById('auto').checked)refresh()},10000);
</script>
</body>
</html>"###;

fn main() {
    let mut cfg = Config { port: 18090, subnet: "192.168.1".to_string(), interval: 30, data: state_path_global().to_string() };
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--port" => cfg.port = args[i + 1].parse().unwrap_or(18090),
            "--subnet" => cfg.subnet = args[i + 1].clone(),
            "--interval" => cfg.interval = args[i + 1].parse().unwrap_or(30),
            "--data" => cfg.data = args[i + 1].clone(),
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
            let (lock, cvar) = &**trig;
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
