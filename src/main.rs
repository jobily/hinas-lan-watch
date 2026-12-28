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
    title: String,
    fs_root: String,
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

// ---------------- FRP Management ----------------
fn html_esc(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn api_json(stream: &mut TcpStream, status: &str, body: &str) {
    http_response(stream, status, "application/json; charset=utf-8", body.as_bytes());
}

fn j_ok(msg: &str) -> String {
    format!("{{\"ok\":true,\"message\":\"{}\"}}", json_esc(msg))
}

fn j_err(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_esc(msg))
}

fn run_cmd(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).stdin(Stdio::null()).output() {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if !e.is_empty() {
                if !s.is_empty() { s.push('\n'); }
                s.push_str(&e);
            }
            (o.status.success(), s)
        }
        Err(e) => (false, format!("{}", e)),
    }
}

// Short-lived cache for expensive shell commands used by the system status tab.
// Avoids forking systemctl/docker/df/lsblk/ip on every 3-5s UI refresh.
static CMD_CACHE: Mutex<Vec<(String, Instant, String)>> = Mutex::new(Vec::new());

fn cached_cmd(ttl_ms: u64, cmd: &str, args: &[&str]) -> String {
    let key = format!("{} {}", cmd, args.join(" "));
    let now = Instant::now();
    if let Ok(g) = CMD_CACHE.lock() {
        for (k, ts, out) in g.iter() {
            if k == &key && now.duration_since(*ts).as_millis() < ttl_ms as u128 {
                return out.clone();
            }
        }
    }
    let out = run_cmd(cmd, args).1;
    if let Ok(mut g) = CMD_CACHE.lock() {
        for item in g.iter_mut() {
            if item.0 == key {
                item.1 = now;
                item.2 = out.clone();
                return out;
            }
        }
        g.push((key, now, out.clone()));
    }
    out
}

fn svc_active(svc: &str) -> bool {
    run_cmd("systemctl", &["is-active", svc]).1.trim() == "active"
}

fn svc_enabled(svc: &str) -> bool {
    run_cmd("systemctl", &["is-enabled", svc]).1.trim().starts_with("enabled")
}

fn unit_exists(unit: &str) -> bool {
    run_cmd("systemctl", &["cat", unit]).0
}

fn find_bin(cands: &[&str]) -> Option<String> {
    for p in cands {
        if fs::metadata(p).map(|m| m.is_file()).unwrap_or(false) {
            return Some(p.to_string());
        }
    }
    None
}

fn frps_bin_path() -> Option<String> {
    find_bin(&["/usr/local/bin/frps", "/usr/bin/frps"])
}

fn frpc_bin_path() -> Option<String> {
    find_bin(&["/usr/local/bin/frpc", "/usr/bin/frpc", "/root/frp_0.72.0_linux_arm64/frpc"])
}

fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ").replace('\r', ""))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for (i, b) in line.bytes().enumerate() {
        if esc { esc = false; continue; }
        if in_dq && b == b'\\' { esc = true; continue; }
        if b == b'"' && !in_sq { in_dq = !in_dq; continue; }
        if b == b'\'' && !in_dq { in_sq = !in_sq; continue; }
        if b == b'#' && !in_dq && !in_sq { return &line[..i]; }
    }
    line
}

fn square_balance(s: &str) -> i32 {
    let mut n = 0i32;
    let mut in_q = false;
    for b in s.bytes() {
        if b == b'"' { in_q = !in_q; continue; }
        if !in_q {
            if b == b'[' { n += 1; }
            if b == b']' { n -= 1; }
        }
    }
    n
}

fn toml_unquote(v: &str) -> String {
    let t = v.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        let mut out = String::new();
        let mut esc = false;
        for c in inner.chars() {
            if esc {
                if c == 'n' { out.push('\n'); } else { out.push(c); }
                esc = false;
                continue;
            }
            if c == '\\' { esc = true; continue; }
            out.push(c);
        }
        out
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn toml_get_raw(raw: &str, target: &str) -> Option<String> {
    let mut section = String::new();
    let mut in_array = false;
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = strip_toml_comment(lines[i]).trim().to_string();
        if t.starts_with("[[") { in_array = true; section = format!("__arr{}", i); i += 1; continue; }
        if t.starts_with('[') && t.ends_with(']') {
            in_array = false;
            section = t[1..t.len() - 1].trim().to_string();
            i += 1;
            continue;
        }
        if !t.is_empty() && !in_array {
            if let Some((k, v)) = t.split_once('=') {
                let k = k.trim();
                let fq = if section.is_empty() { k.to_string() } else { format!("{}.{}", section, k) };
                if fq == target {
                    let mut val = v.trim().to_string();
                    let mut bal = square_balance(v);
                    while bal > 0 && i + 1 < lines.len() {
                        i += 1;
                        let c2 = strip_toml_comment(lines[i]).trim().to_string();
                        bal += square_balance(&c2);
                        val.push(' ');
                        val.push_str(&c2);
                    }
                    return Some(val);
                }
            }
        }
        i += 1;
    }
    None
}

fn toml_get_str(raw: &str, key: &str) -> String {
    toml_get_raw(raw, key).map(|v| toml_unquote(&v)).unwrap_or_default()
}

fn toml_get_u16(raw: &str, key: &str, def: u16) -> u16 {
    match toml_get_raw(raw, key) {
        Some(v) => {
            let u = toml_unquote(&v);
            u.trim().parse::<u16>().unwrap_or(def)
        }
        None => def,
    }
}

fn toml_set_dotted(raw: &str, key: &str, val_expr: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let mut section = String::new();
    let mut in_array = false;
    let mut i = 0;
    while i < lines.len() {
        let t = strip_toml_comment(lines[i]).trim().to_string();
        if t.starts_with("[[") { in_array = true; section = format!("__arr{}", i); i += 1; continue; }
        if t.starts_with('[') && t.ends_with(']') {
            in_array = false;
            section = t[1..t.len() - 1].trim().to_string();
            i += 1;
            continue;
        }
        if !t.is_empty() && !in_array {
            if let Some((k, v)) = t.split_once('=') {
                let k = k.trim();
                let fq = if section.is_empty() { k.to_string() } else { format!("{}.{}", section, k) };
                if fq == key {
                    let mut end_i = i + 1;
                    let mut bal = square_balance(v);
                    while bal > 0 && end_i < lines.len() {
                        bal += square_balance(strip_toml_comment(lines[end_i]));
                        end_i += 1;
                    }
                    let mut out: Vec<String> = Vec::new();
                    for l in &lines[..i] { out.push(l.to_string()); }
                    out.push(format!("{} = {}", key, val_expr));
                    for l in &lines[end_i..] { out.push(l.to_string()); }
                    let mut joined = out.join("\n");
                    if raw.ends_with('\n') && !joined.ends_with('\n') { joined.push('\n'); }
                    return joined;
                }
            }
        }
        i += 1;
    }
    let mut insert_pos = lines.len();
    for (idx, l) in lines.iter().enumerate() {
        if l.trim().starts_with("[[") { insert_pos = idx; break; }
    }
    let mut out: Vec<String> = Vec::new();
    for l in &lines[..insert_pos] { out.push(l.to_string()); }
    if insert_pos > 0 && lines[insert_pos - 1].trim().is_empty() {
        // keep existing blank line separation
    } else if insert_pos > 0 {
        out.push(String::new());
    }
    out.push(format!("{} = {}", key, val_expr));
    for l in &lines[insert_pos..] { out.push(l.to_string()); }
    let mut joined = out.join("\n");
    if !joined.ends_with('\n') { joined.push('\n'); }
    joined
}

fn num_after_key(seg: &str, key: &str) -> Option<u32> {
    let idx = seg.find(key)?;
    let rest = &seg[idx + key.len()..];
    let eq = rest.find('=')?;
    let after = rest[eq + 1..].trim();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn parse_allow_ports_display(raw: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    if let Some(val) = toml_get_raw(raw, "allowPorts") {
        for seg in val.split('{').skip(1) {
            if let Some(single) = num_after_key(seg, "single") {
                out.push(single.to_string());
            } else if let (Some(a), Some(b)) = (num_after_key(seg, "start"), num_after_key(seg, "end")) {
                out.push(format!("{}-{}", a, b));
            }
        }
    }
    out.join(", ")
}

fn format_allow_ports(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() { return Ok("[]".to_string()); }
    let mut items: Vec<String> = Vec::new();
    for tok in s.split(|c: char| c == ',' || c == ' ' || c == '\u{ff0c}') {
        let t = tok.trim();
        if t.is_empty() { continue; }
        if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once('~')) {
            let sa: u32 = a.trim().parse().map_err(|_| format!("端口范围无效: {}", t))?;
            let sb: u32 = b.trim().parse().map_err(|_| format!("端口范围无效: {}", t))?;
            if sa == 0 || sb > 65535 || sa > sb { return Err(format!("端口范围超出 1-65535: {}", t)); }
            items.push(format!("{{ start = {}, end = {} }}", sa, sb));
        } else {
            let sn: u32 = t.parse().map_err(|_| format!("端口无效: {}", t))?;
            if sn == 0 || sn > 65535 { return Err(format!("端口超出 1-65535: {}", t)); }
            items.push(format!("{{ single = {} }}", sn));
        }
    }
    if items.is_empty() { return Ok("[]".to_string()); }
    let mut out = String::from("[\n");
    for (idx, it) in items.iter().enumerate() {
        out.push_str("    ");
        out.push_str(it);
        if idx + 1 < items.len() { out.push(','); }
        out.push('\n');
    }
    out.push(']');
    Ok(out)
}

fn csv_to_toml_arr(s: &str) -> String {
    let items: Vec<String> = s.split(|c: char| c == ',' || c == '\u{ff0c}' || c == ' ')
        .map(|x| x.trim()).filter(|x| !x.is_empty()).map(toml_str).collect();
    format!("[{}]", items.join(", "))
}

fn domains_raw_to_csv(raw: &str) -> String {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let mut list: Vec<String> = Vec::new();
    for part in inner.split(',') {
        let p = toml_unquote(part.trim());
        if !p.trim().is_empty() { list.push(p.trim().to_string()); }
    }
    list.join(", ")
}

struct ProxyInfo {
    name: String,
    ptype: String,
    local_ip: String,
    local_port: String,
    remote_port: String,
    domains: String,
    subdomain: String,
    has_plugin: bool,
}

impl ProxyInfo {
    fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"type\":\"{}\",\"localIP\":\"{}\",\"localPort\":\"{}\",\"remotePort\":\"{}\",\"customDomains\":\"{}\",\"subdomain\":\"{}\",\"hasPlugin\":{}}}",
            json_esc(&self.name), json_esc(&self.ptype), json_esc(&self.local_ip), json_esc(&self.local_port),
            json_esc(&self.remote_port), json_esc(&self.domains), json_esc(&self.subdomain), self.has_plugin
        )
    }
}

fn proxy_span_name(lines: &[&str], s: usize, e: usize) -> String {
    let mut in_sub = false;
    for l in &lines[s + 1..e] {
        let t = strip_toml_comment(l).trim().to_string();
        if t.is_empty() { continue; }
        if t.starts_with('[') { in_sub = true; continue; }
        if !in_sub {
            if let Some((k, v)) = t.split_once('=') {
                if k.trim() == "name" { return toml_unquote(v); }
            }
        }
    }
    String::new()
}

fn proxy_spans(lines: &[&str]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut cur: Option<usize> = None;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.starts_with("[[") {
            if let Some(s) = cur { spans.push((s, i)); }
            if t.starts_with("[[proxies]]") || t.starts_with("[[proxies ]]") {
                cur = Some(i);
            } else {
                cur = None;
            }
        }
    }
    if let Some(s) = cur { spans.push((s, lines.len())); }
    spans
}

fn parse_frpc_proxies(raw: &str) -> Vec<ProxyInfo> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut out = Vec::new();
    for (s, e) in proxy_spans(&lines) {
        let mut p = ProxyInfo {
            name: String::new(), ptype: String::new(), local_ip: String::new(),
            local_port: String::new(), remote_port: String::new(), domains: String::new(),
            subdomain: String::new(), has_plugin: false,
        };
        let mut in_sub = false;
        for l in &lines[s + 1..e] {
            let t = strip_toml_comment(l).trim().to_string();
            if t.is_empty() { continue; }
            if t.starts_with('[') {
                in_sub = true;
                if t.contains("plugin") { p.has_plugin = true; }
                continue;
            }
            if in_sub { continue; }
            if let Some((k, v)) = t.split_once('=') {
                let k = k.trim();
                match k {
                    "name" => p.name = toml_unquote(v),
                    "type" => p.ptype = toml_unquote(v),
                    "localIP" => p.local_ip = toml_unquote(v),
                    "localPort" => p.local_port = toml_unquote(v),
                    "remotePort" => p.remote_port = toml_unquote(v),
                    "customDomains" => p.domains = domains_raw_to_csv(v),
                    "subdomain" => p.subdomain = toml_unquote(v),
                    _ => {}
                }
            }
        }
        out.push(p);
    }
    out
}

fn json_num(v: &JVal, key: &str) -> Option<i64> {
    match v.get(key) {
        Some(JVal::Num(n)) => Some(*n as i64),
        Some(JVal::Str(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn json_str(v: &JVal, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
}

fn build_proxy_toml(v: &JVal) -> Result<(String, String), String> {
    let name = json_str(v, "name");
    if name.is_empty() { return Err("隧道名称不能为空".to_string()); }
    if name.chars().count() > 80 { return Err("隧道名称过长".to_string()); }
    let ptype = {
        let t = json_str(v, "type");
        if t.is_empty() { "tcp".to_string() } else { t }
    };
    if !["tcp", "udp", "http", "https"].contains(&ptype.as_str()) {
        return Err("暂支持 tcp / udp / http / https 类型，其他类型请用原始 TOML 编辑".to_string());
    }
    let local_ip = {
        let s = json_str(v, "localIP");
        if s.is_empty() { "127.0.0.1".to_string() } else { s }
    };
    let local_port = json_num(v, "localPort").unwrap_or(0);
    if local_port < 1 || local_port > 65535 { return Err("本地端口必须在 1-65535 之间".to_string()); }

    let mut b = String::new();
    b.push_str("[[proxies]]\n");
    b.push_str(&format!("name = {}\n", toml_str(&name)));
    b.push_str(&format!("type = {}\n", toml_str(&ptype)));
    b.push_str(&format!("localIP = {}\n", toml_str(&local_ip)));
    b.push_str(&format!("localPort = {}\n", local_port));

    if ptype == "tcp" || ptype == "udp" {
        let rp = json_num(v, "remotePort").unwrap_or(-1);
        if rp < 0 || rp > 65535 { return Err("远端端口 remotePort 需在 0-65535 之间（0 表示随机端口）".to_string()); }
        b.push_str(&format!("remotePort = {}\n", rp));
    } else {
        let sub = json_str(v, "subdomain");
        let dom = json_str(v, "customDomains");
        if !sub.is_empty() { b.push_str(&format!("subdomain = {}\n", toml_str(&sub))); }
        if !dom.is_empty() { b.push_str(&format!("customDomains = {}\n", csv_to_toml_arr(&dom))); }
    }
    Ok((name, b))
}

fn upsert_proxy_toml(raw: &str, match_name: &str, block: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let block_lines: Vec<String> = block.lines().map(|s| s.to_string()).collect();
    for (s, e) in proxy_spans(&lines) {
        if proxy_span_name(&lines, s, e) == match_name {
            let mut out: Vec<String> = Vec::new();
            for l in &lines[..s] { out.push(l.to_string()); }
            for l in &block_lines { out.push(l.clone()); }
            out.push(String::new());
            for l in &lines[e..] {
                if out.last().map(|x| x.trim().is_empty()).unwrap_or(false) && l.trim().is_empty() { continue; }
                out.push(l.to_string());
            }
            let mut joined = out.join("\n");
            while joined.ends_with("\n\n\n") { joined.pop(); }
            if !joined.ends_with('\n') { joined.push('\n'); }
            return joined;
        }
    }
    let mut base = raw.trim_end().to_string();
    base.push_str("\n\n");
    base.push_str(block.trim_end_matches('\n'));
    base.push('\n');
    base
}

fn delete_proxy_toml(raw: &str, target: &str) -> Option<String> {
    let lines: Vec<&str> = raw.lines().collect();
    for (s, e) in proxy_spans(&lines) {
        if proxy_span_name(&lines, s, e) == target {
            let mut out: Vec<String> = Vec::new();
            for l in &lines[..s] { out.push(l.to_string()); }
            for l in &lines[e..] { out.push(l.to_string()); }
            return Some(out.join("\n"));
        }
    }
    None
}

fn apply_fnp_config(cfg_path: &str, content: &str, svc: &str, bin: &str, restart: bool, dry_run: bool) -> Result<String, String> {
    if content.trim().is_empty() { return Err("配置内容不能为空".to_string()); }
    if let Some(parent) = std::path::Path::new(cfg_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let cand = format!("{}.candidate", cfg_path);
    fs::write(&cand, content.as_bytes()).map_err(|e| format!("写入临时文件失败: {}", e))?;
    let (ok, out) = run_cmd(bin, &["verify", "-c", &cand]);
    let _ = fs::remove_file(&cand);
    if !ok {
        return Err(format!("配置语法校验未通过，未修改线上配置：\n{}", out));
    }
    if dry_run {
        return Ok(format!("配置校验通过（测试模式，未写入文件，未重启服务）。\n{}", out));
    }

    let old = fs::read_to_string(cfg_path).ok();
    let bak_path = format!("{}.bak_{}", cfg_path, now_ts());
    if let Some(ref old_txt) = old {
        let _ = fs::write(&bak_path, old_txt.as_bytes());
    }
    let tmp = format!("{}.tmp", cfg_path);
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("写入临时配置失败: {}", e))?;
    let _ = Command::new("chmod").args(["600", &tmp]).status();
    if let Err(e) = fs::rename(&tmp, cfg_path) {
        if fs::write(cfg_path, content.as_bytes()).is_err() {
            return Err(format!("替换配置文件失败: {}", e));
        }
    }

    if !restart {
        return Ok("配置已保存（当前服务未重启；下次启动 frpc 或手动重启后生效）".to_string());
    }

    let _ = run_cmd("systemctl", &["daemon-reload"]);
    let _ = run_cmd("systemctl", &["restart", svc]);
    thread::sleep(Duration::from_millis(1200));
    if svc_active(svc) {
        Ok(format!("配置已校验通过并保存，{} 已重启运行（备份：{}）", svc, bak_path))
    } else {
        let (_, jout) = run_cmd("journalctl", &["-u", svc, "-n", "20", "--no-pager"]);
        let mut rolled = false;
        if let Some(old_txt) = old {
            let _ = fs::write(cfg_path, old_txt.as_bytes());
            let _ = run_cmd("systemctl", &["restart", svc]);
            thread::sleep(Duration::from_millis(1000));
            rolled = svc_active(svc);
        }
        Err(format!(
            "新配置启动 {} 失败！已自动回滚旧配置（回滚后服务状态：{}）。\n服务日志：\n{}",
            svc, if rolled { "已恢复运行" } else { "未运行，请检查" }, jout
        ))
    }
}

fn frp_overview() -> String {
    let frps_path = "/etc/frp/frps.toml";
    let frpc_path = "/etc/frp/frpc.toml";

    let frps_raw = fs::read_to_string(frps_path).unwrap_or_default();
    let frps_bin = frps_bin_path();
    let (fbin_inst, fbin_path, fbin_ver) = match &frps_bin {
        Some(b) => (true, b.clone(), run_cmd(b, &["--version"]).1),
        None => (false, String::new(), String::new()),
    };
    let frps_json = format!(
        "{{\"installed\":{},\"binaryPath\":\"{}\",\"version\":\"{}\",\"configPath\":\"{}\",\"active\":{},\"enabled\":{},\"bindPort\":{},\"token\":\"{}\",\"webAddr\":\"{}\",\"webPort\":{},\"webUser\":\"{}\",\"webPassword\":\"{}\",\"allowPorts\":\"{}\",\"logLevel\":\"{}\",\"logTo\":\"{}\",\"raw\":\"{}\"}}",
        fbin_inst, json_esc(&fbin_path), json_esc(&fbin_ver), json_esc(frps_path), svc_active("frps"), svc_enabled("frps"),
        toml_get_u16(&frps_raw, "bindPort", 7000), json_esc(&toml_get_str(&frps_raw, "auth.token")),
        json_esc(&toml_get_str(&frps_raw, "webServer.addr")), toml_get_u16(&frps_raw, "webServer.port", 7500),
        json_esc(&toml_get_str(&frps_raw, "webServer.user")), json_esc(&toml_get_str(&frps_raw, "webServer.password")),
        json_esc(&parse_allow_ports_display(&frps_raw)),
        json_esc(&{ let l = toml_get_str(&frps_raw, "log.level"); if l.is_empty() { "info".to_string() } else { l } }),
        json_esc(&toml_get_str(&frps_raw, "log.to")), json_esc(&frps_raw)
    );

    let frpc_raw_default = "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nauth.method = \"token\"\nauth.token = \"\"\n".to_string();
    let (frpc_raw, frpc_exists) = match fs::read_to_string(frpc_path) {
        Ok(s) => (s, true),
        Err(_) => (frpc_raw_default.clone(), false),
    };
    let frpc_bin = frpc_bin_path();
    let (cbin_inst, cbin_path, cbin_ver) = match &frpc_bin {
        Some(b) => (true, b.clone(), run_cmd(b, &["--version"]).1),
        None => (false, String::new(), String::new()),
    };
    let proxies_json: Vec<String> = parse_frpc_proxies(&frpc_raw).iter().map(|p| p.to_json()).collect();
    let frpc_json = format!(
        "{{\"installed\":{},\"serviceExists\":{},\"configExists\":{},\"binaryPath\":\"{}\",\"version\":\"{}\",\"configPath\":\"{}\",\"active\":{},\"enabled\":{},\"serverAddr\":\"{}\",\"serverPort\":{},\"token\":\"{}\",\"proxies\":[{}],\"raw\":\"{}\"}}",
        cbin_inst, unit_exists("frpc.service"), frpc_exists, json_esc(&cbin_path), json_esc(&cbin_ver), json_esc(frpc_path),
        svc_active("frpc"), svc_enabled("frpc"),
        json_esc(&toml_get_str(&frpc_raw, "serverAddr")), toml_get_u16(&frpc_raw, "serverPort", 7000),
        json_esc(&toml_get_str(&frpc_raw, "auth.token")), proxies_json.join(","), json_esc(&frpc_raw)
    );

    format!("{{\"ok\":true,\"frps\":{},\"frpc\":{}}}", frps_json, frpc_json)
}

fn curl_auth_get(url: &str, user: &str, pass: &str) -> Option<String> {
    let cred = format!("{}:{}", user, pass);
    let out = Command::new("curl")
        .args(["-s", "-f", "--connect-timeout", "1", "--max-time", "3", "-u", &cred, url])
        .stdin(Stdio::null()).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

fn jval_to_json(v: &JVal) -> String {
    match v {
        JVal::Null => "null".to_string(),
        JVal::Bool(b) => b.to_string(),
        JVal::Num(n) => {
            if n.fract() == 0.0 { format!("{}", *n as i64) } else { format!("{}", n) }
        }
        JVal::Str(s) => format!("\"{}\"", json_esc(s)),
        JVal::Arr(a) => {
            let parts: Vec<String> = a.iter().map(jval_to_json).collect();
            format!("[{}]", parts.join(","))
        }
        JVal::Obj(m) => {
            let parts: Vec<String> = m.iter().map(|(k, val)| format!("\"{}\":{}", json_esc(k), jval_to_json(val))).collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn frp_status() -> String {
    let frps_raw = fs::read_to_string("/etc/frp/frps.toml").unwrap_or_default();
    let web_addr = toml_get_str(&frps_raw, "webServer.addr");
    let web_port = toml_get_u16(&frps_raw, "webServer.port", 7500);
    let user = toml_get_str(&frps_raw, "webServer.user");
    let pass = toml_get_str(&frps_raw, "webServer.password");

    let mut dash_ok = false;
    let mut dash_err = String::new();
    let mut server_info = "null".to_string();
    let mut tunnels: Vec<String> = Vec::new();

    if web_port == 0 {
        dash_err = "webServer.port 为 0（Dashboard 未启用），请在 frps 服务端设置里开启端口（如 7500）后查看在线隧道。".to_string();
    } else {
        let primary_host = if web_addr.is_empty() || web_addr == "0.0.0.0" || web_addr == "::" { "127.0.0.1".to_string() } else { web_addr.clone() };
        let bases = vec![format!("http://{}:{}", primary_host, web_port), format!("http://127.0.0.1:{}", web_port)];
        let mut used_base = None;
        for b in &bases {
            if let Some(si) = curl_auth_get(&format!("{}/api/serverinfo", b), &user, &pass) {
                if let Some(sv) = parse_json(&si) {
                    server_info = jval_to_json(&sv);
                    dash_ok = true;
                    used_base = Some(b.clone());
                    break;
                }
            }
        }
        if let Some(base) = used_base {
            for typ in ["tcp", "udp", "http", "https", "stcp", "sudp"] {
                let url = format!("{}/api/proxy/{}", base, typ);
                if let Some(resp) = curl_auth_get(&url, &user, &pass) {
                    if let Some(v) = parse_json(&resp) {
                        if let Some(arr) = v.get("proxies").and_then(|x| x.as_arr()) {
                            for p in arr {
                                let name = p.get("name").and_then(|x| x.as_str()).unwrap_or("");
                                let status = p.get("status").and_then(|x| x.as_str()).unwrap_or("");
                                let conf = p.get("conf");
                                let get_s = |k: &str| -> String {
                                    conf.and_then(|c| c.get(k)).and_then(|x| x.as_str()).unwrap_or("").to_string()
                                };
                                let get_n = |k: &str| -> i64 {
                                    conf.and_then(|c| c.get(k)).and_then(|x| x.as_i64()).unwrap_or(0)
                                };
                                let domains = conf.and_then(|c| c.get("customDomains")).and_then(|x| x.as_arr())
                                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                                let plugin_type = conf.and_then(|c| c.get("plugin")).and_then(|pl| pl.get("type"))
                                    .and_then(|x| x.as_str()).unwrap_or("");
                                let top_n = |k: &str| -> i64 { p.get(k).and_then(|x| x.as_i64()).unwrap_or(0) };
                                tunnels.push(format!(
                                    "{{\"name\":\"{}\",\"type\":\"{}\",\"status\":\"{}\",\"localIP\":\"{}\",\"localPort\":{},\"remotePort\":{},\"subdomain\":\"{}\",\"customDomains\":\"{}\",\"pluginType\":\"{}\",\"curConns\":{},\"in\":{},\"out\":{},\"lastStart\":\"{}\",\"lastClose\":\"{}\",\"clientID\":\"{}\"}}",
                                    json_esc(name), json_esc(&if get_s("type").is_empty() { typ.to_string() } else { get_s("type") }), json_esc(status),
                                    json_esc(&get_s("localIP")), get_n("localPort"), get_n("remotePort"),
                                    json_esc(&get_s("subdomain")), json_esc(&domains), json_esc(&plugin_type),
                                    top_n("curConns"), top_n("todayTrafficIn"), top_n("todayTrafficOut"),
                                    json_esc(&p.get("lastStartTime").and_then(|x| x.as_str()).unwrap_or("")),
                                    json_esc(&p.get("lastCloseTime").and_then(|x| x.as_str()).unwrap_or("")),
                                    json_esc(&p.get("clientID").and_then(|x| x.as_str()).unwrap_or(""))
                                ));
                            }
                        }
                    }
                }
            }
        } else {
            dash_err = format!("无法连接 frps Dashboard（尝试地址端口 {}），请检查账号密码或 webServer 地址", web_port);
        }
    }

    let log_to = toml_get_str(&frps_raw, "log.to");
    let frps_log = if !log_to.is_empty() && fs::metadata(&log_to).is_ok() {
        run_cmd("tail", &["-n", "25", &log_to]).1
    } else {
        run_cmd("journalctl", &["-u", "frps", "-n", "25", "--no-pager"]).1
    };
    let frpc_log = if unit_exists("frpc.service") {
        run_cmd("journalctl", &["-u", "frpc", "-n", "25", "--no-pager"]).1
    } else {
        "本机未创建 frpc.service".to_string()
    };

    format!(
        "{{\"ok\":true,\"frpsActive\":{},\"frpcActive\":{},\"frpcUnitExists\":{},\"dashOk\":{},\"dashError\":\"{}\",\"serverInfo\":{},\"tunnels\":[{}],\"frpsLog\":\"{}\",\"frpcLog\":\"{}\"}}",
        svc_active("frps"), svc_active("frpc"), unit_exists("frpc.service"),
        dash_ok, json_esc(&dash_err), server_info, tunnels.join(","),
        json_esc(&frps_log), json_esc(&frpc_log)
    )
}

fn handle_frp_api(stream: &mut TcpStream, method: &str, path: &str, body: &str) {
    match (method, path) {
        ("GET", "/api/frp/overview") => {
            api_json(stream, "200 OK", &frp_overview());
        }
        ("GET", "/api/frp/status") => {
            api_json(stream, "200 OK", &frp_status());
        }
        ("POST", "/api/frp/server/save") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; }
            };
            let dry_run = v.get("dryRun").and_then(|x| x.as_bool()).unwrap_or(false);
            let raw_cfg = fs::read_to_string("/etc/frp/frps.toml").unwrap_or_default();
            let content = if v.get("mode").and_then(|x| x.as_str()) == Some("raw") {
                json_str(&v, "raw")
            } else {
                let mut c = raw_cfg.clone();
                if let Some(bp) = json_num(&v, "bindPort") {
                    if bp < 1 || bp > 65535 { api_json(stream, "400 Bad Request", &j_err("bindPort 需在 1-65535 之间")); return; }
                    c = toml_set_dotted(&c, "bindPort", &bp.to_string());
                }
                if v.get("token").is_some() {
                    let tk = json_str(&v, "token");
                    if !tk.is_empty() {
                        c = toml_set_dotted(&c, "auth.method", "\"token\"");
                    }
                    c = toml_set_dotted(&c, "auth.token", &toml_str(&tk));
                }
                c = toml_set_dotted(&c, "webServer.addr", &toml_str(&json_str(&v, "webAddr")));
                let wp = json_num(&v, "webPort").unwrap_or(7500);
                if wp < 0 || wp > 65535 { api_json(stream, "400 Bad Request", &j_err("webServer.port 需在 0-65535 之间")); return; }
                c = toml_set_dotted(&c, "webServer.port", &wp.to_string());
                c = toml_set_dotted(&c, "webServer.user", &toml_str(&json_str(&v, "webUser")));
                c = toml_set_dotted(&c, "webServer.password", &toml_str(&json_str(&v, "webPassword")));
                match format_allow_ports(&json_str(&v, "allowPorts")) {
                    Ok(ap) => c = toml_set_dotted(&c, "allowPorts", &ap),
                    Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
                }
                let lvl = json_str(&v, "logLevel");
                if !lvl.is_empty() { c = toml_set_dotted(&c, "log.level", &toml_str(&lvl)); }
                if v.get("logTo").is_some() {
                    c = toml_set_dotted(&c, "log.to", &toml_str(&json_str(&v, "logTo")));
                }
                c
            };
            let bin = match frps_bin_path() {
                Some(b) => b,
                None => { api_json(stream, "500 Internal Server Error", &j_err("未找到 frps 二进制")); return; }
            };
            match apply_fnp_config("/etc/frp/frps.toml", &content, "frps", &bin, !dry_run, dry_run) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/frp/client/save") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; }
            };
            let dry_run = v.get("dryRun").and_then(|x| x.as_bool()).unwrap_or(false);
            let raw_cfg = fs::read_to_string("/etc/frp/frpc.toml").unwrap_or_else(|_|
                "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nauth.method = \"token\"\nauth.token = \"\"\n".to_string()
            );
            let content = if v.get("mode").and_then(|x| x.as_str()) == Some("raw") {
                json_str(&v, "raw")
            } else {
                let sa = json_str(&v, "serverAddr");
                if sa.is_empty() { api_json(stream, "400 Bad Request", &j_err("serverAddr 不能为空")); return; }
                let sp = json_num(&v, "serverPort").unwrap_or(7000);
                if sp < 1 || sp > 65535 { api_json(stream, "400 Bad Request", &j_err("serverPort 需在 1-65535 之间")); return; }
                let mut c = toml_set_dotted(&raw_cfg, "serverAddr", &toml_str(&sa));
                c = toml_set_dotted(&c, "serverPort", &sp.to_string());
                let tk = json_str(&v, "token");
                if !tk.is_empty() {
                    c = toml_set_dotted(&c, "auth.method", "\"token\"");
                }
                c = toml_set_dotted(&c, "auth.token", &toml_str(&tk));
                c
            };
            let bin = match frpc_bin_path() {
                Some(b) => b,
                None => { api_json(stream, "400 Bad Request", &j_err("本机未找到 frpc 二进制，无法校验配置")); return; }
            };
            let restart = if dry_run { false } else { v.get("restart").and_then(|x| x.as_bool()).unwrap_or(svc_active("frpc")) };
            match apply_fnp_config("/etc/frp/frpc.toml", &content, "frpc", &bin, restart, dry_run) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/frp/client/proxy") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; }
            };
            let (name, block) = match build_proxy_toml(&v) {
                Ok(x) => x,
                Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
            };
            let old_name = json_str(&v, "oldName");
            let match_name = if old_name.is_empty() { name } else { old_name };
            let raw_cfg = fs::read_to_string("/etc/frp/frpc.toml").unwrap_or_else(|_|
                "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nauth.method = \"token\"\nauth.token = \"\"\n".to_string()
            );
            let mut content = upsert_proxy_toml(&raw_cfg, &match_name, &block);
            if !json_str(&v, "serverAddr").is_empty() {
                content = toml_set_dotted(&content, "serverAddr", &toml_str(&json_str(&v, "serverAddr")));
            }
            if let Some(sp) = json_num(&v, "serverPort") {
                if sp >= 1 && sp <= 65535 { content = toml_set_dotted(&content, "serverPort", &sp.to_string()); }
            }
            if !json_str(&v, "token").is_empty() {
                content = toml_set_dotted(&content, "auth.method", "\"token\"");
                content = toml_set_dotted(&content, "auth.token", &toml_str(&json_str(&v, "token")));
            }
            let bin = match frpc_bin_path() {
                Some(b) => b,
                None => { api_json(stream, "400 Bad Request", &j_err("本机未找到 frpc 二进制，无法校验配置")); return; }
            };
            let restart = v.get("restart").and_then(|x| x.as_bool()).unwrap_or(svc_active("frpc"));
            match apply_fnp_config("/etc/frp/frpc.toml", &content, "frpc", &bin, restart, false) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/frp/client/proxy/delete") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; } };
            let name = json_str(&v, "name");
            let raw_cfg = fs::read_to_string("/etc/frp/frpc.toml").unwrap_or_default();
            let content = match delete_proxy_toml(&raw_cfg, &name) {
                Some(c) => c,
                None => { api_json(stream, "404 Not Found", &j_err("未找到该名称的隧道")); return; }
            };
            let bin = match frpc_bin_path() {
                Some(b) => b,
                None => { api_json(stream, "400 Bad Request", &j_err("本机未找到 frpc 二进制")); return; }
            };
            let restart = v.get("restart").and_then(|x| x.as_bool()).unwrap_or(svc_active("frpc"));
            match apply_fnp_config("/etc/frp/frpc.toml", &content, "frpc", &bin, restart, false) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&format!("已删除隧道 {}。{}", name, msg))),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/frp/service") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; } };
            let which = json_str(&v, "which");
            let action = json_str(&v, "action");
            if which != "frps" && which != "frpc" {
                api_json(stream, "400 Bad Request", &j_err("which 只能是 frps 或 frpc")); return;
            }
            if !["start", "stop", "restart", "enable", "disable"].contains(&action.as_str()) {
                api_json(stream, "400 Bad Request", &j_err("不支持的操作")); return;
            }
            let (ok, out) = run_cmd("systemctl", &[&action, &which]);
            if ok {
                thread::sleep(Duration::from_millis(800));
                api_json(stream, "200 OK", &format!(
                    "{{\"ok\":true,\"message\":\"已执行 systemctl {} {}\",\"active\":{}}}",
                    action, which, svc_active(&which)
                ));
            } else {
                api_json(stream, "400 Bad Request", &j_err(&format!("systemctl {} {} 失败：\n{}", action, which, out)));
            }
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

// ---------------- WireGuard Server Management ----------------
fn valid_iface(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 15 || !b[0].is_ascii_alphanumeric() { return false; }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
}

fn wg_conf_path(iface: &str) -> String { format!("/etc/wireguard/{}.conf", iface) }
fn wg_svc_name(iface: &str) -> String { format!("wg-quick@{}", iface) }

fn run_cmd_stdin(cmd: &str, args: &[&str], input: &str) -> (bool, String) {
    let sp = Command::new(cmd).args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    match sp {
        Ok(mut child) => {
            if let Some(mut sin) = child.stdin.take() {
                use std::io::Write as _;
                let _ = sin.write_all(input.as_bytes());
            }
            match child.wait_with_output() {
                Ok(o) => {
                    let mut s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    if !e.is_empty() { if !s.is_empty() { s.push('\n'); } s.push_str(&e); }
                    (o.status.success(), s)
                }
                Err(e) => (false, format!("{}", e)),
            }
        }
        Err(e) => (false, format!("{}", e)),
    }
}

fn wg_bin() -> Option<String> { find_bin(&["/usr/bin/wg", "/usr/local/bin/wg"]) }
fn wg_quick_bin() -> Option<String> { find_bin(&["/usr/bin/wg-quick", "/usr/local/bin/wg-quick"]) }

fn wg_gen_keypair() -> Option<(String, String)> {
    let wg = wg_bin()?;
    let (ok1, priv_s) = run_cmd(&wg, &["genkey"]);
    if !ok1 || priv_s.trim().is_empty() { return None; }
    let priv_k = priv_s.lines().next().unwrap_or("").trim().to_string();
    let (ok2, pub_out) = run_cmd_stdin(&wg, &["pubkey"], &format!("{}\n", priv_k));
    if !ok2 { return None; }
    let pub_k = pub_out.lines().next().unwrap_or("").trim().to_string();
    if pub_k.is_empty() { return None; }
    Some((priv_k, pub_k))
}

fn wg_pubkey_of(priv_key: &str) -> String {
    if let Some(wg) = wg_bin() {
        let (ok, out) = run_cmd_stdin(&wg, &["pubkey"], &format!("{}\n", priv_key.trim()));
        if ok { return out.lines().next().unwrap_or("").trim().to_string(); }
    }
    String::new()
}

fn valid_wg_key(k: &str) -> bool {
    let t = k.trim();
    (43..=44).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

fn default_route_iface() -> String {
    if let Ok(txt) = fs::read_to_string("/proc/net/route") {
        for line in txt.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 2 && f[1] == "00000000" {
                return f[0].to_string();
            }
        }
    }
    "eth0".to_string()
}

fn wg_strip_inline(key: &str, val: &str) -> String {
    let v = val.trim();
    if key.eq_ignore_ascii_case("PostUp") || key.eq_ignore_ascii_case("PostDown")
        || key.eq_ignore_ascii_case("PreUp") || key.eq_ignore_ascii_case("PreDown") {
        return v.to_string();
    }
    let bytes = v.as_bytes();
    for i in 1..bytes.len() {
        if (bytes[i] == b'#' || bytes[i] == b';') && bytes[i - 1].is_ascii_whitespace() {
            return v[..i].trim().to_string();
        }
    }
    v.to_string()
}

#[derive(Clone, Default)]
struct WgIface {
    address: String,
    port: String,
    private_key: String,
    dns: String,
    mtu: String,
    post_up: String,
    post_down: String,
    table: String,
    extra: Vec<String>,
}

#[derive(Clone, Default)]
struct WgPeer {
    name: String,
    public_key: String,
    preshared_key: String,
    allowed_ips: String,
    keepalive: String,
}

fn parse_wg_conf(raw: &str) -> (WgIface, Vec<WgPeer>) {
    let mut iface = WgIface::default();
    let mut peers: Vec<WgPeer> = Vec::new();
    let mut cur = String::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() { continue; }
        if t.starts_with('[') && t.ends_with(']') {
            cur = t[1..t.len() - 1].trim().to_lowercase();
            if cur == "peer" {
                peers.push(WgPeer::default());
            }
            continue;
        }
        if cur == "peer" {
            if let Some(rest) = t.strip_prefix("# Name:").or_else(|| t.strip_prefix("# name:")) {
                if let Some(p) = peers.last_mut() { p.name = rest.trim().to_string(); }
                continue;
            }
        }
        if t.starts_with('#') || t.starts_with(';') { continue; }
        if let Some(eq) = t.find('=') {
            let key = t[..eq].trim().to_string();
            let val = wg_strip_inline(&key, &t[eq + 1..]);
            if cur == "interface" {
                match key.to_lowercase().as_str() {
                    "address" => iface.address = val,
                    "listenport" => iface.port = val,
                    "privatekey" => iface.private_key = val,
                    "dns" => iface.dns = val,
                    "mtu" => iface.mtu = val,
                    "postup" => iface.post_up = val,
                    "postdown" => iface.post_down = val,
                    "table" => iface.table = val,
                    _ => {
                        if !key.eq_ignore_ascii_case("saveconfig") {
                            iface.extra.push(format!("{} = {}", key, val));
                        }
                    }
                }
            } else if cur == "peer" {
                if let Some(p) = peers.last_mut() {
                    match key.to_lowercase().as_str() {
                        "publickey" => p.public_key = val,
                        "presharedkey" => p.preshared_key = val,
                        "allowedips" => p.allowed_ips = val,
                        "persistentkeepalive" => p.keepalive = val,
                        _ => {}
                    }
                }
            }
        }
    }
    if iface.port.is_empty() { iface.port = "51820".to_string(); }
    (iface, peers)
}

fn build_wg_conf(ic: &WgIface, peers: &[WgPeer]) -> String {
    let mut s = String::from("[Interface]\n");
    if !ic.address.is_empty() { s.push_str(&format!("Address = {}\n", ic.address)); }
    if !ic.port.is_empty() { s.push_str(&format!("ListenPort = {}\n", ic.port)); }
    if !ic.private_key.is_empty() { s.push_str(&format!("PrivateKey = {}\n", ic.private_key)); }
    if !ic.dns.is_empty() { s.push_str(&format!("DNS = {}\n", ic.dns)); }
    if !ic.mtu.is_empty() { s.push_str(&format!("MTU = {}\n", ic.mtu)); }
    if !ic.table.is_empty() { s.push_str(&format!("Table = {}\n", ic.table)); }
    for ex in &ic.extra {
        if !ex.trim().is_empty() { s.push_str(ex); s.push('\n'); }
    }
    if !ic.post_up.is_empty() { s.push_str(&format!("PostUp = {}\n", ic.post_up)); }
    if !ic.post_down.is_empty() { s.push_str(&format!("PostDown = {}\n", ic.post_down)); }
    s.push_str("SaveConfig = false\n");
    for p in peers {
        if p.public_key.trim().is_empty() { continue; }
        s.push_str("\n[Peer]\n");
        if !p.name.trim().is_empty() {
            s.push_str(&format!("# Name: {}\n", p.name.trim().replace('\n', " ")));
        }
        s.push_str(&format!("PublicKey = {}\n", p.public_key.trim()));
        if !p.preshared_key.trim().is_empty() {
            s.push_str(&format!("PresharedKey = {}\n", p.preshared_key.trim()));
        }
        if !p.allowed_ips.trim().is_empty() {
            s.push_str(&format!("AllowedIPs = {}\n", p.allowed_ips.trim()));
        }
        if !p.keepalive.trim().is_empty() {
            s.push_str(&format!("PersistentKeepalive = {}\n", p.keepalive.trim()));
        }
    }
    s
}

fn hot_sig(ic: &WgIface) -> String {
    format!("{}|{}|{}|{}|{}|{}|{}|{}|{:?}", ic.address, ic.port, ic.private_key, ic.dns, ic.mtu, ic.post_up, ic.post_down, ic.table, ic.extra)
}

fn validate_wg_fields(ic: &WgIface, peers: &[WgPeer]) -> Result<(), String> {
    if ic.private_key.trim().is_empty() || !valid_wg_key(&ic.private_key) {
        return Err("服务端 PrivateKey 无效（应为 44 位 base64 密钥）".to_string());
    }
    if ic.address.trim().is_empty() || !ic.address.contains('.') {
        return Err("Address 不能为空，格式如 10.0.0.1/24".to_string());
    }
    if !ic.port.trim().is_empty() {
        match ic.port.trim().parse::<u32>() {
            Ok(n) if n >= 1 && n <= 65535 => {}
            _ => return Err("ListenPort 需在 1-65535 之间".to_string()),
        }
    }
    let mut pubs = HashSet::new();
    for (i, p) in peers.iter().enumerate() {
        if !valid_wg_key(&p.public_key) {
            return Err(format!("第 {} 个节点的 PublicKey 格式无效", i + 1));
        }
        if !pubs.insert(p.public_key.trim().to_string()) {
            return Err(format!("第 {} 个节点的 PublicKey 与其他节点重复", i + 1));
        }
        if !p.preshared_key.trim().is_empty() && !valid_wg_key(&p.preshared_key) {
            return Err(format!("第 {} 个节点的 PresharedKey 格式无效", i + 1));
        }
        if p.allowed_ips.trim().is_empty() {
            return Err(format!("第 {} 个节点的 AllowedIPs 不能为空（如 10.0.0.2/32）", i + 1));
        }
    }
    Ok(())
}

struct WgCandidate { dir: String, path: String, stripped: String }

fn wg_prepare_candidate(iface: &str, content: &str) -> Result<WgCandidate, String> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = format!("/tmp/lanwatch_wg_{}_{}", std::process::id(), nanos);
    let _ = fs::create_dir_all(&dir);
    let path = format!("{}/{}.conf", dir, iface);
    let _ = fs::write(&path, content.as_bytes());
    let _ = Command::new("chmod").args(["600", &path]).status();
    let wq = wg_quick_bin().ok_or_else(|| "未找到 wg-quick 命令".to_string())?;
    let (ok, out) = run_cmd(&wq, &["strip", &path]);
    if !ok {
        let _ = fs::remove_dir_all(&dir);
        return Err(format!("wg-quick strip 校验未通过，未修改线上配置：\n{}", out));
    }
    Ok(WgCandidate { dir, path, stripped: out })
}

fn cleanup_candidate(c: &WgCandidate) {
    let _ = fs::remove_file(&c.path);
    let _ = fs::remove_dir_all(&c.dir);
}

fn iface_is_up(iface: &str) -> bool {
    run_cmd("wg", &["show", iface, "private-key"]).0
}

fn write_conf_atomic(path: &str, content: &str) -> Result<(), String> {
    let tmp = format!("{}.tmp_{}", path, std::process::id());
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("写入临时配置失败: {}", e))?;
    let _ = Command::new("chmod").args(["600", &tmp]).status();
    fs::rename(&tmp, path).or_else(|_| fs::write(path, content.as_bytes())).map_err(|e| format!("替换配置文件失败: {}", e))?;
    let _ = Command::new("chmod").args(["600", path]).status();
    Ok(())
}

fn apply_wg_config(iface: &str, content: &str, dry_run: bool, force_restart: bool) -> Result<String, String> {
    let (new_ic, new_peers) = parse_wg_conf(content);
    validate_wg_fields(&new_ic, &new_peers)?;
    let cand = match wg_prepare_candidate(iface, content) {
        Ok(c) => c,
        Err(e) => return Err(e),
    };
    if dry_run {
        let stripped = cand.stripped.clone();
        cleanup_candidate(&cand);
        return Ok(format!("配置校验通过（预检模式，未写入文件，未影响运行中的隧道）。\n\n有效内核配置预览：\n{}", stripped));
    }

    let path = wg_conf_path(iface);
    let _ = fs::create_dir_all("/etc/wireguard");
    let _ = Command::new("chmod").args(["700", "/etc/wireguard"]).status();
    let old = fs::read_to_string(&path).ok();
    let bak_path = format!("{}.bak_{}", path, now_ts());
    if let Some(ref old_txt) = old {
        let _ = fs::write(&bak_path, old_txt.as_bytes());
        let _ = Command::new("chmod").args(["600", &bak_path]).status();
    }

    if let Err(e) = write_conf_atomic(&path, content) {
        cleanup_candidate(&cand);
        return Err(e);
    }

    let up_before = iface_is_up(iface);
    if up_before && !force_restart {
        let same_iface = if let Some(ref old_txt) = old {
            let (old_ic, _) = parse_wg_conf(old_txt);
            hot_sig(&old_ic) == hot_sig(&new_ic)
        } else { false };
        if same_iface {
            if let Some(wg_bin_p) = wg_bin() {
                let strip_path = format!("{}/live_stripped.conf", cand.dir);
                let _ = fs::write(&strip_path, cand.stripped.as_bytes());
                let _ = Command::new("chmod").args(["600", &strip_path]).status();
                let (ok, _) = run_cmd(&wg_bin_p, &["setconf", iface, &strip_path]);
                if ok {
                    cleanup_candidate(&cand);
                    return Ok(format!(
                        "已热更新 {} 的节点配置（wg setconf，隧道接口未重启、现有连接不中断）。\n当前节点数：{}{}",
                        iface, new_peers.len(),
                        if old.is_some() { format!("\n原配置备份：{}", bak_path) } else { String::new() }
                    ));
                }
            }
        }
    }
    cleanup_candidate(&cand);

    let unit_exists_wg = unit_exists(&format!("wg-quick@{}.service", iface));
    let restart_ok = if unit_exists_wg {
        let (ok, _) = run_cmd("systemctl", &["restart", &wg_svc_name(iface)]);
        thread::sleep(Duration::from_millis(1300));
        ok && iface_is_up(iface)
    } else if let Some(wq) = wg_quick_bin() {
        let _ = run_cmd(&wq, &["down", &path]);
        let (ok, _) = run_cmd(&wq, &["up", &path]);
        thread::sleep(Duration::from_millis(1000));
        ok && iface_is_up(iface)
    } else { false };

    if restart_ok {
        Ok(format!(
            "配置已校验并写入 {}，WireGuard 接口 {} 已生效运行。\n当前节点数：{}{}",
            path, iface, new_peers.len(),
            if old.is_some() { format!("\n原配置备份：{}", bak_path) } else { String::new() }
        ))
    } else {
        let mut rolled = false;
        if let Some(ref old_txt) = old {
            let _ = write_conf_atomic(&path, old_txt);
            if unit_exists_wg {
                let _ = run_cmd("systemctl", &["restart", &wg_svc_name(iface)]);
            } else if let Some(wq) = wg_quick_bin() {
                let _ = run_cmd(&wq, &["down", &path]);
                let _ = run_cmd(&wq, &["up", &path]);
            }
            thread::sleep(Duration::from_millis(1000));
            rolled = iface_is_up(iface);
        } else {
            let _ = run_cmd("ip", &["link", "del", iface]);
        }
        let log = run_cmd("journalctl", &["-u", &wg_svc_name(iface), "-n", "20", "--no-pager"]).1;
        Err(format!(
            "新配置启动 {} 失败！已自动回滚原配置（回滚后接口状态：{}）。\n日志：\n{}",
            iface, if rolled { "已恢复运行" } else if !up_before { "原接口未运行" } else { "异常，请手动检查" }, log
        ))
    }
}

fn build_client_conf(iface: &str, ic: &WgIface, peer: &WgPeer, priv_key: &str, endpoint_host: &str, client_addr: &str, client_allowed: &str, client_dns: &str) -> String {
    let srv_pub = wg_pubkey_of(&ic.private_key);
    let addr = if client_addr.trim().is_empty() {
        peer.allowed_ips.split(',').next().unwrap_or("").trim().to_string()
    } else { client_addr.trim().to_string() };
    let mut s = format!("[Interface]\nPrivateKey = {}\nAddress = {}\n", if priv_key.trim().is_empty() { "<填入客户端自己的私钥>" } else { priv_key.trim() }, addr);
    if !client_dns.trim().is_empty() {
        s.push_str(&format!("DNS = {}\n", client_dns.trim()));
    } else if !ic.dns.trim().is_empty() {
        s.push_str(&format!("DNS = {}\n", ic.dns.trim()));
    } else {
        s.push_str("DNS = 223.5.5.5\n");
    }
    s.push_str(&format!("\n[Peer]\nPublicKey = {}\n", srv_pub));
    if !peer.preshared_key.trim().is_empty() {
        s.push_str(&format!("PresharedKey = {}\n", peer.preshared_key.trim()));
    }
    s.push_str(&format!("AllowedIPs = {}\n", if client_allowed.trim().is_empty() { "0.0.0.0/0".to_string() } else { client_allowed.trim().to_string() }));
    let port = if ic.port.trim().is_empty() { "51820" } else { ic.port.trim() };
    let host = if endpoint_host.trim().is_empty() { "服务器公网IP或域名" } else { endpoint_host.trim() };
    s.push_str(&format!("Endpoint = {}:{}\n", host, port));
    s.push_str(&format!("PersistentKeepalive = {}\n", if peer.keepalive.trim().is_empty() { "25".to_string() } else { peer.keepalive.trim().to_string() }));
    let _ = iface;
    s
}

fn suggest_client_ip(ic: &WgIface, peers: &[WgPeer]) -> String {
    let first = ic.address.split(',').next().unwrap_or("").trim().to_string();
    let ip_part = first.split('/').next().unwrap_or("10.0.0.1");
    let seg: Vec<&str> = ip_part.split('.').collect();
    if seg.len() != 4 { return "10.0.0.2/32".to_string(); }
    let base = format!("{}.{}.{}.", seg[0], seg[1], seg[2]);
    for n in 2..255u32 {
        let ip_str = format!("{}{}", base, n);
        let cand = format!("{}/32", ip_str);
        let used = peers.iter().any(|p| p.allowed_ips.split(',').any(|x| {
            let xx = x.trim();
            xx == cand || xx.split('/').next().unwrap_or("").trim() == ip_str
        }));
        if !used { return cand; }
    }
    "10.0.0.2/32".to_string()
}

fn peer_to_json(p: &WgPeer, live: Option<&(String, i64, i64, i64)>, now: i64) -> String {
    let (ep, hs, rx, tx) = live.cloned().unwrap_or_else(|| (String::new(), 0, 0, 0));
    let online = hs > 0 && (now - hs) < 180;
    format!(
        "{{\"name\":\"{}\",\"publicKey\":\"{}\",\"presharedKey\":\"{}\",\"allowedIPs\":\"{}\",\"keepalive\":\"{}\",\"endpoint\":\"{}\",\"handshake\":{},\"rx\":{},\"tx\":{},\"online\":{}}}",
        json_esc(&p.name), json_esc(&p.public_key), json_esc(&p.preshared_key), json_esc(&p.allowed_ips), json_esc(&p.keepalive),
        json_esc(&ep), hs, rx, tx, online
    )
}

fn list_wg_confs() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir("/etc/wireguard") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(base) = name.strip_suffix(".conf") {
                if valid_iface(base) { out.push(base.to_string()); }
            }
        }
    }
    out.sort();
    if !out.contains(&"wg0".to_string()) { out.insert(0, "wg0".to_string()); }
    out
}

fn wg_overview(iface: &str) -> String {
    let path = wg_conf_path(iface);
    let raw = fs::read_to_string(&path).unwrap_or_default();
    let exists = !raw.is_empty() || fs::metadata(&path).is_ok();
    let (mut ic, mut peers) = parse_wg_conf(&raw);
    let mut auto_created = false;
    if !exists || ic.private_key.is_empty() {
        auto_created = true;
        let (pk, _) = wg_gen_keypair().unwrap_or_default();
        if !pk.is_empty() { ic.private_key = pk; }
        ic.address = "10.0.0.1/24".to_string();
        // find an unused port
        let mut port = 51820u32;
        for p in list_wg_confs() {
            if p == iface { continue; }
            if let Ok(t) = fs::read_to_string(wg_conf_path(&p)) {
                let (oic, _) = parse_wg_conf(&t);
                if oic.port == port.to_string() { port += 1; }
            }
        }
        ic.port = port.to_string();
        let nat_if = default_route_iface();
        ic.post_up = format!("iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o {} -j MASQUERADE", nat_if);
        ic.post_down = format!("iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o {} -j MASQUERADE", nat_if);
        peers.clear();
    }

    // live dump
    let mut live_map: HashMap<String, (String, i64, i64, i64)> = HashMap::new();
    let (up_ok, dump) = run_cmd("wg", &["show", iface, "dump"]);
    let mut live_pub = String::new();
    let mut live_port = String::new();
    if up_ok {
        for (idx, line) in dump.lines().enumerate() {
            let cols: Vec<&str> = line.split('\t').collect();
            if idx == 0 && cols.len() >= 3 {
                live_pub = cols[1].to_string();
                live_port = cols[2].to_string();
            } else if cols.len() >= 8 {
                let pk = cols[0].to_string();
                let ep = if cols[2] == "(none)" { String::new() } else { cols[2].to_string() };
                let hs = cols[4].parse::<i64>().unwrap_or(0);
                let rx = cols[5].parse::<i64>().unwrap_or(0);
                let tx = cols[6].parse::<i64>().unwrap_or(0);
                live_map.insert(pk, (ep, hs, rx, tx));
            }
        }
    }
    let srv_pub = if !live_pub.is_empty() { live_pub } else { wg_pubkey_of(&ic.private_key) };
    let svc_inst = format!("wg-quick@{}.service", iface);
    let active = iface_is_up(iface) && (svc_active(&svc_inst) || !unit_exists(&svc_inst));
    let enabled = svc_enabled(&svc_inst);
    let ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default().trim() == "1";
    let nat_if = default_route_iface();
    let kernel_ok = fs::metadata("/sys/module/wireguard").is_ok();
    let lan_ip = run_cmd("sh", &["-c", "hostname -I 2>/dev/null | awk '{print $1}'"]).1.trim().to_string();

    let now = now_ts();
    let peer_jsons: Vec<String> = peers.iter().map(|p| peer_to_json(p, live_map.get(&p.public_key), now)).collect();
    let wg_ver = run_cmd("dpkg-query", &["-W", "-f=${Version}", "wireguard-tools"]).1;

    format!(
        "{{\"ok\":true,\"iface\":\"{}\",\"exists\":{},\"autoCreated\":{},\"configPath\":\"{}\",\"raw\":\"{}\",\"serviceExists\":{},\"active\":{},\"ifaceUp\":{},\"enabled\":{},\"address\":\"{}\",\"listenPort\":\"{}\",\"livePort\":\"{}\",\"privateKey\":\"{}\",\"serverPubKey\":\"{}\",\"dns\":\"{}\",\"mtu\":\"{}\",\"postUp\":\"{}\",\"postDown\":\"{}\",\"table\":\"{}\",\"extra\":\"{}\",\"suggestIP\":\"{}\",\"natIface\":\"{}\",\"defaultRouteIface\":\"{}\",\"ipForward\":{},\"kernelModule\":{},\"wgBin\":{},\"wgVersion\":\"{}\",\"lanIP\":\"{}\",\"confs\":[{}],\"peers\":[{}]}}",
        json_esc(iface), exists, auto_created, json_esc(&path), json_esc(&raw), unit_exists(&svc_inst), active, up_ok, enabled,
        json_esc(&ic.address), json_esc(&ic.port), json_esc(&live_port), json_esc(&ic.private_key), json_esc(&srv_pub),
        json_esc(&ic.dns), json_esc(&ic.mtu), json_esc(&ic.post_up), json_esc(&ic.post_down), json_esc(&ic.table), json_esc(&ic.extra.join("\n")),
        json_esc(&suggest_client_ip(&ic, &peers)), json_esc(&default_route_iface()), json_esc(&nat_if),
        ip_forward, kernel_ok, wg_bin().is_some(), json_esc(&wg_ver), json_esc(&lan_ip),
        list_wg_confs().iter().map(|c| format!("\"{}\"", json_esc(c))).collect::<Vec<_>>().join(","),
        peer_jsons.join(",")
    )
}

fn next_peer_from_body(v: &JVal, existing_peers: &[WgPeer], old_pub: &str, iface_cfg: &WgIface) -> Result<(WgPeer, String, bool), String> {
    let mut priv_key = json_str(v, "privateKey").trim().to_string();
    let mut public_key = json_str(v, "publicKey").trim().to_string();
    let mut psk = json_str(v, "presharedKey").trim().to_string();
    let generated = v.get("generateKeys").and_then(|x| x.as_bool()).unwrap_or(false);
    let mut out_priv = String::new();
    if generated || (public_key.is_empty() && !priv_key.is_empty()) {
        if !priv_key.is_empty() {
            public_key = wg_pubkey_of(&priv_key);
        } else {
            let (pk, pubk) = wg_gen_keypair().ok_or_else(|| "调用 wg genkey 生成密钥失败".to_string())?;
            priv_key = pk;
            public_key = pubk;
        }
        out_priv = priv_key.clone();
    }
    let is_new = !existing_peers.iter().any(|p| p.public_key == public_key) && old_pub.is_empty();
    let _ = is_new;
    if !public_key.is_empty() && !valid_wg_key(&public_key) {
        return Err("PublicKey 格式不正确（需 44 位 base64 密钥）".to_string());
    }
    if v.get("genPsk").and_then(|x| x.as_bool()).unwrap_or(false) {
        if let Some(wg) = wg_bin() {
            let (ok, k) = run_cmd(&wg, &["genpsk"]);
            if ok { psk = k.lines().next().unwrap_or("").trim().to_string(); }
        }
    }
    let mut allowed = json_str(v, "allowedIPs").trim().to_string();
    if allowed.is_empty() { allowed = suggest_client_ip(iface_cfg, existing_peers); }
    let keep = json_str(v, "keepalive").trim().to_string();
    let name = json_str(v, "name").trim().to_string();
    let has_new_priv = generated || !out_priv.is_empty();
    Ok((WgPeer { name, public_key, preshared_key: psk, allowed_ips: allowed, keepalive: keep }, out_priv, has_new_priv))
}

fn handle_wg_api(stream: &mut TcpStream, method: &str, path: &str, query: &str, body: &str) {
    if wg_bin().is_none() {
        api_json(stream, "400 Bad Request", &j_err("本机未安装 wireguard-tools（wg 命令不存在）"));
        return;
    }
    match (method, path) {
        ("GET", "/api/wg/overview") => {
            let iface = { let q = query_get(query, "iface"); if q.is_empty() { "wg0".to_string() } else { q } };
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法")); return; }
            api_json(stream, "200 OK", &wg_overview(&iface));
        }
        ("POST", "/api/wg/genkey") => {
            let v = parse_json(body).unwrap_or(JVal::Obj(BTreeMap::new()));
            let (mut priv_k, pub_k) = match wg_gen_keypair() {
                Some(x) => x,
                None => { api_json(stream, "500 Internal Server Error", &j_err("生成密钥失败")); return; }
            };
            let mut psk = String::new();
            if v.get("psk").and_then(|x| x.as_bool()).unwrap_or(false) {
                if let Some(wg) = wg_bin() {
                    psk = run_cmd(&wg, &["genpsk"]).1.lines().next().unwrap_or("").trim().to_string();
                }
            }
            if priv_k.is_empty() { priv_k.clear(); }
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"privateKey\":\"{}\",\"publicKey\":\"{}\",\"psk\":\"{}\"}}", json_esc(&priv_k), json_esc(&pub_k), json_esc(&psk)));
        }
        ("POST", "/api/wg/server/save") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法（仅限字母数字-_，1-15位）")); return; }
            let dry_run = v.get("dryRun").and_then(|x| x.as_bool()).unwrap_or(false);
            let raw_old = fs::read_to_string(wg_conf_path(&iface)).unwrap_or_default();
            let (base_ic, base_peers) = parse_wg_conf(&raw_old);
            let content = if v.get("mode").and_then(|x| x.as_str()) == Some("raw") {
                json_str(&v, "raw")
            } else {
                let pk = { let s = json_str(&v, "privateKey"); if s.is_empty() { base_ic.private_key.clone() } else { s } };
                let (port, address, dns, mtu, post_up, post_down, table) = (
                    json_str(&v, "port"), json_str(&v, "address"), json_str(&v, "dns"), json_str(&v, "mtu"),
                    json_str(&v, "postUp"), json_str(&v, "postDown"), json_str(&v, "table")
                );
                let peers_val = v.get("peers").and_then(|x| x.as_arr());
                let peers_list: Vec<WgPeer> = if let Some(arr) = peers_val {
                    arr.iter().map(|pv| WgPeer {
                        name: json_str(pv, "name"),
                        public_key: json_str(pv, "publicKey"),
                        preshared_key: json_str(pv, "presharedKey"),
                        allowed_ips: json_str(pv, "allowedIPs"),
                        keepalive: json_str(pv, "keepalive"),
                    }).collect()
                } else { base_peers.clone() };
                let extra: Vec<String> = json_str(&v, "extra").lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s.contains('=')).collect();
                build_wg_conf(&WgIface {
                    address, port, private_key: pk, dns, mtu, post_up, post_down, table, extra
                }, &peers_list)
            };
            let _ = base_ic;
            match apply_wg_config(&iface, &content, dry_run, false) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/wg/peer/save") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法")); return; }
            let path = wg_conf_path(&iface);
            let raw_old = fs::read_to_string(&path).unwrap_or_default();
            let (ic, mut peers) = parse_wg_conf(&raw_old);
            if ic.private_key.is_empty() { api_json(stream, "400 Bad Request", &j_err("服务端配置不存在或缺少 PrivateKey，请先保存服务端配置")); return; }
            let old_pub = json_str(&v, "oldPublicKey");
            let (np, out_priv, _) = match next_peer_from_body(&v, &peers, &old_pub, &ic) {
                Ok(x) => x, Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
            };
            let match_key = if old_pub.is_empty() { np.public_key.clone() } else { old_pub.clone() };
            let mut found_idx = None;
            for (idx, p) in peers.iter().enumerate() {
                if p.public_key == match_key { found_idx = Some(idx); break; }
            }
            if let Some(idx) = found_idx { peers[idx] = np.clone(); } else { peers.push(np.clone()); }
            let content = build_wg_conf(&ic, &peers);
            let apply = v.get("apply").and_then(|x| x.as_bool()).unwrap_or(true);
            let res = if apply {
                apply_wg_config(&iface, &content, false, false)
            } else {
                validate_wg_fields(&ic, &peers).and_then(|_| {
                    match wg_prepare_candidate(&iface, &content) {
                        Ok(c) => { cleanup_candidate(&c); write_conf_atomic(&path, &content) }
                        Err(e) => Err(e)
                    }
                }).map(|_| "Peer 已保存到配置文件（未应用到运行中的接口）。".to_string())
            };
            match res {
                Ok(msg) => {
                    let client_conf = build_client_conf(&iface, &ic, &np, &out_priv, &json_str(&v, "endpointHost"), "", "", "");
                    api_json(stream, "200 OK", &format!(
                        "{{\"ok\":true,\"message\":\"{}\",\"clientConf\":\"{}\",\"publicKey\":\"{}\",\"hasPriv\":{}}}",
                        json_esc(&msg), json_esc(&client_conf), json_esc(&np.public_key), !out_priv.is_empty()
                    ));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/wg/peer/delete") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法")); return; }
            let path = wg_conf_path(&iface);
            let raw_old = fs::read_to_string(&path).unwrap_or_default();
            let (ic, mut peers) = parse_wg_conf(&raw_old);
            let pk = json_str(&v, "publicKey");
            let before = peers.len();
            peers.retain(|p| p.public_key != pk);
            if peers.len() == before { api_json(stream, "404 Not Found", &j_err("未找到该公钥对应的节点")); return; }
            let content = build_wg_conf(&ic, &peers);
            let apply = v.get("apply").and_then(|x| x.as_bool()).unwrap_or(true);
            let res = if apply {
                apply_wg_config(&iface, &content, false, false)
            } else {
                write_conf_atomic(&path, &content).map(|_| "已删除并保存（未应用到运行中的接口）。".to_string())
            };
            match res {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/wg/peer/clientconf") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法")); return; }
            let raw_old = fs::read_to_string(wg_conf_path(&iface)).unwrap_or_default();
            let (ic, peers) = parse_wg_conf(&raw_old);
            let pk = json_str(&v, "publicKey");
            let peer = match peers.iter().find(|p| p.public_key == pk).or_else(|| peers.first()) {
                Some(p) => p.clone(),
                None => { api_json(stream, "404 Not Found", &j_err("未找到对应节点")); return; }
            };
            let cc = build_client_conf(
                &iface, &ic, &peer, &json_str(&v, "clientPrivateKey"), &json_str(&v, "endpointHost"),
                &json_str(&v, "clientAddress"), &json_str(&v, "clientAllowed"), &json_str(&v, "clientDns")
            );
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"clientConf\":\"{}\",\"filename\":\"{}-{}.conf\"}}", json_esc(&cc), json_esc(&iface), json_esc(&peer.allowed_ips.split('/').next().unwrap_or("peer"))));
        }
        ("POST", "/api/wg/service") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法")); return; }
            let action = json_str(&v, "action");
            if !["start", "stop", "restart", "enable", "disable"].contains(&action.as_str()) {
                api_json(stream, "400 Bad Request", &j_err("不支持的操作")); return;
            }
            let unit = format!("wg-quick@{}.service", iface);
            if !unit_exists(&unit) && action != "enable" {
                api_json(stream, "400 Bad Request", &j_err("本机不支持 wg-quick@.service 模板")); return;
            }
            let (ok, out) = run_cmd("systemctl", &[&action, &unit]);
            if ok {
                thread::sleep(Duration::from_millis(1000));
                api_json(stream, "200 OK", &format!(
                    "{{\"ok\":true,\"message\":\"已执行 systemctl {} {} 成功，当前接口状态：{}\",\"active\":{}}}",
                    action, unit, if iface_is_up(&iface) { "已启动" } else { "未启动" }, iface_is_up(&iface)
                ));
            } else {
                api_json(stream, "400 Bad Request", &j_err(&format!("systemctl {} {} 失败：\n{}", action, unit, out)));
            }
        }
        ("POST", "/api/wg/forward/on") => {
            let (ok1, o1) = run_cmd("sysctl", &["-w", "net.ipv4.ip_forward=1"]);
            let _ = fs::write("/etc/sysctl.d/99-wireguard-forward.conf", "net.ipv4.ip_forward=1\n");
            if ok1 { api_json(stream, "200 OK", &j_ok("已开启 IPv4 转发（并写入 /etc/sysctl.d/99-wireguard-forward.conf 永久生效）")); }
            else { api_json(stream, "400 Bad Request", &j_err(&format!("开启转发失败：{}", o1))); }
        }
        ("GET", "/api/wg/log") => {
            let iface = { let q = query_get(query, "iface"); if q.is_empty() { "wg0".to_string() } else { q } };
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("接口名不合法")); return; }
            let unit = format!("wg-quick@{}.service", iface);
            let log = run_cmd("journalctl", &["-u", &unit, "-n", "30", "--no-pager"]).1;
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"log\":\"{}\"}}", json_esc(&log)));
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

fn query_get(q: &str, key: &str) -> String {
    for pair in q.split('&') {
        if let Some(pos) = pair.find('=') {
            if &pair[..pos] == key {
                return pair[pos + 1..].replace("%2D", "-").replace("%5F", "_").replace("%2E", ".");
            }
        }
    }
    String::new()
}

// ---------------- h5ai-compatible File Browser ----------------
const FS_MAX_ZIP_FILES: usize = 500;
const FS_MAX_ZIP_BYTES: u64 = 2 * 1024 * 1024 * 1024;

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        if b[i] == b'+' { out.push(b' '); } else { out.push(b[i]); }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn fs_query_get(q: &str, key: &str) -> String {
    for pair in q.split('&') {
        if let Some(pos) = pair.find('=') {
            if &pair[..pos] == key { return url_decode(&pair[pos + 1..]); }
        }
    }
    String::new()
}

fn url_encode_uri(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn fs_roots(cfg: &Config) -> Vec<PathBuf> {
    if !cfg.fs_root.is_empty() {
        let p = PathBuf::from(&cfg.fs_root);
        return if p.is_dir() { vec![p] } else { vec![] };
    }
    let mut out = Vec::new();
    for r in ["/mnt", "/sharedfolders", "/srv", "/media", "/home", "/opt"] {
        let p = PathBuf::from(r);
        if p.is_dir() { out.push(p); }
    }
    if out.is_empty() { out.push(PathBuf::from("/")); }
    out
}

fn fs_allowed_roots(cfg: &Config) -> Vec<PathBuf> {
    fs_roots(cfg).into_iter().filter_map(|p| fs::canonicalize(&p).ok()).collect()
}

fn fs_resolve(input: &str, cfg: &Config) -> Result<PathBuf, String> {
    if input.is_empty() { return Err("缺少路径参数".to_string()); }
    let mut norm = PathBuf::new();
    for c in Path::new(input).components() {
        match c {
            Component::RootDir => norm.push("/"),
            Component::CurDir => {}
            Component::ParentDir => { norm.pop(); }
            Component::Normal(s) => norm.push(s),
            _ => {}
        }
    }
    if !norm.is_absolute() { return Err("路径必须为绝对路径".to_string()); }
    let canon = fs::canonicalize(&norm).map_err(|_| "路径不存在或不可访问".to_string())?;
    let roots = fs_allowed_roots(cfg);
    if roots.is_empty() || !roots.iter().any(|r| canon.starts_with(r)) {
        return Err("路径不在允许访问范围内".to_string());
    }
    Ok(canon)
}

fn fs_kind(name: &str, is_dir: bool) -> &'static str {
    if is_dir { return "dir"; }
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "svg" | "ico" | "avif" => "image",
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "m4v" | "flv" | "ts" | "wmv" => "video",
        "mp3" | "flac" | "wav" | "ogg" | "m4a" | "aac" | "opus" | "aiff" => "audio",
        "pdf" | "epub" => "pdf",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" => "archive",
        "txt" | "md" | "json" | "toml" | "yaml" | "yml" | "xml" | "ini" | "conf" | "log"
        | "csv" | "rs" | "py" | "js" | "ts" | "html" | "css" | "sh" | "c" | "cpp" | "h"
        | "java" | "go" | "sql" | "nfo" | "srt" | "ass" | "gitignore" => "text",
        _ => "file",
    }
}

fn fs_content_type(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "avif" => "image/avif",
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "flv" => "video/x-flv",
        "ts" => "video/mp2t",
        "wmv" => "video/x-ms-wmv",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "m4a" | "aac" => "audio/mp4",
        "opus" => "audio/opus",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "rar" => "application/vnd.rar",
        "7z" => "application/x-7z-compressed",
        "json" => "application/json",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "css" => "text/css",
        "js" => "application/javascript",
        "html" | "htm" => "text/html; charset=utf-8",
        "txt" | "md" | "log" | "csv" | "rs" | "py" | "sh" | "toml" | "yaml" | "yml" | "ini" | "conf" | "c" | "cpp" | "h" | "java" | "go" | "sql" | "nfo" | "srt" | "ass" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn fs_human_size(n: u64) -> String {
    if n < 1024 { return format!("{} B", n); }
    let units = ["KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx + 1 < units.len() { v /= 1024.0; idx += 1; }
    format!("{:.1} {}", v, units[idx])
}

fn fs_nat_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let aa: Vec<char> = a.to_lowercase().chars().collect();
    let bb: Vec<char> = b.to_lowercase().chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    while i < aa.len() && j < bb.len() {
        if aa[i].is_ascii_digit() && bb[j].is_ascii_digit() {
            let (si, sj) = (i, j);
            while i < aa.len() && aa[i].is_ascii_digit() { i += 1; }
            while j < bb.len() && bb[j].is_ascii_digit() { j += 1; }
            let na: String = aa[si..i].iter().collect();
            let nb: String = bb[sj..j].iter().collect();
            let ca = na.trim_start_matches('0');
            let cb = nb.trim_start_matches('0');
            let ord = ca.len().cmp(&cb.len()).then_with(|| ca.cmp(cb));
            if ord != std::cmp::Ordering::Equal { return ord; }
            let ord2 = (i - si).cmp(&(j - sj));
            if ord2 != std::cmp::Ordering::Equal { return ord2; }
        } else {
            let ord = aa[i].cmp(&bb[j]);
            if ord != std::cmp::Ordering::Equal { return ord; }
            i += 1;
            j += 1;
        }
    }
    aa.len().cmp(&bb.len())
}

struct FsEntry {
    name: String,
    path: PathBuf,
    dir: bool,
    size: u64,
    mtime: i64,
    mode: u32,
    kind: &'static str,
}

fn fs_read_entries(dir: &Path, hide_dot: bool) -> Vec<FsEntry> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(dir) { Ok(r) => r, Err(_) => return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if hide_dot && name.starts_with('.') { continue; }
        let md = match fs::symlink_metadata(e.path()) { Ok(m) => m, Err(_) => continue };
        let ft = md.file_type();
        if ft.is_symlink() { continue; }
        let is_dir = ft.is_dir();
        out.push(FsEntry {
            kind: fs_kind(&name, is_dir),
            name,
            path: e.path(),
            dir: is_dir,
            size: if is_dir { 0 } else { md.len() },
            mtime: md.mtime(),
            mode: md.mode(),
        });
    }
    out
}

fn fs_entry_json(e: &FsEntry) -> String {
    let perm = format!("{:03o}", e.mode & 0o777);
    format!(
        "{{\"name\":{},\"path\":{},\"dir\":{},\"size\":{},\"mtime\":{},\"kind\":{},\"perm\":{}}}",
        jstr(&e.name), jstr(&e.path.to_string_lossy()), e.dir, e.size, e.mtime,
        jstr(e.kind), jstr(&perm)
    )
}

fn fs_roots_json(cfg: &Config) -> String {
    let items: Vec<String> = fs_roots(cfg).iter().map(|p| jstr(&p.to_string_lossy())).collect();
    format!("{{\"ok\":true,\"roots\":[{}]}}", items.join(","))
}

fn fs_list_json(p: &Path, sort: &str, order: &str, folders: &str, filter: &str, hide_dot: bool) -> String {
    let mut entries = fs_read_entries(p, hide_dot);
    if !filter.is_empty() {
        let f = filter.to_lowercase();
        entries.retain(|e| e.name.to_lowercase().contains(&f));
    }
    match sort {
        "size" => entries.sort_by(|a, b| a.size.cmp(&b.size).then_with(|| fs_nat_cmp(&a.name, &b.name))),
        "mtime" => entries.sort_by(|a, b| a.mtime.cmp(&b.mtime).then_with(|| fs_nat_cmp(&a.name, &b.name))),
        "type" => entries.sort_by(|a, b| a.kind.cmp(b.kind).then_with(|| fs_nat_cmp(&a.name, &b.name))),
        _ => entries.sort_by(|a, b| fs_nat_cmp(&a.name, &b.name)),
    }
    if order == "desc" { entries.reverse(); }
    if folders == "top" {
        let mut d = Vec::new(); let mut f = Vec::new();
        for e in entries { if e.dir { d.push(e); } else { f.push(e); } }
        d.extend(f); entries = d;
    } else if folders == "bottom" {
        let mut d = Vec::new(); let mut f = Vec::new();
        for e in entries { if e.dir { d.push(e); } else { f.push(e); } }
        f.extend(d); entries = f;
    }
    let mut ndirs = 0usize; let mut nfiles = 0usize; let mut total: u64 = 0;
    let items: Vec<String> = entries.iter().map(|e| {
        if e.dir { ndirs += 1; } else { nfiles += 1; total = total.saturating_add(e.size); }
        fs_entry_json(e)
    }).collect();
    let parent = p.parent().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
    format!(
        "{{\"ok\":true,\"path\":{},\"parent\":{},\"entries\":[{}],\"dirs\":{},\"files\":{},\"totalSize\":{},\"totalSizeText\":{}}}",
        jstr(&p.to_string_lossy()), jstr(&parent), items.join(","),
        ndirs, nfiles, total, jstr(&fs_human_size(total))
    )
}

fn fs_tree_json(p: &Path) -> String {
    let mut entries = fs_read_entries(p, true);
    entries.retain(|e| e.dir);
    entries.sort_by(|a, b| fs_nat_cmp(&a.name, &b.name));
    let items: Vec<String> = entries.iter().map(|e| {
        format!("{{\"name\":{},\"path\":{}}}", jstr(&e.name), jstr(&e.path.to_string_lossy()))
    }).collect();
    format!("{{\"ok\":true,\"path\":{},\"dirs\":[{}]}}", jstr(&p.to_string_lossy()), items.join(","))
}

fn fs_search_json(p: &Path, q: &str, limit: usize) -> String {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(p.to_path_buf(), 0)];
    let start = Instant::now();
    let ql = q.to_lowercase();
    while let Some((cur, depth)) = stack.pop() {
        if out.len() >= limit || start.elapsed().as_secs() >= 3 { break; }
        for e in fs_read_entries(&cur, true) {
            if out.len() >= limit { break; }
            if !ql.is_empty() && !e.name.to_lowercase().contains(&ql) && !e.path.to_string_lossy().to_lowercase().contains(&ql) { continue; }
            out.push(fs_entry_json(&e));
            if e.dir && depth < 8 { stack.push((e.path, depth + 1)); }
        }
    }
    format!("{{\"ok\":true,\"root\":{},\"query\":{},\"results\":[{}],\"truncated\":{}}}",
        jstr(&p.to_string_lossy()), jstr(q), out.join(","), out.len() >= limit)
}

fn fs_preview_json(p: &Path, max: usize) -> String {
    let md = match fs::metadata(p) { Ok(m) => m, Err(_) => return j_err("无法读取文件") };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    if fs_kind(&name, false) != "text" { return j_err("仅支持文本文件预览"); }
    let limit = max.min(512 * 1024);
    let mut f = match fs::File::open(p) { Ok(f) => f, Err(_) => return j_err("无法打开文件") };
    let mut buf = vec![0u8; limit.min(md.len() as usize)];
    let n = f.read(&mut buf).unwrap_or(0);
    buf.truncate(n);
    if buf.contains(&0u8) { return j_err("二进制文件不支持文本预览"); }
    let mut end = buf.len();
    while end > 0 && std::str::from_utf8(&buf[..end]).is_err() { end -= 1; }
    let text = String::from_utf8_lossy(&buf[..end]).into_owned();
    format!("{{\"ok\":true,\"text\":{},\"size\":{},\"truncated\":{}}}",
        jstr(&text), md.len(), md.len() > end as u64)
}

const FS_MAX_EDIT_BYTES: u64 = 2 * 1024 * 1024;

fn fs_editable(name: &str) -> bool {
    fs_kind(name, false) == "text"
}

fn fs_norm_abs(input: &str) -> Result<PathBuf, String> {
    if input.is_empty() { return Err("缺少路径参数".to_string()); }
    let mut norm = PathBuf::new();
    for c in Path::new(input).components() {
        match c {
            Component::RootDir => norm.push("/"),
            Component::CurDir => {}
            Component::ParentDir => { norm.pop(); }
            Component::Normal(s) => norm.push(s),
            _ => {}
        }
    }
    if !norm.is_absolute() { return Err("路径必须为绝对路径".to_string()); }
    Ok(norm)
}

fn fs_resolve_existing(input: &str, cfg: &Config) -> Result<PathBuf, String> {
    let norm = fs_norm_abs(input)?;
    let meta = fs::symlink_metadata(&norm).map_err(|_| "路径不存在或不可访问".to_string())?;
    if meta.file_type().is_symlink() { return Err("不允许操作符号链接".to_string()); }
    let canon = fs::canonicalize(&norm).map_err(|_| "路径不存在或不可访问".to_string())?;
    let roots = fs_allowed_roots(cfg);
    if roots.is_empty() || !roots.iter().any(|r| canon.starts_with(r)) {
        return Err("路径不在允许访问范围内".to_string());
    }
    Ok(canon)
}

fn fs_resolve_new(dir_s: &str, name: &str, cfg: &Config) -> Result<PathBuf, String> {
    let dir = fs_resolve(dir_s, cfg)?;
    if !dir.is_dir() { return Err("目标目录不存在".to_string()); }
    if name.is_empty() || name == "." || name == ".."
        || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return Err("文件名不合法".to_string());
    }
    if name.starts_with('.') { return Err("不允许创建隐藏文件".to_string()); }
    if !fs_editable(name) { return Err("仅支持新建文本文件（txt/md/json/conf 等）".to_string()); }
    let target = dir.join(name);
    if fs::symlink_metadata(&target).is_ok() { return Err("文件已存在".to_string()); }
    Ok(target)
}

fn fs_edit_json(input: &str, cfg: &Config) -> String {
    let p = match fs_resolve_existing(input, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let md = match fs::metadata(&p) { Ok(m) => m, Err(_) => return j_err("无法读取文件") };
    if !md.is_file() { return j_err("只能编辑文件"); }
    if !fs_editable(&name) { return j_err("仅支持编辑文本文件"); }
    if md.len() > FS_MAX_EDIT_BYTES { return j_err("文件超过 2MB，无法在线编辑"); }
    let mut f = match fs::File::open(&p) { Ok(f) => f, Err(_) => return j_err("无法打开文件") };
    let mut buf = Vec::with_capacity(md.len() as usize);
    if f.read_to_end(&mut buf).is_err() { return j_err("读取文件失败"); }
    if buf.contains(&0u8) { return j_err("二进制文件不支持文本编辑"); }
    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(_) => return j_err("文件不是有效的 UTF-8 文本，无法安全编辑"),
    };
    format!("{{\"ok\":true,\"path\":{},\"text\":{},\"size\":{}}}",
        jstr(&p.to_string_lossy()), jstr(&text), md.len())
}

fn fs_atomic_write(p: &Path, text: &str, perm: Option<std::fs::Permissions>) -> Result<(), String> {
    let dir = p.parent().ok_or_else(|| "无效路径".to_string())?;
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = dir.join(format!(".~{}.tmp_{}", name, std::process::id()));
    let res = (|| -> Result<(), String> {
        {
            let mut f = fs::OpenOptions::new()
                .write(true).create(true).truncate(true)
                .open(&tmp).map_err(|e| format!("无法写入临时文件：{}", e))?;
            f.write_all(text.as_bytes()).map_err(|e| format!("写入失败：{}", e))?;
            f.sync_all().map_err(|e| format!("刷盘失败：{}", e))?;
            if let Some(pm) = perm { let _ = f.set_permissions(pm); }
        }
        fs::rename(&tmp, p).map_err(|e| format!("替换文件失败：{}", e))
    })();
    if res.is_err() { let _ = fs::remove_file(&tmp); }
    res
}

fn fs_save_text(input: &str, text: &str, cfg: &Config) -> String {
    let p = match fs_resolve_existing(input, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let md = match fs::metadata(&p) { Ok(m) => m, Err(_) => return j_err("无法读取文件") };
    if !md.is_file() { return j_err("只能编辑文件"); }
    if !fs_editable(&name) { return j_err("仅支持编辑文本文件"); }
    if md.len() > FS_MAX_EDIT_BYTES || text.len() as u64 > FS_MAX_EDIT_BYTES {
        return j_err("文件大小超过 2MB 限制");
    }
    let dir = match p.parent() { Some(d) => d, None => return j_err("无效路径") };
    let bak = dir.join(format!(".~{}.bak", name));
    if fs::copy(&p, &bak).is_err() { return j_err("创建备份失败，已中止保存"); }
    if let Err(e) = fs_atomic_write(&p, text, Some(md.permissions())) {
        let _ = fs::remove_file(&bak);
        return j_err(&e);
    }
    format!("{{\"ok\":true,\"path\":{},\"size\":{},\"backup\":{}}}",
        jstr(&p.to_string_lossy()), text.len(), jstr(&bak.to_string_lossy()))
}

fn fs_create_text(dir_s: &str, name: &str, text: &str, cfg: &Config) -> String {
    let p = match fs_resolve_new(dir_s, name, cfg) {
        Ok(p) => p,
        Err(e) => return j_err(&e),
    };
    if text.len() as u64 > FS_MAX_EDIT_BYTES { return j_err("内容超过 2MB 限制"); }
    if fs::symlink_metadata(&p).is_ok() { return j_err("文件已存在"); }
    if let Err(e) = fs_atomic_write(&p, text, None) { return j_err(&e); }
    format!("{{\"ok\":true,\"path\":{},\"size\":{}}}", jstr(&p.to_string_lossy()), text.len())
}

fn fs_stream_header(stream: &mut TcpStream, status: &str, ctype: &str, len: u64, extra: &str) {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n{}\r\n",
        status, ctype, len, extra
    );
    let _ = stream.write_all(head.as_bytes());
}

fn fs_raw(stream: &mut TcpStream, p: &Path, query: &str, headers: &HashMap<String, String>) {
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let mut f = match fs::File::open(p) { Ok(f) => f, Err(_) => return };
    let size = match f.metadata() { Ok(m) => m.len(), Err(_) => return };
    let mut start = 0u64;
    let mut end = size.saturating_sub(1);
    let mut status = "200 OK";
    if let Some(rv) = headers.get("range") {
        if let Some(rest) = rv.strip_prefix("bytes=") {
            let spans: Vec<&str> = rest.split(',').collect();
            if let Some(first) = spans.first() {
                let parts: Vec<&str> = first.split('-').collect();
                if let Ok(s) = parts[0].trim().parse::<u64>() {
                    start = s.min(size.saturating_sub(1));
                    if parts.len() > 1 && !parts[1].trim().is_empty() {
                        if let Ok(e) = parts[1].trim().parse::<u64>() { end = e.min(size.saturating_sub(1)); }
                    }
                    if size > 0 && start <= end { status = "206 Partial Content"; }
                    else { start = 0; end = size.saturating_sub(1); }
                }
            }
        }
    }
    let len = if size == 0 { 0 } else { end - start + 1 };
    let mut extra = String::new();
    if status.starts_with("206") {
        extra.push_str(&format!("Content-Range: bytes {}-{}/{}\r\n", start, end, size));
    }
    if fs_query_get(query, "download") == "1" {
        extra.push_str(&format!("Content-Disposition: attachment; filename*=UTF-8''{}\r\n", url_encode_uri(&name)));
    }
    fs_stream_header(stream, status, fs_content_type(&name), len, &extra);
    if len == 0 { return; }
    if f.seek(SeekFrom::Start(start)).is_err() { return; }
    let mut rem = len;
    let mut buf = [0u8; 65536];
    while rem > 0 {
        let take = rem.min(buf.len() as u64) as usize;
        match f.read(&mut buf[..take]) {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() { break; }
                rem -= n as u64;
            }
            Err(_) => break,
        }
    }
}

const fn fs_crc32_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB88320 } else { c >> 1 };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static FS_CRC_TABLE: [u32; 256] = fs_crc32_table();

fn fs_crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc;
    for &b in data { c = FS_CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8); }
    c
}

fn fs_dos_datetime(ts: i64) -> (u16, u16) {
    let epoch_1980 = 315532800i64;
    let days = ((ts.max(epoch_1980) - epoch_1980) / 86400) as u64;
    let rem_day = ((ts.max(epoch_1980) - epoch_1980) % 86400) as u64;
    let hours = rem_day / 3600;
    let mins = (rem_day / 60) % 60;
    let secs = rem_day % 60;
    let mut y = 1980u16;
    let mut rem = days;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let diy = if leap { 366u64 } else { 365u64 };
        if rem >= diy { rem -= diy; y += 1; } else { break; }
    }
    let mut m = 1u16;
    for md in [31u64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        let dim = if m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) { 29 } else { md };
        if rem >= dim { rem -= dim; m += 1; } else { break; }
    }
    let day = (rem + 1) as u16;
    let time = ((hours << 11) | (mins << 5) | (secs / 2)) as u16;
    let date = (((y - 1980) << 9) | (m << 5) | day) as u16;
    (time, date)
}

fn le16(v: u16) -> [u8; 2] { [v as u8, (v >> 8) as u8] }
fn le32(v: u32) -> [u8; 4] { [v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8] }

struct ZipItem {
    name: String,
    path: PathBuf,
    is_dir: bool,
    size: u64,
    crc: u32,
    mtime: i64,
}

fn fs_collect_zip(p: &Path, arc: &str, out: &mut Vec<ZipItem>, count: &mut usize, total: &mut u64) -> Result<(), String> {
    if *count > FS_MAX_ZIP_FILES { return Err("打包文件数超过上限 (500)".to_string()); }
    let md = fs::metadata(p).map_err(|_| "无法读取文件或目录".to_string())?;
    if md.is_dir() {
        out.push(ZipItem { name: format!("{}/", arc), path: p.to_path_buf(), is_dir: true, size: 0, crc: 0, mtime: md.mtime() });
        let rd = fs::read_dir(p).map_err(|_| "无法读取目录".to_string())?;
        let mut kids: Vec<_> = rd.flatten().collect();
        kids.sort_by_key(|e| e.file_name());
        for e in kids {
            let nm = e.file_name().to_string_lossy().to_string();
            if nm.starts_with('.') { continue; }
            if e.file_type().map(|t| t.is_symlink()).unwrap_or(true) { continue; }
            let sub = format!("{}/{}", arc, nm);
            fs_collect_zip(&e.path(), &sub, out, count, total)?;
        }
    } else {
        let sz = md.len();
        *total = total.saturating_add(sz);
        if *total > FS_MAX_ZIP_BYTES { return Err("打包总大小超过上限 (2GB)".to_string()); }
        let mut f = fs::File::open(p).map_err(|_| "无法打开文件".to_string())?;
        let mut buf = [0u8; 65536];
        let mut crc = 0xFFFFFFFFu32;
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => crc = fs_crc32_update(crc, &buf[..n]),
                Err(_) => break,
            }
        }
        out.push(ZipItem { name: arc.to_string(), path: p.to_path_buf(), is_dir: false, size: sz, crc: crc ^ 0xFFFFFFFF, mtime: md.mtime() });
        *count += 1;
    }
    Ok(())
}

fn fs_send_zip(stream: &mut TcpStream, cfg: &Config, dir: &Path, items: &[String]) -> Result<(), String> {
    let mut collected: Vec<ZipItem> = Vec::new();
    let mut count = 0usize;
    let mut total = 0u64;
    if items.is_empty() {
        let rd = fs::read_dir(dir).map_err(|_| "无法读取目录".to_string())?;
        let mut kids: Vec<_> = rd.flatten().collect();
        kids.sort_by_key(|e| e.file_name());
        for e in kids {
            let nm = e.file_name().to_string_lossy().to_string();
            if nm.starts_with('.') { continue; }
            if e.file_type().map(|t| t.is_symlink()).unwrap_or(true) { continue; }
            fs_collect_zip(&e.path(), &nm, &mut collected, &mut count, &mut total)?;
        }
    } else {
        for nm in items {
            let clean = nm.trim_matches('/');
            if clean.is_empty() || clean.contains("..") { continue; }
            let p = fs_resolve(&format!("{}/{}", dir.display(), clean), cfg)?;
            if !p.starts_with(dir) { return Err("路径越界".to_string()); }
            fs_collect_zip(&p, clean, &mut collected, &mut count, &mut total)?;
        }
    }
    let mut body_len = 0u64;
    for it in &collected { body_len += 30 + it.name.len() as u64 + if it.is_dir { 0 } else { it.size }; }
    let cd_len: u64 = collected.iter().map(|it| 46 + it.name.len() as u64).sum();
    let total_len = body_len + cd_len + 22;
    let zname = dir.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "download".to_string());
    let disp = format!("Content-Disposition: attachment; filename*=UTF-8''{}.zip\r\n", url_encode_uri(&zname));
    fs_stream_header(stream, "200 OK", "application/zip", total_len, &disp);

    let mut cd: Vec<u8> = Vec::with_capacity(cd_len as usize);
    let mut offset = 0u64;
    let mut buf = [0u8; 65536];
    for it in &collected {
        let nb = it.name.as_bytes();
        let (t, d) = fs_dos_datetime(it.mtime);
        let sz32 = it.size.min(u32::MAX as u64) as u32;
        let local_off = offset;
        let mut lh = Vec::with_capacity(30 + nb.len());
        lh.extend_from_slice(&le32(0x04034b50));
        lh.extend_from_slice(&le16(20));
        lh.extend_from_slice(&le16(0x0800));
        lh.extend_from_slice(&le16(0));
        lh.extend_from_slice(&le16(t));
        lh.extend_from_slice(&le16(d));
        lh.extend_from_slice(&le32(it.crc));
        lh.extend_from_slice(&le32(sz32));
        lh.extend_from_slice(&le32(sz32));
        lh.extend_from_slice(&le16(nb.len() as u16));
        lh.extend_from_slice(&le16(0));
        lh.extend_from_slice(nb);
        if stream.write_all(&lh).is_err() { return Ok(()); }
        offset += lh.len() as u64;
        if !it.is_dir && it.size > 0 {
            let mut f = match fs::File::open(&it.path) { Ok(f) => f, Err(_) => return Ok(()) };
            let mut rem = it.size;
            while rem > 0 {
                let take = rem.min(buf.len() as u64) as usize;
                match f.read(&mut buf[..take]) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).is_err() { return Ok(()); }
                        rem -= n as u64;
                    }
                    Err(_) => return Ok(()),
                }
            }
            offset += it.size;
        }
        cd.extend_from_slice(&le32(0x02014b50));
        cd.extend_from_slice(&le16(20));
        cd.extend_from_slice(&le16(20));
        cd.extend_from_slice(&le16(0x0800));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(t));
        cd.extend_from_slice(&le16(d));
        cd.extend_from_slice(&le32(it.crc));
        cd.extend_from_slice(&le32(sz32));
        cd.extend_from_slice(&le32(sz32));
        cd.extend_from_slice(&le16(nb.len() as u16));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le16(0));
        cd.extend_from_slice(&le32(if it.is_dir { 0x10 } else { 0x20 }));
        cd.extend_from_slice(&le32(local_off as u32));
        cd.extend_from_slice(nb);
    }
    if stream.write_all(&cd).is_err() { return Ok(()); }
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&le32(0x06054b50));
    eocd.extend_from_slice(&le16(0));
    eocd.extend_from_slice(&le16(0));
    eocd.extend_from_slice(&le16(collected.len() as u16));
    eocd.extend_from_slice(&le16(collected.len() as u16));
    eocd.extend_from_slice(&le32(cd.len() as u32));
    eocd.extend_from_slice(&le32(body_len as u32));
    eocd.extend_from_slice(&le16(0));
    let _ = stream.write_all(&eocd);
    Ok(())
}

fn handle_fs_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    cfg: &Config,
    headers: &HashMap<String, String>,
) {
    match (method, path) {
        ("GET", "/api/fs/roots") => {
            api_json(stream, "200 OK", &fs_roots_json(cfg));
        }
        ("GET", "/api/fs/list") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => {
                    let sort = fs_query_get(query, "sort");
                    let order = fs_query_get(query, "dir");
                    let folders = fs_query_get(query, "folders");
                    let filter = fs_query_get(query, "filter");
                    let hide_dot = fs_query_get(query, "dot") != "1";
                    api_json(stream, "200 OK", &fs_list_json(&p, &sort, &order, &folders, &filter, hide_dot));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/tree") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => api_json(stream, "200 OK", &fs_tree_json(&p)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/search") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => {
                    let q = fs_query_get(query, "q");
                    let lim = fs_query_get(query, "limit").parse::<usize>().unwrap_or(200).min(500);
                    api_json(stream, "200 OK", &fs_search_json(&p, &q, lim));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/preview") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => {
                    let max = fs_query_get(query, "max").parse::<usize>().unwrap_or(262144);
                    api_json(stream, "200 OK", &fs_preview_json(&p, max));
                }
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/raw") => {
            match fs_resolve(&fs_query_get(query, "path"), cfg) {
                Ok(p) => fs_raw(stream, &p, query, headers),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/fs/edit") => {
            api_json(stream, "200 OK", &fs_edit_json(&fs_query_get(query, "path"), cfg));
        }
        ("POST", "/api/fs/save") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
            let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");
            api_json(stream, "200 OK", &fs_save_text(p, text, cfg));
        }
        ("POST", "/api/fs/new") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let dir = v.get("dir").and_then(|x| x.as_str()).unwrap_or("");
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
            let text = v.get("text").and_then(|x| x.as_str()).unwrap_or("");
            api_json(stream, "200 OK", &fs_create_text(dir, name, text, cfg));
        }
        ("POST", "/api/fs/zip") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("invalid json")); return; }
            };
            let dir_s = v.get("dir").and_then(|x| x.as_str()).unwrap_or("");
            let dir = match fs_resolve(dir_s, cfg) {
                Ok(p) => p,
                Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
            };
            if !dir.is_dir() { api_json(stream, "400 Bad Request", &j_err("不是目录")); return; }
            let items: Vec<String> = v.get("items").and_then(|x| x.as_arr())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            if let Err(e) = fs_send_zip(stream, cfg, &dir, &items) {
                api_json(stream, "400 Bad Request", &j_err(&e));
            }
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

// ---------------- System Monitor ----------------
fn read_trim(path: &str) -> String {
    fs::read(path)
        .map(|b| {
            let s = String::from_utf8_lossy(&b);
            s.trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
        })
        .unwrap_or_default()
}

fn jstr(s: &str) -> String {
    format!("\"{}\"", json_esc(s))
}

fn num2(v: f64) -> String {
    format!("{:.1}", v)
}

// returns Vec of (idle, total) jiffies; index 0 is aggregate, 1.. are individual cores
fn read_cpu_jiffies() -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let txt = fs::read_to_string("/proc/stat").unwrap_or_default();
    for line in txt.lines() {
        if !line.starts_with("cpu") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts[0] == "cpu" || parts[0][3..].chars().all(|c| c.is_ascii_digit()) {
            if parts.len() < 5 {
                continue;
            }
            let vals: Vec<u64> = parts[1..].iter().filter_map(|v| v.parse::<u64>().ok()).collect();
            let total: u64 = vals.iter().sum();
            let idle = vals.get(3).copied().unwrap_or(0) + vals.get(4).copied().unwrap_or(0);
            if parts[0] == "cpu" {
                if out.is_empty() {
                    out.push((idle, total));
                } else {
                    out.insert(0, (idle, total));
                }
            } else {
                out.push((idle, total));
            }
        }
    }
    if out.is_empty() {
        out.push((0, 0));
    }
    out
}

struct RawProc {
    pid: i32,
    comm: String,
    state: String,
    jiffies: u64,
    rss_pages: u64,
    threads: u64,
    cmdline: String,
}

fn snapshot_procs() -> Vec<RawProc> {
    let mut list = Vec::new();
    let rd = match fs::read_dir("/proc") {
        Ok(r) => r,
        Err(_) => return list,
    };
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid: i32 = match fname.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let stat = match fs::read_to_string(format!("/proc/{}/stat", pid)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let lp = match stat.rfind(')') {
            Some(p) => p,
            None => continue,
        };
        let rp = match stat.find('(') {
            Some(p) => p,
            None => continue,
        };
        if lp <= rp {
            continue;
        }
        let comm = stat[rp + 1..lp].to_string();
        let rest: Vec<&str> = stat[lp + 1..].split_whitespace().collect();
        if rest.len() < 22 {
            continue;
        }
        let state = rest[0].to_string();
        let utime: u64 = rest[11].parse().unwrap_or(0);
        let stime: u64 = rest[12].parse().unwrap_or(0);
        let threads: u64 = rest[17].parse().unwrap_or(0);
        let rss_pages: u64 = rest[21].parse::<i64>().unwrap_or(0).max(0) as u64;
        // cmdline is read lazily only for the processes actually displayed
        list.push(RawProc { pid, comm, state, jiffies: utime + stime, rss_pages, threads, cmdline: String::new() });
    }
    list
}

fn handle_sys_api(stream: &mut TcpStream, method: &str, path: &str, _query: &str) {
    match (method, path) {
        ("GET", "/api/sys/overview") => api_json(stream, "200 OK", &sys_overview_json()),
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

// Short TTL response cache: multiple/tab-refresh requests within 2s reuse the last snapshot.
static SYS_CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);
// Previous full sample for period-averaged per-process CPU (avoids self-observation spikes).
static LAST_SYS_SAMPLE: Mutex<Option<(Instant, u64, HashMap<i32, u64>)>> = Mutex::new(None);

fn sys_overview_json() -> String {
    if let Ok(g) = SYS_CACHE.lock() {
        if let Some((ts, ref body)) = *g {
            if ts.elapsed().as_millis() < 2000 {
                return body.clone();
            }
        }
    }
    let body = sys_overview_json_uncached();
    if let Ok(mut g) = SYS_CACHE.lock() {
        *g = Some((Instant::now(), body.clone()));
    }
    body
}

fn sys_overview_json_uncached() -> String {
    let page_size: f64 = 4096.0;

    // --- sample t1 ---
    let cpu1 = read_cpu_jiffies();
    let p1 = snapshot_procs();
    let mut p1_map: HashMap<i32, u64> = HashMap::new();
    for p in &p1 {
        p1_map.insert(p.pid, p.jiffies);
    }
    thread::sleep(Duration::from_millis(150));
    // --- sample t2 ---
    let cpu2 = read_cpu_jiffies();
    let p2 = snapshot_procs();
    let mem2 = read_meminfo();

    // CPU overall and cores
    let (idle1, tot1) = cpu1.get(0).copied().unwrap_or((0, 0));
    let (idle2, tot2) = cpu2.get(0).copied().unwrap_or((0, 0));
    let dtot = tot2.saturating_sub(tot1);
    let didle = idle2.saturating_sub(idle1);
    let cpu_pct = if dtot > 0 { (100.0 * (dtot - didle.min(dtot)) as f64 / dtot as f64).max(0.0).min(100.0) } else { 0.0 };
    let ncores = cpu2.len().saturating_sub(1).max(1);
    let mut cores_pct = String::from("[");
    for i in 1..cpu2.len() {
        let (ci1, ct1) = cpu1.get(i).copied().unwrap_or((0, 0));
        let (ci2, ct2) = cpu2[i];
        let dt = ct2.saturating_sub(ct1);
        let di = ci2.saturating_sub(ci1);
        let cp = if dt > 0 { (100.0 * (dt - di.min(dt)) as f64 / dt as f64).max(0.0).min(100.0) } else { 0.0 };
        if i > 1 { cores_pct.push(','); }
        cores_pct.push_str(&num2(cp));
    }
    cores_pct.push(']');

    // Load avg
    let loadavg = read_trim("/proc/loadavg");
    let lparts: Vec<&str> = loadavg.split_whitespace().collect();
    let load1: f64 = lparts.get(0).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load5: f64 = lparts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load15: f64 = lparts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);

    // Frequencies
    let mut freqs = Vec::new();
    let mut max_freq = 0.0f64;
    for c in 0..ncores {
        let base = format!("/sys/devices/system/cpu/cpu{}/cpufreq", c);
        for fname in &["scaling_cur_freq", "cpuinfo_cur_freq"] {
            let v = read_trim(&format!("{}/{}", base, fname));
            if let Ok(khz) = v.parse::<f64>() {
                if khz > 0.0 { freqs.push(khz / 1000.0); break; }
            }
        }
        for mname in &["scaling_max_freq", "cpuinfo_max_freq"] {
            if let Ok(khz) = read_trim(&format!("{}/{}", base, mname)).parse::<f64>() {
                if khz > max_freq { max_freq = khz / 1000.0; }
            }
        }
    }
    let avg_freq = if !freqs.is_empty() { freqs.iter().sum::<f64>() / freqs.len() as f64 } else { 0.0 };

    // Temperatures
    let mut temps_json = String::from("[");
    let mut max_temp = 0.0f64;
    let mut tcount = 0;
    for z in 0..16 {
        let zdir = format!("/sys/class/thermal/thermal_zone{}", z);
        let tpath = format!("{}/temp", zdir);
        if fs::metadata(&tpath).is_err() { continue; }
        if let Ok(mut tv) = read_trim(&tpath).parse::<f64>() {
            if tv > 1000.0 { tv /= 1000.0; }
            if tv > 0.0 && tv < 150.0 {
                let name = {
                    let t = read_trim(&format!("{}/type", zdir));
                    if t.is_empty() { format!("zone{}", z) } else { t }
                };
                if tv > max_temp { max_temp = tv; }
                if tcount > 0 { temps_json.push(','); }
                temps_json.push_str(&format!("{{\"name\":{},\"tempC\":{}}}", jstr(&name), num2(tv)));
                tcount += 1;
            }
        }
    }
    temps_json.push(']');

    // Uptime
    let up_txt = read_trim("/proc/uptime");
    let uptime_sec: f64 = up_txt.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let now = now_ts();

    // Memory
    let mt = mem2.get("MemTotal").copied().unwrap_or(0.0) / 1024.0;
    let mf = mem2.get("MemFree").copied().unwrap_or(0.0) / 1024.0;
    let ma = mem2.get("MemAvailable").copied().unwrap_or(mf) / 1024.0;
    let mc = (mem2.get("Cached").copied().unwrap_or(0.0) + mem2.get("Buffers").copied().unwrap_or(0.0)) / 1024.0;
    let mu = (mt - ma).max(0.0);
    let mp = if mt > 0.0 { 100.0 * mu / mt } else { 0.0 };
    let st = mem2.get("SwapTotal").copied().unwrap_or(0.0) / 1024.0;
    let sf = mem2.get("SwapFree").copied().unwrap_or(0.0) / 1024.0;
    let su = (st - sf).max(0.0);
    let sp = if st > 0.0 { 100.0 * su / st } else { 0.0 };

    // Model / cpu info / os
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut cpu_model = String::new();
    let mut hw_model = String::new();
    let mut cores_cpuinfo = 0;
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k == "model name" || k == "Processor" {
                if cpu_model.is_empty() && !v.contains("ARMv") && k == "model name" { cpu_model = v.to_string(); }
                if cpu_model.is_empty() { cpu_model = v.to_string(); }
            }
            if (k == "Hardware" || k == "Model") && hw_model.is_empty() { hw_model = v.to_string(); }
        }
        if line.starts_with("processor") { cores_cpuinfo += 1; }
    }
    let mut model = read_trim("/sys/firmware/devicetree/base/model");
    if model.is_empty() { model = hw_model; }
    if model.is_empty() { model = read_trim("/sys/devices/virtual/dmi/id/product_name"); }
    if model.is_empty() { model = "ARM 开发板 / NAS".to_string(); }
    if cpu_model.is_empty() { cpu_model = "ARM CPU".to_string(); }

    let mut os_name = String::new();
    for line in fs::read_to_string("/etc/os-release").unwrap_or_default().lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            os_name = v.trim_matches('"').to_string();
        }
    }
    let hostname = {
        let h = read_trim("/proc/sys/kernel/hostname");
        if h.is_empty() { read_trim("/etc/hostname") } else { h }
    };
    let kernel = {
        let k = read_trim("/proc/sys/kernel/osrelease");
        if k.is_empty() { cached_cmd(60000, "uname", &["-r"]) } else { k }
    };
    let arch = match std::env::consts::ARCH {
        "arm" => "armv7l".to_string(),
        other => other.to_string(),
    };
    let ncores_actual = if cores_cpuinfo > 0 { cores_cpuinfo } else { ncores };

    // Storage (df)
    let mut disks_json = String::from("[");
    let mut dcount = 0;
    let mut df_out = cached_cmd(8000, "df", &["-hPT"]);
    if df_out.is_empty() { df_out = cached_cmd(8000, "df", &["-hP"]); }
    let mut seen_mounts: HashSet<String> = HashSet::new();
    for (idx, line) in df_out.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() { continue; }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 { continue; }
        let (fsdev, fstype, size, used, avail, pct_str, mnt_idx) = if parts.len() >= 7 {
            (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], 6)
        } else {
            (parts[0], "ext?", parts[1], parts[2], parts[3], parts[4], 5)
        };
        let mnt = parts[mnt_idx..].join(" ");
        let pseudo = ["tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "securityfs", "debugfs", "pstore", "configfs", "fusectl", "mqueue", "hugetlbfs", "tracefs", "autofs", "binfmt_misc", "bpf", "efivarfs", "nsfs", "devpts", "ramfs", "squashfs"];
        if pseudo.contains(&fstype) { continue; }
        if mnt.starts_with("/sys") || mnt.starts_with("/proc") || mnt.starts_with("/dev") || mnt.starts_with("/run") || mnt.contains("/docker/") || mnt.contains("/containers/") { continue; }
        if fstype == "overlay" && mnt != "/" { continue; }
        if !seen_mounts.insert(mnt.clone()) { continue; }
        let pct: f64 = pct_str.trim_end_matches('%').parse().unwrap_or(0.0);
        if dcount > 0 { disks_json.push(','); }
        disks_json.push_str(&format!(
            "{{\"fs\":{},\"type\":{},\"size\":{},\"used\":{},\"avail\":{},\"percent\":{},\"mount\":{}}}",
            jstr(fsdev), jstr(fstype), jstr(size), jstr(used), jstr(avail), num2(pct), jstr(&mnt)
        ));
        dcount += 1;
    }
    disks_json.push(']');

    let lsblk = cached_cmd(15000, "lsblk", &["-o", "NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT"]);

    // Network interfaces
    let ip_out = cached_cmd(8000, "ip", &["-4", "-o", "addr"]);
    let mut nets_json = String::from("[");
    let mut ncount = 0;
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        let mut ifaces: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        ifaces.sort();
        for iface in ifaces {
            if iface == "lo" || iface.starts_with("br-") || iface.starts_with("veth") || iface.starts_with("docker") { continue; }
            let mut ips = Vec::new();
            for line in ip_out.lines() {
                if line.contains(&format!(" {} ", iface)) || line.contains(&format!(" {}@", iface)) {
                    let toks: Vec<&str> = line.split_whitespace().collect();
                    for w in 0..toks.len().saturating_sub(1) {
                        if toks[w] == "inet" { ips.push(toks[w + 1].to_string()); }
                    }
                }
            }
            let speed: i64 = read_trim(&format!("/sys/class/net/{}/speed", iface)).parse().unwrap_or(0);
            let speed = if speed < 0 { 0 } else { speed };
            let mac = read_trim(&format!("/sys/class/net/{}/address", iface));
            let up = read_trim(&format!("/sys/class/net/{}/operstate", iface)) == "up";
            if ncount > 0 { nets_json.push(','); }
            nets_json.push_str(&format!(
                "{{\"iface\":{},\"ips\":[{}],\"speed\":{},\"mac\":{},\"up\":{}}}",
                jstr(&iface),
                ips.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","),
                speed,
                jstr(&mac),
                up
            ));
            ncount += 1;
        }
    }
    nets_json.push(']');

    // Processes with CPU% (averaged over the full interval between snapshots) & MEM
    let total_mem_kb = mem2.get("MemTotal").copied().unwrap_or(1.0).max(1.0);
    let now_inst = Instant::now();
    let (long_dtot, long_prev) = {
        if let Ok(g) = LAST_SYS_SAMPLE.lock() {
            match *g {
                Some((ts, ptot, ref pmap)) if now_inst.duration_since(ts).as_millis() >= 1000 => {
                    (tot2.saturating_sub(ptot), Some(pmap.clone()))
                }
                _ => (0, None),
            }
        } else { (0, None) }
    };
    let mut p2_map: HashMap<i32, u64> = HashMap::new();
    for p in &p2 { p2_map.insert(p.pid, p.jiffies); }
    if long_prev.is_some() {
        if let Ok(mut g) = LAST_SYS_SAMPLE.lock() {
            *g = Some((now_inst, tot2, p2_map.clone()));
        }
    } else if let Ok(mut g) = LAST_SYS_SAMPLE.lock() {
        if g.is_none() { *g = Some((now_inst, tot2, p2_map.clone())); }
    }
    let mut proc_items: Vec<(f64, f64, i32, &RawProc)> = Vec::new();
    for p in &p2 {
        if p.state == "Z" { continue; }
        let j1 = match &long_prev {
            Some(pmap) => pmap.get(&p.pid).copied().unwrap_or_else(|| p1_map.get(&p.pid).copied().unwrap_or(p.jiffies)),
            None => p.jiffies, // first sample has no baseline: show 0 instead of self-observation spike
        };
        let dj = p.jiffies.saturating_sub(j1);
        let denom = if long_dtot > 0 { long_dtot } else { dtot };
        let cpu_pct_p = if denom > 0 { 100.0 * dj as f64 * ncores as f64 / denom as f64 } else { 0.0 };
        let mem_mb = p.rss_pages as f64 * page_size / (1024.0 * 1024.0);
        proc_items.push((cpu_pct_p, mem_mb, p.pid, p));
    }
    // Take top 45 by CPU and top 45 by MEM, merge by pid
    let mut by_cpu: Vec<usize> = (0..proc_items.len()).collect();
    by_cpu.sort_by(|&a, &b| proc_items[b].0.partial_cmp(&proc_items[a].0).unwrap_or(std::cmp::Ordering::Equal));
    let mut by_mem: Vec<usize> = (0..proc_items.len()).collect();
    by_mem.sort_by(|&a, &b| proc_items[b].1.partial_cmp(&proc_items[a].1).unwrap_or(std::cmp::Ordering::Equal));
    let mut chosen: HashSet<i32> = HashSet::new();
    for &idx in by_cpu.iter().take(45) { chosen.insert(proc_items[idx].2); }
    for &idx in by_mem.iter().take(45) { chosen.insert(proc_items[idx].2); }
    let mut selected: Vec<(f64, f64, &RawProc)> = proc_items.iter()
        .filter(|x| chosen.contains(&x.2))
        .map(|x| (x.0, x.1, x.3))
        .collect();
    selected.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut procs_json = String::from("[");
    for (i, (cp, mm, p)) in selected.iter().enumerate() {
        if i > 0 { procs_json.push(','); }
        let mp = if total_mem_kb > 0.0 { 100.0 * (p.rss_pages as f64 * page_size / 1024.0) / total_mem_kb } else { 0.0 };
        let cmd_raw = fs::read(format!("/proc/{}/cmdline", p.pid)).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmd_raw).replace('\0', " ").trim().to_string();
        let mut cmd_disp = if cmdline.is_empty() { format!("[{}]", p.comm) } else { cmdline };
        if cmd_disp.chars().count() > 110 {
            cmd_disp = cmd_disp.chars().take(110).collect::<String>() + "...";
        }
        procs_json.push_str(&format!(
            "{{\"pid\":{},\"name\":{},\"state\":{},\"cpu\":{},\"memMB\":{},\"memPct\":{},\"threads\":{},\"cmd\":{}}}",
            p.pid, jstr(&p.comm), jstr(&p.state), num2(*cp), num2(*mm), num2(mp), p.threads, jstr(&cmd_disp)
        ));
    }
    procs_json.push(']');

    // Services (active or failed)
    let mut services_json = String::from("[");
    let s_out = cached_cmd(10000, "systemctl", &["list-units", "--type=service", "--all", "--no-legend", "--no-pager"]);
    let mut s_items: Vec<(bool, String, String, String, String)> = Vec::new();
    for line in s_out.lines() {
        let mut t = line.trim_start();
        while t.starts_with('●') || t.starts_with('○') || t.starts_with('*') || t.starts_with(' ') {
            t = t[1..].trim_start();
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].ends_with(".service") { continue; }
        let unit = parts[0];
        let active = parts[2];
        let sub = parts[3];
        let bytes = t.as_bytes();
        let mut pos = 0usize;
        let mut fields = 0;
        while pos < bytes.len() && fields < 4 {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() { pos += 1; }
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() { pos += 1; }
            fields += 1;
        }
        let desc = if pos < t.len() { t[pos..].trim() } else { "" };
        let show = (active == "active" && sub != "dead") || active == "failed" || sub == "running";
        if show {
            let priority = unit.starts_with("lan-watch") || unit.starts_with("frp") || unit.starts_with("wg-quick")
                || unit.starts_with("docker") || unit.starts_with("smbd") || unit.starts_with("verysync")
                || unit.starts_with("sshd") || unit.starts_with("ssh.");
            s_items.push((!priority, unit.to_string(), active.to_string(), sub.to_string(), desc.to_string()));
        }
    }
    s_items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut scount = 0;
    for (_, unit, active, sub, desc) in s_items.iter().take(60) {
        if scount > 0 { services_json.push(','); }
        services_json.push_str(&format!(
            "{{\"unit\":{},\"active\":{},\"sub\":{},\"desc\":{}}}",
            jstr(unit), jstr(active), jstr(sub), jstr(desc)
        ));
        scount += 1;
    }
    services_json.push(']');

    // Docker containers
    let mut docker_json = String::from("[");
    let d_out = cached_cmd(10000, "timeout", &["4", "docker", "ps", "--format", "{{.Names}}|{{.Status}}|{{.Image}}"]);
    let mut dcount2 = 0;
    for line in d_out.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 3 { continue; }
        if dcount2 > 0 { docker_json.push(','); }
        docker_json.push_str(&format!("{{\"name\":{},\"status\":{},\"image\":{}}}", jstr(parts[0]), jstr(parts[1]), jstr(parts[2])));
        dcount2 += 1;
    }
    docker_json.push(']');

    format!(
        "{{\"ok\":true,\"ts\":{},\"host\":{{\"hostname\":{},\"model\":{},\"os\":{},\"kernel\":{},\"arch\":{},\"cpuModel\":{},\"cpuCores\":{},\"freqMhz\":{},\"maxFreqMhz\":{},\"uptimeSec\":{},\"bootTime\":{}}},\"cpu\":{{\"percent\":{},\"cores\":{},\"load1\":{:.2},\"load5\":{:.2},\"load15\":{:.2},\"tempC\":{},\"temps\":{}}},\"mem\":{{\"totalMB\":{:.0},\"usedMB\":{:.0},\"availMB\":{:.0},\"percent\":{},\"cachedMB\":{:.0},\"swapTotalMB\":{:.0},\"swapUsedMB\":{:.0},\"swapPercent\":{}}},\"disks\":{},\"lsblk\":{},\"nets\":{},\"procs\":{},\"procTotal\":{},\"services\":{},\"docker\":{}}}",
        now,
        jstr(&hostname), jstr(&model), jstr(&os_name), jstr(&kernel), jstr(&arch), jstr(&cpu_model),
        ncores_actual, num2(avg_freq), num2(max_freq), format!("{:.0}", uptime_sec), now - uptime_sec as i64,
        num2(cpu_pct), cores_pct, load1, load5, load15, num2(max_temp), temps_json,
        mt, mu, ma, num2(mp), mc, st, su, num2(sp),
        disks_json, jstr(&lsblk), nets_json, procs_json, p2.len(), services_json, docker_json
    )
}

fn read_meminfo() -> HashMap<&'static str, f64> {
    let mut m = HashMap::new();
    let keys: [&'static str; 7] = ["MemTotal", "MemFree", "MemAvailable", "Cached", "Buffers", "SwapTotal", "SwapFree"];
    let txt = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in txt.lines() {
        if let Some((k, v)) = line.split_once(':') {
            for kk in keys.iter() {
                if k.trim() == *kk {
                    let kb = v.trim().split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                    m.insert(*kk, kb);
                }
            }
        }
    }
    m
}

const INDEX_HTML: &str = r###"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__PAGE_TITLE__</title>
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
.tabs{background:#fff;padding:0 24px;border-bottom:1px solid var(--line);display:flex;gap:8px}
.tabs .tab{background:transparent;color:var(--muted);border-bottom:3px solid transparent;border-radius:0;padding:12px 18px;font-size:14px;font-weight:600}
.tabs .tab.active{color:var(--blue);border-bottom-color:var(--blue)}
.fgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;margin-bottom:14px}
.fcard{background:#fff;border-radius:10px;padding:16px 18px;box-shadow:0 1px 3px rgba(0,0,0,.06);border:1px solid var(--line);margin-bottom:14px}
.fcard h3{margin:0 0 12px;font-size:15px}
.frow{display:flex;align-items:center;gap:8px;margin-bottom:9px;flex-wrap:wrap}
.frow label{width:118px;font-size:13px;color:var(--muted);flex-shrink:0}
.frow input,.frow select{flex:1;min-width:140px;padding:6px 9px;border:1px solid var(--line);border-radius:6px;font-size:13px}
.ftable{width:100%;border-collapse:collapse;font-size:12px;min-width:880px}
.ftable th,.ftable td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
.ftable th{background:#f8fafc;color:var(--muted);font-size:12px}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#e5e7eb;color:#374151}
.pill.ok{background:#dcfce7;color:#166534}
.pill.bad{background:#fee2e2;color:#991b1b}
textarea.code{width:100%;min-height:230px;font-family:Consolas,Monaco,monospace;font-size:12px;border:1px solid var(--line);border-radius:6px;padding:10px;background:#0f172a;color:#e2e8f0;line-height:1.5;box-sizing:border-box}
pre.logbox{max-height:260px;overflow:auto;background:#0f172a;color:#cbd5e1;padding:10px;border-radius:6px;font-size:12px;white-space:pre-wrap;margin:6px 0 0}
.fbanner{display:none;margin-bottom:12px;padding:10px 14px;border-radius:8px;font-size:13px;white-space:pre-wrap;background:#eff6ff;border:1px solid #bfdbfe;color:#1e3a8a}
.fbanner.err{background:#fef2f2;border-color:#fecaca;color:#991b1b}
.fbanner.ok{background:#f0fdf4;border-color:#bbf7d0;color:#166534}
.subtabs{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.subtabs button{background:#e2e8f0;color:#334155}
.subtabs button.active{background:var(--blue);color:#fff}
details.rawbox{margin-top:10px}
details.rawbox summary{cursor:pointer;font-size:13px;color:var(--blue);margin-bottom:8px}
.danger-btn{background:#dc2626 !important}
.stable{width:100%;border-collapse:collapse;font-size:12px;min-width:0}
.stable th,.stable td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
.stable th{background:#f8fafc;color:var(--muted);font-weight:600}
.meter{height:8px;background:#e5e7eb;border-radius:99px;overflow:hidden;flex:1;min-width:70px}
.meter-fill{height:100%;border-radius:99px;transition:width .3s}
.kpi{font-size:30px;font-weight:700;line-height:1.2;margin-bottom:6px}
.sys-kv{display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-bottom:1px dashed var(--line);font-size:12px}
.sys-kv:last-child{border-bottom:none}
.core-box{background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.fs-layout{display:grid;grid-template-columns:230px 1fr;gap:12px;align-items:start}
.fs-sidebar{background:#fff;border:1px solid var(--line);border-radius:10px;padding:10px;max-height:70vh;overflow:auto;box-shadow:0 1px 3px rgba(0,0,0,.05)}
.fs-tree-item{padding:5px 6px;font-size:12px;cursor:pointer;border-radius:5px;display:flex;align-items:center;gap:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.fs-tree-item:hover{background:#eff6ff;color:var(--blue)}
.fs-tree-item.active{background:#dbeafe;color:#1d4ed8;font-weight:600}
.fs-tree-children{padding-left:14px}
.fs-main{background:#fff;border:1px solid var(--line);border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.05);overflow:hidden}
.fs-crumb{padding:10px 14px;border-bottom:1px solid var(--line);font-size:13px;display:flex;flex-wrap:wrap;align-items:center;gap:4px;background:#f8fafc}
.fs-crumb a{color:var(--blue);text-decoration:none;cursor:pointer}
.fs-crumb a:hover{text-decoration:underline}
.fs-table{width:100%;border-collapse:collapse;font-size:13px}
.fs-table th,.fs-table td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
.fs-table th{background:#f8fafc;color:var(--muted);font-size:12px;font-weight:600;position:sticky;top:0}
.fs-table tr:hover td{background:#f1f5f9}
.fs-table tr.sel td{background:#eff6ff}
.fs-name{display:flex;align-items:center;gap:8px;cursor:pointer;max-width:560px;overflow:hidden;text-overflow:ellipsis}
.fs-name:hover{color:var(--blue)}
.fs-badge{display:inline-block;min-width:38px;text-align:center;font-size:10px;font-weight:700;padding:2px 4px;border-radius:4px;background:#e2e8f0;color:#475569;flex-shrink:0}
.fs-badge.dir{background:#dbeafe;color:#1d4ed8}.fs-badge.image{background:#fce7f3;color:#be185d}
.fs-badge.video{background:#ede9fe;color:#6d28d9}.fs-badge.audio{background:#dcfce7;color:#15803d}
.fs-badge.text{background:#fef3c7;color:#b45309}.fs-badge.pdf{background:#fee2e2;color:#b91c1c}
.fs-badge.archive{background:#ffedd5;color:#c2410c}
.fs-icons{display:grid;grid-template-columns:repeat(auto-fill,minmax(128px,1fr));gap:10px;padding:14px}
.fs-icon-card{border:1px solid var(--line);border-radius:8px;padding:10px 6px;text-align:center;cursor:pointer;background:#fff}
.fs-icon-card:hover{border-color:var(--blue);background:#f8fafc}
.fs-icon-card.sel{border-color:var(--blue);background:#eff6ff}
.fs-icon-card .fs-ico{font-size:11px;font-weight:700;letter-spacing:.5px;padding:10px 0;color:var(--muted)}
.fs-icon-card .fs-cap{font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fs-icon-card .fs-sub{font-size:11px;color:var(--muted);margin-top:3px}
.fs-status{padding:8px 14px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);background:#f8fafc;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
.fs-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.fs-bar input[type=text]{padding:6px 10px;border:1px solid var(--line);border-radius:6px;font-size:13px}
.fs-bar select{padding:6px 8px;border:1px solid var(--line);border-radius:6px;font-size:13px;background:#fff}
.fs-bar label{font-size:12px;color:var(--muted);display:inline-flex;align-items:center;gap:4px}
.fs-modal{position:fixed;inset:0;background:rgba(15,23,42,.72);z-index:50;display:flex;align-items:center;justify-content:center;padding:24px}
.fs-modal-box{background:#fff;border-radius:10px;width:min(94vw,1100px);max-height:92vh;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,.35)}
.fs-modal-head{padding:10px 14px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:10px;font-size:14px;font-weight:600}
.fs-modal-body{padding:14px;overflow:auto;background:#f8fafc;min-height:220px;display:flex;align-items:center;justify-content:center}
.fs-modal-body img{max-width:100%;max-height:72vh;object-fit:contain}
.fs-modal-body video,.fs-modal-body audio{max-width:100%;max-height:72vh}
.fs-modal-body iframe{width:100%;height:72vh;border:none}
.fs-modal-body pre{margin:0;width:100%;max-height:70vh;overflow:auto;background:#0f172a;color:#e2e8f0;padding:14px;border-radius:6px;font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-word}
.fs-editor-area{width:100%;min-height:60vh;resize:vertical;box-sizing:border-box;border:1px solid var(--line);border-radius:6px;padding:12px;background:#0f172a;color:#e2e8f0;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px;line-height:1.55;tab-size:2;outline:none}
.fs-editor-area:focus{border-color:var(--blue)}
.fs-editor-foot{padding:7px 14px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);background:#f8fafc;display:flex;justify-content:space-between;gap:8px}
.fs-new-box{background:#fff;border-radius:10px;width:min(92vw,460px);padding:16px;box-shadow:0 20px 60px rgba(0,0,0,.35)}
.fs-new-box h3{margin:0 0 12px;font-size:15px}
.fs-new-box input[type=text],.fs-new-box textarea{width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid var(--line);border-radius:6px;font-size:13px;margin-bottom:10px}
.fs-new-box textarea{min-height:110px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
.fs-new-box .fs-new-actions{display:flex;justify-content:flex-end;gap:8px}
.fs-empty{padding:40px;text-align:center;color:var(--muted);font-size:13px}
@media(max-width:900px){.fs-layout{grid-template-columns:1fr}.fs-sidebar{max-height:180px}}
</style>
</head>
<body>
<header>
  <h1>__PAGE_TITLE__</h1>
  <div class="badges">
    <span id="b-online" class="badge on">在线 -</span>
    <span id="b-total" class="badge">共 -</span>
    <span id="b-scan" class="badge">扫描状态</span>
    <span id="b-last" class="badge">最后扫描 -</span>
  </div>
</header>
<nav class="tabs">
  <button type="button" class="tab active" id="tab-btn-sys" onclick="switchTab('sys')">系统状态</button>
  <button type="button" class="tab" id="tab-btn-dev" onclick="switchTab('dev')">设备监控</button>
  <button type="button" class="tab" id="tab-btn-frp" onclick="switchTab('frp')">FRP 配置</button>
  <button type="button" class="tab" id="tab-btn-wg" onclick="switchTab('wg')">WireGuard</button>
  <button type="button" class="tab" id="tab-btn-fs" onclick="switchTab('fs')">文件浏览</button>
</nav>
<main id="view-sys">
  <div class="toolbar">
    <button class="secondary" onclick="sysLoad(true)">立即刷新</button>
    <label class="muted"><input type="checkbox" id="sys-auto" checked> 自动刷新(3秒)</label>
    <span class="muted" id="sys-updated">加载中...</span>
  </div>
  <div class="fgrid" style="grid-template-columns:repeat(auto-fit,minmax(280px,1fr))">
    <div class="fcard" style="margin-bottom:0">
      <h3>CPU 使用率</h3>
      <div class="kpi" id="sys-cpu-pct">-</div>
      <div class="frow" style="margin-bottom:8px"><div class="meter"><div id="sys-cpu-bar" class="meter-fill"></div></div></div>
      <div class="sys-kv"><span class="muted">负载 (1/5/15分钟)</span><span id="sys-load">-</span></div>
      <div class="sys-kv"><span class="muted">运行频率</span><span id="sys-freq">-</span></div>
      <div class="sys-kv"><span class="muted">CPU 型号 / 核心</span><span id="sys-cpumodel">-</span></div>
    </div>
    <div class="fcard" style="margin-bottom:0">
      <h3>内存使用</h3>
      <div class="kpi" id="sys-mem-pct">-</div>
      <div class="frow" style="margin-bottom:8px"><div class="meter"><div id="sys-mem-bar" class="meter-fill"></div></div></div>
      <div class="sys-kv"><span class="muted">已用 / 总计</span><span id="sys-mem-txt">-</span></div>
      <div class="sys-kv"><span class="muted">可用 / 缓存</span><span id="sys-mem-avail">-</span></div>
      <div class="sys-kv"><span class="muted">Swap</span><span id="sys-swap-txt">-</span></div>
      <div class="frow" style="margin-bottom:0"><div class="meter"><div id="sys-swap-bar" class="meter-fill"></div></div></div>
    </div>
    <div class="fcard" style="margin-bottom:0">
      <h3>温度与运行时长</h3>
      <div class="kpi" id="sys-temp">-</div>
      <div class="sys-kv"><span class="muted">各温度传感器</span><span id="sys-temps">-</span></div>
      <div class="sys-kv"><span class="muted">已运行时间</span><span id="sys-uptime">-</span></div>
      <div class="sys-kv"><span class="muted">启动时间</span><span id="sys-boot">-</span></div>
    </div>
    <div class="fcard" style="margin-bottom:0">
      <h3>盒子配置信息</h3>
      <div class="sys-kv"><span class="muted">设备型号</span><b id="sys-model">-</b></div>
      <div class="sys-kv"><span class="muted">主机名</span><span id="sys-hostname">-</span></div>
      <div class="sys-kv"><span class="muted">系统 / 内核</span><span id="sys-os">-</span></div>
      <div class="sys-kv"><span class="muted">CPU 架构</span><span id="sys-arch">-</span></div>
      <div class="sys-kv"><span class="muted">进程总数</span><span id="sys-proctotal">-</span></div>
    </div>
  </div>

  <div class="fcard" style="margin-top:14px">
    <h3>各 CPU 核心占用</h3>
    <div id="sys-cores" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px"></div>
  </div>

  <div class="fgrid">
    <div class="fcard" style="margin-bottom:0">
      <h3>磁盘 / 存储空间</h3>
      <div class="table-wrap"><table class="stable" id="sys-disks-tbl">
        <thead><tr><th>挂载点</th><th>设备 / 类型</th><th>容量占用</th><th>可用 / 总计</th></tr></thead>
        <tbody id="sys-disks-body"></tbody>
      </table></div>
      <details class="rawbox"><summary>块设备列表 (lsblk)</summary><pre id="sys-lsblk" style="background:#f8fafc;padding:10px;border-radius:6px;font-size:12px;overflow:auto;margin:6px 0 0"></pre></details>
    </div>
    <div class="fcard" style="margin-bottom:0">
      <h3>网络接口</h3>
      <div class="table-wrap"><table class="stable">
        <thead><tr><th>接口</th><th>IP 地址</th><th>MAC</th><th>速率</th><th>状态</th></tr></thead>
        <tbody id="sys-nets-body"></tbody>
      </table></div>
    </div>
  </div>

  <div class="fgrid">
    <div class="fcard" style="margin-bottom:0">
      <h3>程序 / 服务运行情况（运行中与异常服务）</h3>
      <div class="table-wrap" style="max-height:380px;overflow-y:auto"><table class="stable">
        <thead><tr><th>服务</th><th>状态</th><th>说明</th></tr></thead>
        <tbody id="sys-svc-body"></tbody>
      </table></div>
    </div>
    <div class="fcard" style="margin-bottom:0">
      <h3>Docker 容器运行情况</h3>
      <div class="table-wrap"><table class="stable">
        <thead><tr><th>容器名</th><th>状态</th><th>镜像</th></tr></thead>
        <tbody id="sys-docker-body"></tbody>
      </table></div>
    </div>
  </div>

  <div class="fcard" style="margin-top:14px">
    <div class="frow" style="margin-bottom:10px">
      <h3 style="margin:0;margin-right:12px">进程监控</h3>
      <select id="sys-psort" onchange="renderSysProcs()" style="padding:5px 8px;border:1px solid var(--line);border-radius:6px">
        <option value="cpu">按 CPU 占用排序</option>
        <option value="mem">按内存占用排序</option>
      </select>
      <input class="search" id="sys-pq" placeholder="筛选进程名 / PID / 命令" oninput="renderSysProcs()" style="padding:5px 10px;width:230px">
      <span class="muted">（仅显示 CPU / 内存占用最高的进程）</span>
    </div>
    <div class="table-wrap" style="max-height:480px;overflow-y:auto"><table class="stable">
      <thead><tr><th>PID</th><th>进程名</th><th>状态</th><th>CPU %</th><th>内存</th><th>命令行</th></tr></thead>
      <tbody id="sys-procs-body"></tbody>
    </table></div>
  </div>
</main>
<main id="view-devices" style="display:none">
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
<main id="view-frp" style="display:none">
  <div id="frp-banner" class="fbanner"></div>

  <div class="fgrid">
    <div class="fcard" style="margin-bottom:0">
      <h3>本机 frps 服务端 <span id="frp-s-state" class="pill">读取中</span></h3>
      <div class="muted" id="frp-s-meta" style="margin-bottom:10px">-</div>
      <div class="toolbar" style="margin-bottom:0">
        <button class="small secondary" onclick="frpSvc('frps','start')">启动</button>
        <button class="small secondary" onclick="frpSvc('frps','stop')">停止</button>
        <button class="small" onclick="frpSvc('frps','restart')">重启 frps</button>
        <button class="small secondary" onclick="frpReloadOverview();frpLoadStatus(true)">刷新状态</button>
      </div>
    </div>
    <div class="fcard" style="margin-bottom:0">
      <h3>本机 frpc 客户端 <span id="frp-c-state" class="pill">读取中</span></h3>
      <div class="muted" id="frp-c-meta" style="margin-bottom:10px">-</div>
      <div class="toolbar" style="margin-bottom:0">
        <button class="small secondary" onclick="frpSvc('frpc','start')">启动</button>
        <button class="small secondary" onclick="frpSvc('frpc','stop')">停止</button>
        <button class="small" onclick="frpSvc('frpc','restart')">重启 frpc</button>
        <button class="small secondary" id="frp-c-enable-btn" onclick="frpToggleEnable('frpc')">切换开机自启</button>
      </div>
    </div>
  </div>
  <div style="height:14px"></div>

  <div class="subtabs">
    <button type="button" id="sub-btn-ov" class="active" onclick="switchFrpSub('ov')">在线隧道 / 客户端</button>
    <button type="button" id="sub-btn-srv" onclick="switchFrpSub('srv')">frps 服务端配置</button>
    <button type="button" id="sub-btn-cli" onclick="switchFrpSub('cli')">frpc 穿透规则</button>
  </div>

  <div id="sp-ov">
    <div class="fcard">
      <h3>frps Dashboard 在线隧道 <span class="muted" id="frp-t-count"></span></h3>
      <div class="muted" id="frp-sinfo" style="margin-bottom:10px">加载中…</div>
      <div class="table-wrap">
        <table class="ftable">
          <thead><tr><th>状态</th><th>隧道名称</th><th>类型</th><th>客户端目标</th><th>远端映射</th><th>当前连接</th><th>今日入/出流量</th><th>最近上线时间</th></tr></thead>
          <tbody id="frp-trows"><tr><td colspan="8">加载中…</td></tr></tbody>
        </table>
      </div>
      <details class="rawbox" ontoggle="if(this.open)frpLoadStatus(true)">
        <summary>查看运行日志（frps / frpc，点击展开刷新）</summary>
        <div class="muted">frps 日志</div><pre class="logbox" id="frp-slog">-</pre>
        <div class="muted" style="margin-top:8px">frpc 日志</div><pre class="logbox" id="frp-clog">-</pre>
      </details>
    </div>
  </div>

  <div id="sp-srv" style="display:none">
    <div class="fgrid">
      <div class="fcard" style="margin-bottom:0">
        <h3>监听与认证</h3>
        <div class="frow"><label>bindPort 端口</label><input id="frp-s-bport" type="number" min="1" max="65535"></div>
        <div class="frow"><label>auth.token 令牌</label><input id="frp-s-token" placeholder="客户端连接需一致的 token"></div>
      </div>
      <div class="fcard" style="margin-bottom:0">
        <h3>Dashboard / 白名单 / 日志</h3>
        <div class="frow"><label>webServer.addr</label><input id="frp-s-waddr" placeholder="0.0.0.0 或本机 IP"></div>
        <div class="frow"><label>webServer.port</label><input id="frp-s-wport" type="number" min="0" max="65535"></div>
        <div class="frow"><label>Dashboard 账号</label><input id="frp-s-wuser"></div>
        <div class="frow"><label>Dashboard 密码</label><input id="frp-s-wpass"></div>
        <div class="frow"><label>allowPorts 白名单</label><input id="frp-s-aports" placeholder="留空不限；如 51821, 10089, 7000-7100"></div>
        <div class="frow"><label>日志级别 log.level</label><select id="frp-s-lvl"><option value="trace">trace</option><option value="debug">debug</option><option value="info">info</option><option value="warn">warn</option><option value="error">error</option></select></div>
        <div class="frow"><label>日志文件 log.to</label><input id="frp-s-lto" placeholder="/var/log/frps.log"></div>
      </div>
    </div>
    <div style="height:12px"></div>
    <div class="fcard">
      <div class="toolbar" style="margin-bottom:0">
        <button onclick="frpSaveServer(false,false)">保存并应用（校验+重启 frps）</button>
        <button class="secondary" onclick="frpSaveServer(false,true)">语法预检（不影响线上）</button>
        <button class="secondary" onclick="frpReloadOverview()">重新加载配置</button>
        <span class="muted">保存前自动备份；若新配置导致服务启动失败会自动回滚。</span>
      </div>
      <details class="rawbox">
        <summary>高级：直接编辑 frps.toml 原始内容</summary>
        <textarea class="code" id="frp-s-raw"></textarea>
        <div class="toolbar" style="margin-top:8px;margin-bottom:0">
          <button class="small" onclick="frpSaveServer(true,false)">保存原始 TOML 并重启</button>
          <button class="small secondary" onclick="frpSaveServer(true,true)">仅预检原始 TOML</button>
        </div>
      </details>
    </div>
  </div>

  <div id="sp-cli" style="display:none">
    <div class="fcard">
      <h3>frpc 连接的服务端（serverAddr）</h3>
      <div class="fgrid" style="margin-bottom:6px">
        <div class="frow"><label>serverAddr</label><input id="frp-c-saddr" placeholder="FRP 服务器域名或 IP"></div>
        <div class="frow"><label>serverPort</label><input id="frp-c-sport" type="number" min="1" max="65535"></div>
        <div class="frow"><label>auth.token</label><input id="frp-c-token" placeholder="与服务端 token 一致"></div>
      </div>
      <div class="toolbar" style="margin-bottom:0">
        <button class="small secondary" onclick="frpFillLocalFrps()">填入本机 frps 参数</button>
        <button class="small" onclick="frpSaveClientBase(false)">保存基础设置（不重启）</button>
        <button class="small secondary" onclick="frpSaveClientBase(true)">保存并重启 frpc</button>
      </div>
    </div>

    <div class="fgrid">
      <div class="fcard" style="margin-bottom:0">
        <h3 id="frp-p-title">添加穿透隧道</h3>
        <input type="hidden" id="frp-p-old">
        <div class="frow"><label>隧道名称</label><input id="frp-p-name" placeholder="如 ssh-nas-123"></div>
        <div class="frow"><label>协议类型</label><select id="frp-p-type" onchange="frpTypeChange()"><option value="tcp">tcp</option><option value="udp">udp</option><option value="http">http</option><option value="https">https</option></select></div>
        <div class="frow"><label>目标内网 IP</label><input id="frp-p-ip" value="127.0.0.1"><select id="frp-p-pick" style="max-width:210px" onchange="if(this.value){document.getElementById('frp-p-ip').value=this.value}" title="从扫描到的内网设备选择"></select></div>
        <div class="frow"><label>本地端口</label><input id="frp-p-lport" type="number" min="1" max="65535" placeholder="设备上的端口"></div>
        <div class="frow"><label></label><span class="muted">常用：
          <button type="button" class="small secondary" onclick="setLPort(22)">SSH 22</button>
          <button type="button" class="small secondary" onclick="setLPort(445)">SMB 445</button>
          <button type="button" class="small secondary" onclick="setLPort(80)">HTTP 80</button>
          <button type="button" class="small secondary" onclick="setLPort(88)">OMV 88</button>
          <button type="button" class="small secondary" onclick="setLPort(5678)">AList 5678</button>
          <button type="button" class="small secondary" onclick="setLPort(18090)">监控 18090</button>
        </span></div>
        <div class="frow" id="frp-p-rprow"><label>远端端口</label><input id="frp-p-rport" type="number" min="0" max="65535" placeholder="frps 服务器对外端口"></div>
        <div id="frp-p-hrows" style="display:none">
          <div class="frow"><label>子域名</label><input id="frp-p-sub" placeholder="如 nas（需服务端配置 subdomainHost）"></div>
          <div class="frow"><label>自定义域名</label><input id="frp-p-dom" placeholder="多个用逗号分隔，如 nas.example.com"></div>
        </div>
        <div class="toolbar" style="margin-top:10px;margin-bottom:0">
          <button onclick="frpSaveProxy()">保存隧道规则</button>
          <button class="secondary" onclick="frpResetProxyForm()">清空表单</button>
          <label class="muted"><input type="checkbox" id="frp-c-autorestart" checked> 保存后重启运行中的 frpc</label>
        </div>
        <div class="muted" style="margin-top:8px">提示：若 frpc 当前未运行，保存只会写入配置，不会自动开启隧道；配好后到上方点“启动”即可。</div>
      </div>
      <div class="fcard" style="margin-bottom:0">
        <h3>现有 frpc 隧道 <span class="muted" id="frp-p-count"></span></h3>
        <div class="table-wrap">
          <table class="ftable">
            <thead><tr><th>名称</th><th>类型</th><th>本地目标</th><th>远端映射</th><th>操作</th></tr></thead>
            <tbody id="frp-prows"><tr><td colspan="5">暂无隧道</td></tr></tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="fcard">
      <details class="rawbox" style="margin-top:0">
        <summary>高级：直接编辑 frpc.toml 原始内容（支持 https2http 等插件配置）</summary>
        <textarea class="code" id="frp-c-raw"></textarea>
        <div class="toolbar" style="margin-top:8px;margin-bottom:0">
          <button class="small" onclick="frpSaveClientRaw(true)">保存并应用</button>
          <button class="small secondary" onclick="frpSaveClientRaw(false)">仅语法预检</button>
        </div>
      </details>
    </div>
  </div>
</main>
<main id="view-wg" style="display:none">
  <div id="wg-banner" class="fbanner"></div>
  <div class="fcard">
    <div class="toolbar" style="margin-bottom:10px">
      <span class="muted">接口</span>
      <select id="wg-iface-sel" onchange="wgSwitchIface()" style="padding:5px 10px;border-radius:6px;border:1px solid var(--line);font-size:13px"></select>
      <button type="button" class="small secondary" onclick="wgNewIface()">新建接口</button>
      <span id="wg-state-pill" class="pill">读取中</span>
      <span id="wg-fw-pill" class="pill">ip_forward</span>
      <span class="muted" id="wg-up-addr"></span>
    </div>
    <div class="muted" id="wg-meta" style="margin-bottom:8px">-</div>
    <div class="frow" style="margin-bottom:10px"><label>服务器公钥</label><span id="wg-srv-pub" class="muted" style="user-select:all">-</span><button type="button" class="small secondary" onclick="wgCopyText(wgData?wgData.serverPubKey:'','服务器公钥')">复制</button></div>
    <div class="toolbar" style="margin-bottom:0">
      <button type="button" class="small secondary" onclick="wgSvc('start')">启动</button>
      <button type="button" class="small secondary" onclick="wgSvc('stop')">停止</button>
      <button type="button" class="small" onclick="wgSvc('restart')">重启接口</button>
      <button type="button" class="small secondary" id="wg-enable-btn" onclick="wgToggleEnable()">切换开机自启</button>
      <button type="button" class="small secondary" onclick="wgLoad(true)">刷新状态</button>
    </div>
  </div>

  <div class="subtabs">
    <button type="button" id="wsub-ov" class="active" onclick="switchWgSub('ov')">节点管理 / 实时连接</button>
    <button type="button" id="wsub-cfg" onclick="switchWgSub('cfg')">服务端设置</button>
  </div>

  <div id="wsp-ov">
    <div class="fgrid">
      <div class="fcard" style="margin-bottom:0">
        <h3 id="wg-p-title">添加节点（客户端 Peer）</h3>
        <input type="hidden" id="wg-p-oldpub">
        <div class="frow"><label>节点备注名</label><input id="wg-p-name" placeholder="如 手机、笔记本、异地路由"></div>
        <div class="frow"><label>PublicKey 公钥</label><input id="wg-p-pub" placeholder="客户端公钥；或点下方按钮一键生成" oninput="sv('wg-p-priv','')"></div>
        <div class="frow"><label>客户端私钥</label><input id="wg-p-priv" type="password" placeholder="自动生成时填入（仅用于导出配置，不写入服务端）" autocomplete="off"></div>
        <div class="toolbar" style="margin-top:-4px;margin-bottom:10px">
          <button type="button" class="small secondary" onclick="wgGenForPeer()">一键生成客户端密钥对</button>
          <label class="muted"><input type="checkbox" id="wg-p-genpsk" checked> 附加预共享密钥 PSK</label>
          <button type="button" class="small secondary" onclick="wgTogglePrivVis()">显/隐私钥</button>
        </div>
        <div class="frow"><label>AllowedIPs</label><input id="wg-p-ips" placeholder="自动分配如 10.0.0.2/32"></div>
        <div class="frow"><label>Keepalive</label><input id="wg-p-ka" type="number" min="0" max="65535" placeholder="25"></div>
        <div class="frow"><label>客户端 AllowedIPs</label><input id="wg-p-clientallowed" value="0.0.0.0/0" placeholder="0.0.0.0/0 全局走隧道，或填内网段分流"></div>
        <div class="frow"><label>导出 Endpoint</label><input id="wg-ep-host" placeholder="公网IP/域名，或内网IP"></div>
        <div class="toolbar" style="margin-top:10px;margin-bottom:0">
          <button type="button" onclick="wgSavePeer()">保存节点并应用</button>
          <button type="button" class="secondary" onclick="wgResetPeer()">清空表单</button>
        </div>
        <div class="muted" style="margin-top:8px">若只改节点且接口正在运行，会自动用 <code>wg setconf</code> 热更新（现有 VPN 连接不中断）；改了监听端口/地址等会自动重启接口，失败自动回滚。</div>
      </div>
      <div class="fcard" style="margin-bottom:0">
        <h3>现有节点与握手状态 <span class="muted" id="wg-p-count"></span></h3>
        <div class="table-wrap">
          <table class="ftable">
            <thead><tr><th>状态</th><th>名称</th><th>公钥</th><th>AllowedIPs</th><th>最近握手</th><th>收 / 发流量</th><th>操作</th></tr></thead>
            <tbody id="wg-prows"><tr><td colspan="7">加载中…</td></tr></tbody>
          </table>
        </div>
        <div class="muted" style="margin-top:8px">3 分钟内有握手视为在线。流量为该接口启动以来累计。点「配置」可导出客户端 .conf（导入 WireGuard App 即可用）。</div>
      </div>
    </div>
    <div class="fcard" id="wg-cc-card" style="display:none;margin-top:14px">
      <h3 id="wg-cc-title">客户端配置文件</h3>
      <div class="frow"><label>Endpoint</label><input id="wg-cc-ep" oninput="wgSyncCcEndpoint(this.value)"><span class="muted">在这里改域名/IP 会同步替换下方 Endpoint</span></div>
      <textarea class="code" id="wg-cc-text" style="min-height:230px"></textarea>
      <div class="toolbar" style="margin-top:8px;margin-bottom:0">
        <button type="button" onclick="wgCopyText(gv('wg-cc-text'),'客户端配置')">复制配置文本</button>
        <button type="button" class="secondary" onclick="wgDownloadCc()">下载 .conf 文件</button>
        <button type="button" class="secondary" onclick="document.getElementById('wg-cc-card').style.display='none'">关闭</button>
      </div>
    </div>
  </div>

  <div id="wsp-cfg" style="display:none">
    <div class="fcard">
      <h3>wg-quick 接口配置</h3>
      <div class="fgrid" style="margin-bottom:6px">
        <div class="frow"><label>Address</label><input id="wg-c-addr" placeholder="10.0.0.1/24"></div>
        <div class="frow"><label>ListenPort</label><input id="wg-c-port" type="number" min="1" max="65535" placeholder="51820"></div>
        <div class="frow"><label>PrivateKey</label><input id="wg-c-priv"><button type="button" class="small secondary" onclick="wgGenSrvKey()">重新生成</button></div>
        <div class="frow"><label>DNS</label><input id="wg-c-dns" placeholder="可选，如 223.5.5.5"></div>
        <div class="frow"><label>MTU</label><input id="wg-c-mtu" placeholder="留空自动（一般 1420）"></div>
        <div class="frow"><label>Table</label><input id="wg-c-table" placeholder="留空默认 auto"></div>
      </div>
      <div class="frow"><label>PostUp</label><input id="wg-c-postup" placeholder="iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"></div>
      <div class="frow"><label>PostDown</label><input id="wg-c-postdown" placeholder="iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE"></div>
      <div class="toolbar" style="margin-bottom:12px">
        <button type="button" class="small secondary" onclick="wgFillNatTpl()">填入推荐 NAT 转发规则</button>
        <button type="button" class="small secondary" onclick="wgEnableForward()">开启内核 IPv4 转发</button>
        <span class="muted">%i 会自动替换为接口名（如 wg0）</span>
      </div>
      <div class="toolbar" style="margin-bottom:0">
        <button type="button" onclick="wgSaveServer(false,false)">保存并应用</button>
        <button type="button" class="secondary" onclick="wgSaveServer(false,true)">语法预检（不影响线上）</button>
        <button type="button" class="secondary" onclick="wgLoad(true)">重新加载</button>
        <span class="muted">保存自动 wg-quick strip 校验并备份；启动失败自动回滚。</span>
      </div>
      <details class="rawbox">
        <summary>高级：直接编辑 .conf 原始内容</summary>
        <textarea class="code" id="wg-c-raw"></textarea>
        <div class="toolbar" style="margin-top:8px;margin-bottom:0">
          <button type="button" class="small" onclick="wgSaveServer(true,false)">保存原始配置并应用</button>
          <button type="button" class="small secondary" onclick="wgSaveServer(true,true)">仅预检原始配置</button>
        </div>
      </details>
      <details class="rawbox" ontoggle="if(this.open)wgLoadLog()">
        <summary>查看 WireGuard 运行日志（点击展开自动刷新）</summary>
        <pre class="logbox" id="wg-log">加载中…</pre>
      </details>
    </div>
  </div>
</main>
<main id="view-fs" style="display:none">
  <div class="fs-bar">
    <select id="fs-root" title="快捷位置" onchange="if(this.value)fsLoad(this.value)"></select>
    <input type="text" id="fs-path" style="min-width:220px;flex:1" placeholder="输入绝对路径后回车" onkeydown="if(event.key==='Enter')fsLoad(gv('fs-path'))">
    <button class="small" onclick="fsLoad(gv('fs-path'))">前往</button>
    <button class="secondary small" onclick="fsUp()">上一级</button>
    <button class="secondary small" onclick="fsLoad(fsState.path,true)">刷新</button>
    <select id="fs-sort" onchange="fsLoad(fsState.path)" title="排序字段">
      <option value="name">名称</option><option value="size">大小</option><option value="mtime">修改时间</option><option value="type">类型</option>
    </select>
    <button class="secondary small" id="fs-order-btn" onclick="fsToggleOrder()" title="升序/降序">升序</button>
    <select id="fs-folders" onchange="fsLoad(fsState.path)" title="文件夹位置">
      <option value="top">文件夹置顶</option><option value="inplace">混合排序</option><option value="bottom">文件夹置底</option>
    </select>
    <label><input type="checkbox" id="fs-dot"> 显示隐藏文件</label>
    <button class="secondary small" id="fs-view-btn" onclick="fsToggleView()">图标视图</button>
  </div>
  <div class="fs-bar">
    <input type="text" id="fs-filter" style="width:180px" placeholder="过滤当前目录..." oninput="fsFilter()">
    <input type="text" id="fs-query" style="width:180px" placeholder="递归搜索文件名..." onkeydown="if(event.key==='Enter')fsSearch()">
    <button class="small" onclick="fsSearch()">搜索</button>
    <button class="secondary small" onclick="fsClearSearch()">退出搜索</button>
    <span style="flex:1"></span>
    <button class="small" onclick="fsNewFile()">新建文本文件</button>
    <button class="secondary small" onclick="fsSelectAll(true)">全选</button>
    <button class="secondary small" onclick="fsSelectAll(false)">取消选择</button>
    <button class="small" onclick="fsZipSelected()">下载选中 (ZIP)</button>
    <button class="secondary small" onclick="fsZipCurrent()">打包当前目录</button>
  </div>
  <div class="fs-layout">
    <div class="fs-sidebar"><div class="fs-tree-item" onclick="fsLoad(fsState.root)">快捷位置</div><div id="fs-tree"></div></div>
    <div class="fs-main">
      <div class="fs-crumb" id="fs-crumb"><span class="muted">加载中...</span></div>
      <div id="fs-content"><div class="fs-empty">加载中...</div></div>
      <div class="fs-status" id="fs-status"><span></span><span></span></div>
    </div>
  </div>
</main>
<div id="fs-preview" class="fs-modal" style="display:none" onclick="if(event.target===this)fsClosePreview()">
  <div class="fs-modal-box">
    <div class="fs-modal-head">
      <span id="fs-prev-title">预览</span>
      <span>
        <button class="secondary small" onclick="fsPrevFile(-1)">上一个</button>
        <button class="secondary small" onclick="fsPrevFile(1)">下一个</button>
        <button class="small" id="fs-prev-edit" style="display:none" onclick="fsEdit(fsState.previewPath)">编辑</button>
        <button class="small" onclick="fsDownloadRaw(fsState.previewPath,true)">下载</button>
        <button class="secondary small" onclick="fsClosePreview()">关闭</button>
      </span>
    </div>
    <div class="fs-modal-body" id="fs-prev-body"></div>
  </div>
</div>
<div id="fs-editor" class="fs-modal" style="display:none" onclick="if(event.target===this)fsCloseEditor()">
  <div class="fs-modal-box">
    <div class="fs-modal-head">
      <span id="fs-ed-title">编辑文件</span>
      <span>
        <button class="small" onclick="fsSaveEditor()">保存 (Ctrl+S)</button>
        <button class="secondary small" onclick="fsCloseEditor()">关闭</button>
      </span>
    </div>
    <div class="fs-modal-body" style="display:block">
      <textarea id="fs-ed-text" class="fs-editor-area" spellcheck="false" oninput="fsEditorDirty()"></textarea>
    </div>
    <div class="fs-editor-foot">
      <span id="fs-ed-path"></span>
      <span id="fs-ed-info"></span>
    </div>
  </div>
</div>
<div id="fs-new-modal" class="fs-modal" style="display:none" onclick="if(event.target===this)fsCloseNew()">
  <div class="fs-new-box">
    <h3>新建文本文件</h3>
    <div class="muted" style="font-size:12px;margin-bottom:8px">当前目录：<span id="fs-new-dir"></span></div>
    <input type="text" id="fs-new-name" placeholder="文件名，如 note.txt / config.yaml" onkeydown="if(event.key==='Enter')fsCreateFile()">
    <textarea id="fs-new-text" placeholder="初始内容（可选）" spellcheck="false"></textarea>
    <div class="fs-new-actions">
      <button class="secondary small" onclick="fsCloseNew()">取消</button>
      <button class="small" onclick="fsCreateFile()">创建</button>
    </div>
  </div>
</div>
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
      <td><button class="small secondary" onclick="toggleHist('${esc(d.mac)}')">${expanded.has(d.mac)?'收起':'历史('+d.history.length+')'}</button> <button class="small secondary" title="为该内网设备添加 FRP 穿透规则" onclick="quickFrp('${esc(d.ip)}')">穿透</button></td>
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
<script>
let frpData=null, frpStatus=null, curTab='sys';
function gv(id){return document.getElementById(id).value}
function sv(id,v){document.getElementById(id).value=(v===undefined||v===null?'':v)}
function switchTab(t){
  curTab=t;
  document.getElementById('view-sys').style.display=t==='sys'?'':'none';
  document.getElementById('view-devices').style.display=t==='dev'?'':'none';
  document.getElementById('view-frp').style.display=t==='frp'?'':'none';
  document.getElementById('view-wg').style.display=t==='wg'?'':'none';
  document.getElementById('view-fs').style.display=t==='fs'?'':'none';
  document.getElementById('tab-btn-sys').className='tab'+(t==='sys'?' active':'');
  document.getElementById('tab-btn-dev').className='tab'+(t==='dev'?' active':'');
  document.getElementById('tab-btn-frp').className='tab'+(t==='frp'?' active':'');
  document.getElementById('tab-btn-wg').className='tab'+(t==='wg'?' active':'');
  document.getElementById('tab-btn-fs').className='tab'+(t==='fs'?' active':'');
  if(t==='sys'){sysLoad(false)}
  if(t==='frp'){frpReloadOverview();frpLoadStatus(true)}
  if(t==='wg'){wgLoad(true)}
  if(t==='fs'){fsInit()}
}
function switchFrpSub(s){
  for(const k of ['ov','srv','cli']){
    document.getElementById('sp-'+k).style.display=k===s?'':'none';
    document.getElementById('sub-btn-'+k).className=k===s?'active':'';
  }
}
function frpBanner(msg,kind){
  const b=document.getElementById('frp-banner');
  b.className='fbanner '+(kind||'');
  b.style.display=msg?'block':'none';
  b.textContent=msg||'';
  if(msg)toast(String(msg).split('\n')[0].slice(0,60));
}
async function frpApi(url,method,payload){
  const opt={method:method||'GET',headers:{'Content-Type':'application/json'}};
  if(payload!==undefined)opt.body=JSON.stringify(payload);
  const r=await fetch(url,opt);
  return await r.json();
}
function fmtBytes(n){
  n=Number(n||0);
  if(n>=1073741824)return (n/1073741824).toFixed(2)+' GB';
  if(n>=1048576)return (n/1048576).toFixed(1)+' MB';
  if(n>=1024)return (n/1024).toFixed(1)+' KB';
  return n+' B';
}
function frpTypeChange(){
  const t=gv('frp-p-type');
  document.getElementById('frp-p-rprow').style.display=(t==='tcp'||t==='udp')?'':'none';
  document.getElementById('frp-p-hrows').style.display=(t==='http'||t==='https')?'':'none';
}
function setLPort(p){sv('frp-p-lport',p)}
function frpResetProxyForm(){
  sv('frp-p-old','');sv('frp-p-name','');sv('frp-p-type','tcp');sv('frp-p-ip','127.0.0.1');
  sv('frp-p-lport','');sv('frp-p-rport','');sv('frp-p-sub','');sv('frp-p-dom','');
  document.getElementById('frp-p-title').textContent='添加穿透隧道';
  frpTypeChange();
}
function fillLanPick(){
  const sel=document.getElementById('frp-p-pick');
  const cur=sel.value;
  let opts='<option value="">选择扫描到的设备…</option>';
  if(DATA&&DATA.devices){
    const list=DATA.devices.filter(d=>d.online).sort((a,b)=>a.ip.localeCompare(b.ip));
    for(const d of list){
      opts+=`<option value="${esc(d.ip)}">${esc(d.name||d.vendor)} (${esc(d.ip)})</option>`;
    }
  }
  sel.innerHTML=opts;
  sel.value=cur;
}
async function frpReloadOverview(){
  try{
    const j=await frpApi('/api/frp/overview');
    if(!j.ok){frpBanner(j.error||'加载失败','err');return}
    frpData=j;
    const s=j.frps,c=j.frpc;
    sv('frp-s-bport',s.bindPort);sv('frp-s-token',s.token);sv('frp-s-waddr',s.webAddr);sv('frp-s-wport',s.webPort);
    sv('frp-s-wuser',s.webUser);sv('frp-s-wpass',s.webPassword);sv('frp-s-aports',s.allowPorts);
    sv('frp-s-lvl',s.logLevel||'info');sv('frp-s-lto',s.logTo);sv('frp-s-raw',s.raw);
    sv('frp-c-saddr',c.serverAddr);sv('frp-c-sport',c.serverPort);sv('frp-c-token',c.token);sv('frp-c-raw',c.raw);
    document.getElementById('frp-s-meta').textContent=`版本 ${s.version||'?'} · 监听 ${s.bindPort} · 开机自启 ${s.enabled?'已开启':'未开启'} · 配置 ${s.configPath}`;
    const cnote=!c.installed?' · 未找到 frpc 二进制！':(!c.serviceExists?' · 缺少 frpc.service！':'');
    document.getElementById('frp-c-meta').textContent=`版本 ${c.version||'-'} · 连接 ${c.serverAddr||'-'}:${c.serverPort} · 开机自启 ${c.enabled?'已开启':'未开启'}${cnote}`;
    document.getElementById('frp-c-enable-btn').textContent=c.enabled?'关闭开机自启':'开启开机自启';
    document.getElementById('frp-s-state').className='pill '+(s.active?'ok':'');
    document.getElementById('frp-s-state').textContent=s.active?'运行中':'已停止';
    document.getElementById('frp-c-state').className='pill '+(c.active?'ok':'');
    document.getElementById('frp-c-state').textContent=c.active?'运行中':'已停止';
    renderProxies(c.proxies||[]);
    fillLanPick();
  }catch(e){frpBanner('读取 FRP 配置失败: '+e,'err')}
}
function renderProxies(list){
  document.getElementById('frp-p-count').textContent=`（共 ${list.length} 条）`;
  let h='';
  for(const p of list){
    const local=`${esc(p.localIP)}${p.localPort?':'+esc(p.localPort):''}`;
    const remote=p.type==='http'||p.type==='https'?esc([p.subdomain?('子域:'+p.subdomain):'',p.customDomains||''].filter(Boolean).join(' ')||'-'):esc(p.remotePort||'-');
    let act='';
    if(p.hasPlugin){
      act=`<span class="muted">含插件配置，请用下方原始 TOML 编辑</span> <button class="small danger-btn" onclick="frpDeleteProxy('${esc(p.name)}')">删除</button>`;
    }else{
      act=`<button class="small secondary" onclick="frpEditProxy('${esc(p.name)}')">编辑</button> <button class="small danger-btn" onclick="frpDeleteProxy('${esc(p.name)}')">删除</button>`;
    }
    h+=`<tr><td>${esc(p.name)}</td><td>${esc(p.type)}</td><td>${local}</td><td>${remote}</td><td>${act}</td></tr>`;
  }
  document.getElementById('frp-prows').innerHTML=h||'<tr><td colspan="5" class="muted">暂无隧道，左侧添加第一条穿透规则</td></tr>';
}
async function frpLoadStatus(full){
  try{
    const j=await frpApi('/api/frp/status');
    if(!j.ok)return;
    frpStatus=j;
    document.getElementById('frp-s-state').className='pill '+(j.frpsActive?'ok':'');
    document.getElementById('frp-s-state').textContent=j.frpsActive?'运行中':'已停止';
    document.getElementById('frp-c-state').className='pill '+(j.frpcActive?'ok':'');
    document.getElementById('frp-c-state').textContent=j.frpcActive?'运行中':'已停止';
    if(j.dashOk&&j.serverInfo){
      const si=j.serverInfo;
      const onN=j.tunnels.filter(t=>t.status==='online').length;
      document.getElementById('frp-sinfo').innerHTML=`服务端 v${esc(si.version||'?')} · bindPort ${esc(si.bindPort||0)} · 在线客户端 <b>${esc(si.clientCounts||0)}</b> 个 · 当前活动连接 ${esc(si.curConns||0)} · 隧道在线 <b>${onN}</b> / ${j.tunnels.length}`;
    }else{
      document.getElementById('frp-sinfo').innerHTML=`<span style="color:#b91c1c">${esc(j.dashError||'Dashboard 不可用')}</span>`;
    }
    const ts=j.tunnels.slice().sort((a,b)=>(a.status==='online'&&b.status!=='online')?-1:((a.status!=='online'&&b.status==='online')?1:a.name.localeCompare(b.name)));
    document.getElementById('frp-t-count').textContent=`（在线 ${ts.filter(t=>t.status==='online').length} / 共 ${ts.length}）`;
    let h='';
    for(const t of ts){
      const on=t.status==='online';
      const local=`${esc(t.localIP)}${t.localPort?':'+esc(t.localPort):''}`;
      const remote=t.type==='http'||t.type==='https'?esc([t.subdomain?('子域:'+t.subdomain):'',t.customDomains||''].filter(Boolean).join(' ')||'-'):esc(t.remotePort||'-');
      h+=`<tr><td><span class="pill ${on?'ok':''}">${on?'在线':'离线'}</span></td><td>${esc(t.name)}</td><td>${esc(t.type)}${t.pluginType?'<span class="tag">'+esc(t.pluginType)+'</span>':''}</td><td>${local}</td><td>${remote}</td><td>${esc(t.curConns)}</td><td>${fmtBytes(t.in)} / ${fmtBytes(t.out)}</td><td class="muted">${esc(t.lastStart||'-')}</td></tr>`;
    }
    document.getElementById('frp-trows').innerHTML=h||'<tr><td colspan="8" class="muted">当前没有已连接的 frpc 隧道</td></tr>';
    if(full){
      document.getElementById('frp-slog').textContent=j.frpsLog||'-';
      document.getElementById('frp-clog').textContent=j.frpcLog||'-';
    }
  }catch(e){}
}
async function frpSvc(which,action){
  if(action==='stop'||action==='restart'){
    if(!confirm(`确定要 ${action==='stop'?'停止':'重启'} ${which} 吗？正在使用该服务穿透的连接会中断。`))return;
  }
  const j=await frpApi('/api/frp/service','POST',{which,action});
  if(j.ok){frpBanner(j.message,'ok');await frpReloadOverview();await frpLoadStatus(false)}
  else frpBanner(j.error||'操作失败','err');
}
async function frpToggleEnable(which){
  if(!frpData)return;
  const cur=which==='frpc'?frpData.frpc.enabled:frpData.frps.enabled;
  await frpSvc(which,cur?'disable':'enable');
}
async function frpSaveServer(rawMode,dryRun){
  if(!rawMode&&!dryRun){
    if(!confirm('保存后将校验配置并重启 frps 服务端（现有连接会短暂重连）。确定继续？'))return;
  }
  const body=rawMode?{mode:'raw',raw:gv('frp-s-raw'),dryRun}:{mode:'form',bindPort:Number(gv('frp-s-bport')),token:gv('frp-s-token'),webAddr:gv('frp-s-waddr'),webPort:Number(gv('frp-s-wport')||0),webUser:gv('frp-s-wuser'),webPassword:gv('frp-s-wpass'),allowPorts:gv('frp-s-aports'),logLevel:gv('frp-s-lvl'),logTo:gv('frp-s-lto'),dryRun};
  frpBanner('正在校验并应用…','');
  const j=await frpApi('/api/frp/server/save','POST',body);
  frpBanner(j.ok?(j.message||'已保存'):(j.error||'保存失败'),j.ok?'ok':'err');
  if(!dryRun)await frpReloadOverview();
  await frpLoadStatus(true);
}
function frpFillLocalFrps(){
  if(!frpData)return;
  sv('frp-c-saddr','127.0.0.1');sv('frp-c-sport',frpData.frps.bindPort);sv('frp-c-token',frpData.frps.token);
  toast('已填入本机 frps 参数，点保存基础设置生效');
}
async function frpSaveClientBase(restart){
  if(restart&&!confirm('保存并重启 frpc？'))return;
  const body={mode:'base',serverAddr:gv('frp-c-saddr').trim(),serverPort:Number(gv('frp-c-sport')||7000),token:gv('frp-c-token'),restart};
  const j=await frpApi('/api/frp/client/save','POST',body);
  frpBanner(j.ok?j.message:(j.error||'保存失败'),j.ok?'ok':'err');
  if(j.ok){await frpReloadOverview();await frpLoadStatus(true)}
}
async function frpSaveProxy(){
  const name=gv('frp-p-name').trim();
  if(!name){toast('请填写隧道名称');return}
  const body={
    name,oldName:gv('frp-p-old'),type:gv('frp-p-type'),localIP:gv('frp-p-ip').trim()||'127.0.0.1',
    localPort:Number(gv('frp-p-lport')||0),remotePort:Number(gv('frp-p-rport')||0),
    subdomain:gv('frp-p-sub').trim(),customDomains:gv('frp-p-dom').trim(),
    restart:document.getElementById('frp-c-autorestart').checked
  };
  const j=await frpApi('/api/frp/client/proxy','POST',body);
  frpBanner(j.ok?j.message:(j.error||'保存失败'),j.ok?'ok':'err');
  if(j.ok){frpResetProxyForm();await frpReloadOverview();await frpLoadStatus(true)}
}
function frpEditProxy(name){
  if(!frpData)return;
  const p=(frpData.frpc.proxies||[]).find(x=>x.name===name);
  if(!p)return;
  sv('frp-p-old',p.name);sv('frp-p-name',p.name);sv('frp-p-type',p.type||'tcp');
  sv('frp-p-ip',p.localIP||'127.0.0.1');sv('frp-p-lport',p.localPort||'');sv('frp-p-rport',p.remotePort||'');
  sv('frp-p-sub',p.subdomain||'');sv('frp-p-dom',p.customDomains||'');
  document.getElementById('frp-p-title').textContent='编辑穿透隧道：'+p.name;
  frpTypeChange();
  document.getElementById('frp-p-name').focus();
}
async function frpDeleteProxy(name){
  if(!confirm(`确定删除隧道「${name}」吗？`))return;
  const j=await frpApi('/api/frp/client/proxy/delete','POST',{name,restart:document.getElementById('frp-c-autorestart').checked});
  frpBanner(j.ok?j.message:(j.error||'删除失败'),j.ok?'ok':'err');
  if(j.ok){await frpReloadOverview();await frpLoadStatus(true)}
}
async function frpSaveClientRaw(apply){
  if(apply&&!confirm('保存原始 frpc.toml 并重启 frpc（若 frpc 正在运行）？'))return;
  const j=await frpApi('/api/frp/client/save','POST',{mode:'raw',raw:gv('frp-c-raw'),restart:apply,dryRun:!apply});
  frpBanner(j.ok?j.message:(j.error||'操作失败'),j.ok?'ok':'err');
  if(apply){await frpReloadOverview();await frpLoadStatus(true)}
}
function quickFrp(ip){
  switchTab('frp');
  switchFrpSub('cli');
  const last=ip.split('.').pop()||'dev';
  frpResetProxyForm();
  sv('frp-p-ip',ip);
  sv('frp-p-name','dev-'+last);
  document.getElementById('frp-p-lport').focus();
  frpBanner(`已为内网设备 ${ip} 预填穿透规则。请选择目标设备上的本地端口（如 SSH 22 / SMB 445）和远端端口后点击「保存隧道规则」，再点上方「启动」运行 frpc。`,'');
}
setInterval(()=>{if(curTab==='frp'){frpLoadStatus(false);fillLanPick()}},10000);

// ---------------- WireGuard Tab ----------------
let wgData=null, wgIface='wg0', wgFocusInput=false;
function wgBanner(msg,kind){
  const b=document.getElementById('wg-banner');
  b.className='fbanner '+(kind||'');
  b.style.display=msg?'block':'none';
  b.textContent=msg||'';
  if(msg)toast(String(msg).split('\n')[0].slice(0,60));
}
async function wgApi(url,method,payload){
  const opt={method:method||'GET',headers:{'Content-Type':'application/json'}};
  if(payload!==undefined)opt.body=JSON.stringify(payload);
  const r=await fetch(url,opt);
  return await r.json();
}
async function wgCopyText(txt,label){
  if(!txt){toast('内容为空');return}
  try{
    await navigator.clipboard.writeText(txt);
    toast((label||'内容')+'已复制');
  }catch(e){
    const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();
    try{document.execCommand('copy');toast((label||'内容')+'已复制')}catch(_){toast('复制失败，请手动选中复制')}
    document.body.removeChild(ta);
  }
}
function switchWgSub(s){
  for(const k of ['ov','cfg']){
    document.getElementById('wsp-'+k).style.display=k===s?'':'none';
    document.getElementById('wsub-'+k).className=k===s?'active':'';
  }
  if(s==='cfg')wgLoadLog();
}
async function wgLoad(forceForm){
  try{
    const j=await wgApi('/api/wg/overview?iface='+encodeURIComponent(wgIface));
    if(!j.ok){wgBanner(j.error||'加载 WireGuard 失败','err');return}
    wgData=j;
    const sel=document.getElementById('wg-iface-sel');
    const cur=wgIface;
    let selOpts=(j.confs||[]).map(c=>`<option value="${esc(c)}">${esc(c)}.conf</option>`).join('');
    if(!(j.confs||[]).includes(cur))selOpts+=`<option value="${esc(cur)}">${esc(cur)}.conf（新建未保存）</option>`;
    sel.innerHTML=selOpts;
    sel.value=cur;
    document.getElementById('wg-state-pill').className='pill '+(j.active?'ok':'');
    document.getElementById('wg-state-pill').textContent=j.active?'运行中':'未运行';
    document.getElementById('wg-fw-pill').className='pill '+(j.ipForward?'ok':'bad');
    document.getElementById('wg-fw-pill').textContent='内核转发 '+(j.ipForward?'已开启':'未开启');
    document.getElementById('wg-up-addr').textContent=j.ifaceUp?`内核接口 ${wgIface} 已启动（监听端口 ${j.livePort||'-'}）`:`内核接口 ${wgIface} 未启动`;
    document.getElementById('wg-meta').textContent=`配置文件 ${j.configPath} · 开机自启 ${j.enabled?'已开启':'未开启'} · wireguard-tools ${j.wgVersion||'-'} · 出网网卡 ${j.defaultRouteIface}`;
    document.getElementById('wg-srv-pub').textContent=j.serverPubKey||'-';
    document.getElementById('wg-enable-btn').textContent=j.enabled?'关闭开机自启':'开启开机自启';

    // Only overwrite form inputs on explicit load/tab switch or when not focused
    const activeEl=document.activeElement;
    const formIds=['wg-c-addr','wg-c-port','wg-c-priv','wg-c-dns','wg-c-mtu','wg-c-table','wg-c-postup','wg-c-postdown','wg-c-raw'];
    const formFocused=activeEl&&formIds.includes(activeEl.id);
    if(forceForm||!formFocused){
      sv('wg-c-addr',j.address);sv('wg-c-port',j.listenPort);sv('wg-c-priv',j.privateKey);
      sv('wg-c-dns',j.dns);sv('wg-c-mtu',j.mtu);sv('wg-c-table',j.table);
      sv('wg-c-postup',j.postUp);sv('wg-c-postdown',j.postDown);sv('wg-c-raw',j.raw);
    }
    if(j.autoCreated)wgBanner(`接口 ${wgIface} 还没有配置文件，下方已预填好新密钥、端口和 NAT 规则，确认后点「保存并应用」即可一键启用。`,'');
    renderWgPeers();
  }catch(e){wgBanner('读取 WireGuard 配置失败: '+e,'err')}
}
function renderWgPeers(){
  if(!wgData)return;
  const list=wgData.peers||[];
  document.getElementById('wg-p-count').textContent=`（共 ${list.length} 个节点）`;
  const now=Math.floor(Date.now()/1000);
  let h='';
  for(const p of list){
    const pkShort=p.publicKey.slice(0,8)+'…'+p.publicKey.slice(-6);
    const hsTxt=p.handshake>0?`${fmt(p.handshake)}<br><span class="muted">${dur(now-p.handshake)}前</span>`:'<span class="muted">从未握手</span>';
    h+=`<tr>
      <td><span class="pill ${p.online?'ok':''}">${p.online?'在线':'未连接'}</span></td>
      <td>${esc(p.name||'<未命名>')}</td>
      <td class="muted" title="${esc(p.publicKey)}">${esc(pkShort)}</td>
      <td>${esc(p.allowedIPs)}${p.keepalive&&p.keepalive!=='off'?'<br><span class="muted">KA '+esc(p.keepalive)+'</span>':''}</td>
      <td>${hsTxt}</td>
      <td>↓ ${fmtBytes(p.rx)}<br>↑ ${fmtBytes(p.tx)}</td>
      <td style="white-space:normal">
        <button type="button" class="small secondary" onclick="wgExportPeer('${esc(p.publicKey)}')">配置</button>
        <button type="button" class="small secondary" onclick="wgEditPeer('${esc(p.publicKey)}')">编辑</button>
        <button type="button" class="small danger-btn" onclick="wgDeletePeer('${esc(p.publicKey)}')">删除</button>
      </td>
    </tr>`;
    if(p.endpoint)h+=`<tr style="background:#f8fafc"><td></td><td colspan="6" class="muted">对端地址 Endpoint: ${esc(p.endpoint)}${p.presharedKey?' · 已启用 PSK 加密增强':''}</td></tr>`;
  }
  document.getElementById('wg-prows').innerHTML=h||'<tr><td colspan="7" class="muted" style="text-align:center;padding:20px">暂无节点，左侧一键生成密钥添加第一个客户端</td></tr>';
}
function wgSwitchIface(){
  wgIface=gv('wg-iface-sel').value;
  wgResetPeer();
  wgLoad(true);
}
function wgNewIface(){
  const name=prompt('输入新接口名（如 wg1，仅字母数字-_，不超过15字符）:','wg1');
  if(!name)return;
  const t=name.trim();
  if(!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$/.test(t)){toast('接口名格式不合法');return}
  wgIface=t;
  wgResetPeer();
  wgLoad(true);
}
async function wgSvc(action){
  if(!wgData)return;
  if((action==='stop'||action==='restart')&&!confirm(`确定要 ${action==='stop'?'停止':'重启'} WireGuard 接口 ${wgIface} 吗？通过该隧道连接的设备会短暂断线。`))return;
  const j=await wgApi('/api/wg/service','POST',{iface:wgIface,action});
  wgBanner(j.ok?j.message:(j.error||'操作失败'),j.ok?'ok':'err');
  await wgLoad(true);
}
async function wgToggleEnable(){
  if(!wgData)return;
  await wgSvc(wgData.enabled?'disable':'enable');
}
async function wgGenForPeer(){
  const j=await wgApi('/api/wg/genkey','POST',{psk:document.getElementById('wg-p-genpsk').checked});
  if(!j.ok){toast(j.error||'生成失败');return}
  sv('wg-p-priv',j.privateKey);sv('wg-p-pub',j.publicKey);
  wgData._pendingPsk=j.psk||'';
  if(!gv('wg-p-ips').trim()&&wgData.suggestIP)sv('wg-p-ips',wgData.suggestIP);
  toast('已生成客户端密钥对，填名称后点保存');
}
function wgTogglePrivVis(){
  const el=document.getElementById('wg-p-priv');
  el.type=el.type==='password'?'text':'password';
}
async function wgSavePeer(){
  const pub=gv('wg-p-pub').trim();
  const priv=gv('wg-p-priv').trim();
  if(!pub&&!priv){toast('请填写公钥或点「一键生成客户端密钥对」');return}
  if(!wgData)return;
  let psk=wgData._pendingPsk||'';
  // preserve existing PSK if editing an existing peer and not generating new one
  const oldPub=gv('wg-p-oldpub').trim();
  const existing=(wgData.peers||[]).find(x=>x.publicKey===oldPub);
  if(!psk&&existing&&pub===existing.publicKey)psk=existing.presharedKey||'';
  if(!psk&&document.getElementById('wg-p-genpsk').checked&&!existing){psk='AUTO';}
  const body={
    iface:wgIface,oldPublicKey:oldPub,name:gv('wg-p-name').trim(),
    publicKey:priv?'':pub,privateKey:priv,
    presharedKey:psk==='AUTO'?'':psk,
    genPsk:psk==='AUTO',
    allowedIPs:gv('wg-p-ips').trim()||(wgData.suggestIP||''),
    keepalive:gv('wg-p-ka').trim()||'25',
    apply:true,endpointHost:gv('wg-ep-host').trim()
  };
  wgBanner('正在校验并应用节点配置…','');
  const j=await wgApi('/api/wg/peer/save','POST',body);
  wgBanner(j.ok?j.message:(j.error||'保存失败'),j.ok?'ok':'err');
  if(j.ok){
    if(gv('wg-ep-host').trim())localStorage.setItem('wg_ep_host',gv('wg-ep-host').trim());
    wgData._pendingPsk='';
    const clientAllowed=gv('wg-p-clientallowed').trim()||'0.0.0.0/0';
    const ccName=gv('wg-p-name').trim()||j.publicKey.slice(0,6);
    wgShowCc(j.clientConf,ccName,clientAllowed);
    wgResetPeer();
    await wgLoad(false);
  }
}
function wgShowCc(text,name,allowed){
  const card=document.getElementById('wg-cc-card');
  card.style.display='block';
  document.getElementById('wg-cc-title').textContent=`客户端配置 — ${name}（保存为 .conf 导入 WireGuard 客户端）`;
  let t=text||'';
  if(allowed&&allowed!=='0.0.0.0/0'){
    t=t.replace(/^AllowedIPs\s*=.*$/m,'AllowedIPs = '+allowed);
  }
  document.getElementById('wg-cc-text').value=t;
  const m=t.match(/^Endpoint\s*=\s*([^:\n]+):/m);
  sv('wg-cc-ep',m?m[1]:(gv('wg-ep-host')||''));
  card.scrollIntoView({behavior:'smooth',block:'nearest'});
}
function wgSyncCcEndpoint(v){
  const host=(v||'').trim();
  if(!host)return;
  const el=document.getElementById('wg-cc-text');
  el.value=el.value.replace(/^Endpoint\s*=.*/m,l=>{
    const mm=l.match(/:([0-9]+)\s*$/);
    return 'Endpoint = '+host+':'+(mm?mm[1]:'51820');
  });
  if(gv('wg-ep-host')!==host)sv('wg-ep-host',host);
}
async function wgExportPeer(pub){
  const p=(wgData.peers||[]).find(x=>x.publicKey===pub);
  const j=await wgApi('/api/wg/peer/clientconf','POST',{
    iface:wgIface,publicKey:pub,endpointHost:gv('wg-ep-host').trim(),
    clientAllowed:gv('wg-p-clientallowed').trim()||'0.0.0.0/0'
  });
  if(!j.ok){wgBanner(j.error||'导出失败','err');return}
  let t=j.clientConf;
  if(p&&gv('wg-p-clientallowed').value.trim()!=='0.0.0.0/0'){
    t=t.replace(/^AllowedIPs\s*=.*$/m,'AllowedIPs = '+gv('wg-p-clientallowed').value.trim());
  }
  wgShowCc(t,(p&&(p.name||p.allowedIPs))||'client','');
  wgBanner('已生成客户端配置。注意：服务端不保存客户端私钥，若显示 <填入客户端自己的私钥> 请替换为该客户端原本的私钥后再导入。','');
}
async function wgEditPeer(pub){
  const p=(wgData.peers||[]).find(x=>x.publicKey===pub);
  if(!p)return;
  wgData._pendingPsk=p.presharedKey||'';
  sv('wg-p-oldpub',p.publicKey);sv('wg-p-name',p.name||'');sv('wg-p-pub',p.publicKey);sv('wg-p-priv','');
  sv('wg-p-ips',p.allowedIPs);sv('wg-p-ka',p.keepalive&&p.keepalive!=='off'?p.keepalive:'');
  document.getElementById('wg-p-title').textContent='编辑节点：'+(p.name||pub.slice(0,8));
  switchWgSub('ov');
  document.getElementById('wg-p-name').focus();
}
async function wgDeletePeer(pub){
  const p=(wgData.peers||[]).find(x=>x.publicKey===pub);
  if(!confirm(`确定删除节点「${(p&&p.name)||pub.slice(0,10)}」吗？删除后该客户端将无法连接。`))return;
  const j=await wgApi('/api/wg/peer/delete','POST',{iface:wgIface,publicKey:pub,apply:true});
  wgBanner(j.ok?j.message:(j.error||'删除失败'),j.ok?'ok':'err');
  if(j.ok){wgResetPeer();await wgLoad(false)}
}
function wgResetPeer(){
  sv('wg-p-oldpub','');sv('wg-p-name','');sv('wg-p-pub','');sv('wg-p-priv','');
  sv('wg-p-ips',wgData?wgData.suggestIP:'');sv('wg-p-ka','25');
  if(wgData)wgData._pendingPsk='';
  document.getElementById('wg-p-title').textContent='添加节点（客户端 Peer）';
}
function wgFillNatTpl(){
  const natIf=(wgData&&wgData.defaultRouteIface)||'eth0';
  sv('wg-c-postup',`iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o ${natIf} -j MASQUERADE`);
  sv('wg-c-postdown',`iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o ${natIf} -j MASQUERADE`);
  toast('已填入 NAT 规则（出网网卡 '+natIf+'）');
}
async function wgGenSrvKey(){
  const j=await wgApi('/api/wg/genkey','POST',{});
  if(j.ok){sv('wg-c-priv',j.privateKey);toast('已生成新服务端私钥，保存后生效')}
}
async function wgEnableForward(){
  const j=await wgApi('/api/wg/forward/on','POST',{});
  wgBanner(j.ok?j.message:(j.error||'开启失败'),j.ok?'ok':'err');
  if(j.ok)wgLoad(false);
}
async function wgSaveServer(rawMode,dryRun){
  if(!rawMode&&!dryRun){
    if(!confirm(`保存并应用 WireGuard 服务端配置到 ${wgIface}？若监听了新端口或改了网段地址会重启接口，失败自动回滚。`))return;
  }
  let body;
  if(rawMode){body={iface:wgIface,mode:'raw',raw:gv('wg-c-raw'),dryRun};}
  else{
    body={iface:wgIface,mode:'form',address:gv('wg-c-addr').trim(),port:gv('wg-c-port').trim(),privateKey:gv('wg-c-priv').trim(),
      dns:gv('wg-c-dns').trim(),mtu:gv('wg-c-mtu').trim(),table:gv('wg-c-table').trim(),
      postUp:gv('wg-c-postup').trim(),postDown:gv('wg-c-postdown').trim(),dryRun};
  }
  wgBanner('正在校验并应用配置…','');
  const j=await wgApi('/api/wg/server/save','POST',body);
  wgBanner(j.ok?j.message:(j.error||'保存失败'),j.ok?'ok':'err');
  if(!dryRun)await wgLoad(true);
}
async function wgLoadLog(){
  try{
    const j=await wgApi('/api/wg/log?iface='+encodeURIComponent(wgIface));
    if(j.ok)document.getElementById('wg-log').textContent=j.log||'(无日志)';
  }catch(e){}
}
function wgDownloadCc(){
  const txt=gv('wg-cc-text');
  if(!txt)return;
  const blob=new Blob([txt],{type:'application/x-wireguard-profile'});
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  const m=document.getElementById('wg-cc-title').textContent.match(/—\s*([^\s（]+)/);
  a.download=(m?m[1]:wgIface)+'.conf';
  document.body.appendChild(a);a.click();document.body.removeChild(a);
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}
(function initWgDefaults(){
  try{
    const saved=localStorage.getItem('wg_ep_host');
    sv('wg-ep-host',saved||'');
  }catch(e){}
})();
setInterval(()=>{if(curTab==='wg')wgLoad(false)},10000);
let sysData=null, sysLoading=false;
function barCol(p){return p>=85?'#ef4444':(p>=60?'#f59e0b':'#22c55e')}
function setBar(id,p){const b=document.getElementById(id);b.style.width=Math.min(100,Math.max(0,p))+'%';b.style.background=barCol(p)}
function fmtUptime(s){
  s=Math.floor(s||0);
  const d=Math.floor(s/86400),h=Math.floor((s%86400)/3600),m=Math.floor((s%3600)/60);
  return (d>0?d+' 天 ':'')+(h>0||d>0?h+' 小时 ':'')+m+' 分';
}
async function sysLoad(){
  if(sysLoading)return;
  sysLoading=true;
  try{
    const r=await fetch('/api/sys/overview');
    const j=await r.json();
    if(!j.ok)return;
    sysData=j;
    document.getElementById('sys-cpu-pct').textContent=j.cpu.percent.toFixed(1)+'%';
    document.getElementById('sys-cpu-pct').style.color=barCol(j.cpu.percent);
    setBar('sys-cpu-bar',j.cpu.percent);
    document.getElementById('sys-load').textContent=j.cpu.load1+' / '+j.cpu.load5+' / '+j.cpu.load15;
    document.getElementById('sys-freq').textContent=j.host.freqMhz>0?(Math.round(j.host.freqMhz)+' MHz'+(j.host.maxFreqMhz>0?' (最高 '+Math.round(j.host.maxFreqMhz)+')':'')):'未知';
    document.getElementById('sys-cpumodel').textContent=j.host.cpuModel+' × '+j.host.cpuCores;

    document.getElementById('sys-mem-pct').textContent=j.mem.percent.toFixed(1)+'%';
    document.getElementById('sys-mem-pct').style.color=barCol(j.mem.percent);
    setBar('sys-mem-bar',j.mem.percent);
    document.getElementById('sys-mem-txt').textContent=j.mem.usedMB+' MB / '+j.mem.totalMB+' MB';
    document.getElementById('sys-mem-avail').textContent=j.mem.availMB+' MB / '+j.mem.cachedMB+' MB';
    document.getElementById('sys-swap-txt').textContent=j.mem.swapTotalMB>0?(j.mem.swapUsedMB+' MB / '+j.mem.swapTotalMB+' MB ('+j.mem.swapPercent+'%)'):'未启用 Swap';
    setBar('sys-swap-bar',j.mem.swapPercent);

    document.getElementById('sys-temp').textContent=j.cpu.tempC>0?(j.cpu.tempC+' °C'):'无传感器';
    document.getElementById('sys-temp').style.color=j.cpu.tempC>=75?'#ef4444':(j.cpu.tempC>=60?'#f59e0b':'#1e293b');
    document.getElementById('sys-temps').textContent=(j.cpu.temps||[]).map(t=>t.name+' '+t.tempC+'°C').join('，')||'-';
    document.getElementById('sys-uptime').textContent=fmtUptime(j.host.uptimeSec);
    document.getElementById('sys-boot').textContent=new Date(j.host.bootTime*1000).toLocaleString();

    document.getElementById('sys-model').textContent=j.host.model;
    document.getElementById('sys-hostname').textContent=j.host.hostname;
    document.getElementById('sys-os').textContent=(j.host.os||'')+' ('+(j.host.kernel||'')+')';
    document.getElementById('sys-arch').textContent=j.host.arch;
    document.getElementById('sys-proctotal').textContent=j.procTotal;

    document.getElementById('sys-cores').innerHTML=(j.cpu.cores||[]).map((c,i)=>
      `<div class="core-box"><div class="frow" style="justify-content:space-between;margin-bottom:5px"><span class="muted">CPU${i}</span><b>${c.toFixed(1)}%</b></div><div class="meter"><div class="meter-fill" style="width:${Math.min(100,c)}%;background:${barCol(c)}"></div></div></div>`
    ).join('');

    document.getElementById('sys-disks-body').innerHTML=(j.disks||[]).map(d=>
      `<tr><td><b>${esc(d.mount)}</b></td><td class="muted">${esc(d.fs)} (${esc(d.type)})</td><td style="min-width:170px"><div class="frow" style="margin:0;flex-wrap:nowrap"><div class="meter"><div class="meter-fill" style="width:${d.percent}%;background:${barCol(d.percent)}"></div></div><span style="width:46px;text-align:right">${d.percent}%</span></div></td><td>${esc(d.avail)} / ${esc(d.size)}</td></tr>`
    ).join('')||'<tr><td colspan="4" class="muted">无磁盘分区数据</td></tr>';
    document.getElementById('sys-lsblk').textContent=j.lsblk||'';

    document.getElementById('sys-nets-body').innerHTML=(j.nets||[]).map(n=>
      `<tr><td><b>${esc(n.iface)}</b></td><td>${(n.ips||[]).map(esc).join('<br>')||'-'}</td><td class="muted">${esc(n.mac)}</td><td>${n.speed>0?n.speed+' Mb/s':'-'}</td><td>${n.up?'<span class="pill ok">已连接</span>':'<span class="pill">未连接</span>'}</td></tr>`
    ).join('')||'<tr><td colspan="5" class="muted">无网络接口数据</td></tr>';

    document.getElementById('sys-svc-body').innerHTML=(j.services||[]).map(s=>
      `<tr><td title="${esc(s.desc)}"><b>${esc(s.unit.replace('.service',''))}</b></td><td>${s.active==='active'?'<span class="pill ok">'+esc(s.sub)+'</span>':'<span class="pill bad">'+esc(s.active)+' / '+esc(s.sub)+'</span>'}</td><td class="muted" style="max-width:260px;overflow:hidden;text-overflow:ellipsis">${esc(s.desc)}</td></tr>`
    ).join('')||'<tr><td colspan="3" class="muted">无数据</td></tr>';

    document.getElementById('sys-docker-body').innerHTML=(j.docker||[]).map(c=>
      `<tr><td><b>${esc(c.name)}</b></td><td>${c.status.indexOf('Up')===0?'<span class="pill ok">'+esc(c.status)+'</span>':'<span class="pill">'+esc(c.status)+'</span>'}</td><td class="muted">${esc(c.image)}</td></tr>`
    ).join('')||'<tr><td colspan="3" class="muted">未运行 Docker 容器或未安装 Docker</td></tr>';

    renderSysProcs();
    document.getElementById('sys-updated').textContent='最后更新：'+new Date().toLocaleTimeString();
  }catch(e){
    document.getElementById('sys-updated').textContent='获取失败：'+e;
  }finally{
    sysLoading=false;
  }
}
function renderSysProcs(){
  if(!sysData)return;
  const sortBy=gv('sys-psort'), q=gv('sys-pq').toLowerCase();
  let list=(sysData.procs||[]).slice();
  if(q){list=list.filter(p=>(p.name+' '+p.cmd+' '+p.pid).toLowerCase().indexOf(q)>=0)}
  list.sort((a,b)=>sortBy==='mem'?b.memMB-a.memMB:b.cpu-a.cpu);
  const stMap={'R':'运行','S':'睡眠','D':'不可中断','T':'停止','Z':'僵尸','I':'空闲'};
  document.getElementById('sys-procs-body').innerHTML=list.slice(0,60).map(p=>
    `<tr><td>${p.pid}</td><td><b>${esc(p.name)}</b></td><td class="muted">${stMap[p.state]||esc(p.state)}</td><td style="color:${p.cpu>=20?'#dc2626':'inherit'};font-weight:${p.cpu>=5?'600':'400'}">${p.cpu.toFixed(1)}%</td><td>${p.memMB.toFixed(1)} MB (${p.memPct.toFixed(1)}%)</td><td class="muted" title="${esc(p.cmd)}" style="max-width:480px;overflow:hidden;text-overflow:ellipsis">${esc(p.cmd)}</td></tr>`
  ).join('')||'<tr><td colspan="6" class="muted">没有匹配的进程</td></tr>';
}
sysLoad();
setInterval(()=>{if(curTab==='sys'&&!document.hidden&&document.getElementById('sys-auto').checked)sysLoad()},5000);
</script>
<script>
const fsState={roots:[],root:'',path:'',entries:[],selected:new Set(),view:'list',order:'asc',previewPath:'',previewList:[],searchMode:false,searchResults:[],loading:false,editorPath:'',editorOrig:'',editorDirty:false};
const fsKindLabel={dir:'DIR',image:'IMG',video:'VID',audio:'AUD',text:'TXT',pdf:'PDF',archive:'ZIP',file:'FILE'};
function fsFmtSize(n){if(n<1024)return n+' B';const u=['KB','MB','GB','TB'];let v=n/1024,k=0;while(v>=1024&&k<3){v/=1024;k++}return v.toFixed(1)+' '+u[k]}
function fsFmtTime(ts){if(!ts)return '-';const d=new Date(ts*1000),p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`}
async function fsJson(url,opt){const r=await fetch(url,opt);const d=await r.json();if(!d.ok)throw new Error(d.error||'请求失败');return d}
async function fsInit(){
  if(fsState.roots.length){if(fsState.path)fsLoad(fsState.path);return}
  try{
    const d=await fsJson('/api/fs/roots');
    fsState.roots=d.roots||[];
    const sel=document.getElementById('fs-root');
    sel.innerHTML=fsState.roots.map(r=>`<option value="${esc(r)}">${esc(r)}</option>`).join('');
    fsState.root=fsState.roots[0]||'/';
    await fsLoad(fsState.root);
  }catch(e){document.getElementById('fs-content').innerHTML=`<div class="fs-empty">${esc(e.message)}</div>`}
}
function fsParams(){
  const p=new URLSearchParams();
  p.set('path',fsState.path);
  p.set('sort',gv('fs-sort')||'name');
  p.set('dir',fsState.order);
  p.set('folders',gv('fs-folders')||'top');
  if(document.getElementById('fs-dot').checked)p.set('dot','1');
  return p.toString();
}
async function fsLoad(path,keepFilter){
  if(!path||fsState.loading)return;
  fsState.loading=true;
  try{
    const p=new URLSearchParams({path:path,sort:gv('fs-sort')||'name',dir:fsState.order,folders:gv('fs-folders')||'top'});
    if(document.getElementById('fs-dot').checked)p.set('dot','1');
    const d=await fsJson('/api/fs/list?'+p.toString());
    fsState.path=d.path;fsState.entries=d.entries||[];fsState.selected.clear();fsState.searchMode=false;
    if(!keepFilter)document.getElementById('fs-filter').value='';
    document.getElementById('fs-path').value=d.path;
    const best=fsState.roots.filter(r=>d.path===r||d.path.startsWith(r+'/')).sort((a,b)=>b.length-a.length)[0];
    if(best){fsState.root=best;sv('fs-root',best)}
    fsCrumb(d.path);fsRender();fsTreeRender();
  }catch(e){document.getElementById('fs-content').innerHTML=`<div class="fs-empty">${esc(e.message)}</div>`;toast(e.message)}
  fsState.loading=false;
}
function fsUp(){if(fsState.path&&fsState.path!=='/'){const p=fsState.path.replace(/\/+$/,'');const i=p.lastIndexOf('/');fsLoad(i>0?p.slice(0,i):'/')}}
function fsCrumb(path){
  const parts=path.split('/').filter(Boolean);
  let cur='';
  fsState.crumbs=['/'];
  const items=[`<a onclick="fsGoCrumb(0)">/</a>`];
  for(const s of parts){cur+='/'+s;fsState.crumbs.push(cur);items.push(`<span class="muted">/</span><a onclick="fsGoCrumb(${fsState.crumbs.length-1})">${esc(s)}</a>`)}
  document.getElementById('fs-crumb').innerHTML=items.join('');
}
function fsGoCrumb(i){fsLoad(fsState.crumbs[i]||'/')}
function fsVisible(){
  const f=(document.getElementById('fs-filter').value||'').toLowerCase();
  const src=fsState.searchMode?fsState.searchResults:fsState.entries;
  return f?src.filter(e=>e.name.toLowerCase().includes(f)):src;
}
function fsRender(){
  const items=fsVisible();
  const box=document.getElementById('fs-content');
  const status=document.getElementById('fs-status');
  if(fsState.searchMode){
    status.innerHTML=`<span>搜索结果：${items.length} 项${fsState.searchTruncated?' (已截断)':''}</span><span>点击名称进入目录或预览</span>`;
  }else{
    let dirs=0,files=0,sz=0;
    for(const e of fsState.entries){if(e.dir)dirs++;else{files++;sz+=e.size}}
    status.innerHTML=`<span>${dirs} 个文件夹 · ${files} 个文件 · 合计 ${fsFmtSize(sz)}</span><span>已选 ${fsState.selected.size} 项 · 支持文本文件新建/编辑</span>`;
  }
  const canEdit=e=>!e.dir&&e.kind==='text'&&e.size<=2097152;
  if(!items.length){box.innerHTML='<div class="fs-empty">没有匹配的文件或目录</div>';return}
  if(fsState.view==='icons'){
    box.innerHTML='<div class="fs-icons">'+items.map((e,idx)=>{
      const sel=fsState.selected.has(e.path)?' sel':'';
      return `<div class="fs-icon-card${sel}" onclick="fsToggleSelIdx(${idx})" ondblclick="fsOpenIdx(${idx})">
        <div class="fs-ico"><span class="fs-badge ${e.kind}">${fsKindLabel[e.kind]||'FILE'}</span></div>
        <div class="fs-cap" title="${esc(e.name)}">${esc(e.name)}</div>
        <div class="fs-sub">${e.dir?'文件夹':fsFmtSize(e.size)}</div>
        ${canEdit(e)?`<div style="margin-top:5px"><button class="secondary small" onclick="event.stopPropagation();fsEdit('${esc(e.path).replace(/'/g,"\\'")}')">编辑</button></div>`:''}
      </div>`
    }).join('')+'</div>';
  }else{
    box.innerHTML='<div class="table-wrap"><table class="fs-table"><thead><tr><th style="width:32px"></th><th>名称</th><th style="width:110px">大小</th><th style="width:140px">修改时间</th><th style="width:70px">类型</th><th style="width:70px">权限</th><th style="width:130px"></th></tr></thead><tbody>'+
    items.map((e,idx)=>{
      const sel=fsState.selected.has(e.path)?' sel':'';
      return `<tr class="${sel}"><td><input type="checkbox" ${sel?'checked':''} onchange="fsToggleSelIdx(${idx},this.checked)"></td>
      <td><div class="fs-name" onclick="fsOpenIdx(${idx})" title="${esc(e.path)}"><span class="fs-badge ${e.kind}">${fsKindLabel[e.kind]||'FILE'}</span><span>${esc(e.name)}</span></div></td>
      <td class="muted">${e.dir?'—':fsFmtSize(e.size)}</td>
      <td class="muted">${fsFmtTime(e.mtime)}</td>
      <td class="muted">${esc(e.kind)}</td>
      <td class="muted">${esc(e.perm)}</td>
      <td>${e.dir?'':(canEdit(e)?`<button class="small" onclick="fsEdit('${esc(e.path).replace(/'/g,"\\'")}')">编辑</button> `:'')+`<button class="secondary small" onclick="fsDownloadIdx(${idx})">下载</button>`}</td></tr>`
    }).join('')+'</tbody></table></div>';
  }
}
function fsToggleSelIdx(i,on){const e=fsVisible()[i];if(!e)return;if(on===undefined)on=!fsState.selected.has(e.path);if(on)fsState.selected.add(e.path);else fsState.selected.delete(e.path);fsRender()}
function fsOpenIdx(i){const e=fsVisible()[i];if(e)fsOpen(e.path,e.dir)}
function fsDownloadIdx(i){const e=fsVisible()[i];if(e)fsDownloadRaw(e.path,true)}
function fsSelectAll(on){fsState.selected.clear();if(on)for(const e of fsVisible())fsState.selected.add(e.path);fsRender()}
function fsOpen(path,dir){if(dir)fsLoad(path);else fsPreview(path)}
function fsToggleOrder(){fsState.order=fsState.order==='asc'?'desc':'asc';document.getElementById('fs-order-btn').textContent=fsState.order==='asc'?'升序':'降序';if(!fsState.searchMode)fsLoad(fsState.path)}
function fsToggleView(){fsState.view=fsState.view==='list'?'icons':'list';document.getElementById('fs-view-btn').textContent=fsState.view==='list'?'图标视图':'列表视图';fsRender()}
function fsFilter(){fsRender()}
function fsDownloadRaw(path,dl){window.location.href='/api/fs/raw?path='+encodeURIComponent(path)+(dl?'&download=1':'')}
async function fsPreview(path){
  fsState.previewPath=path;
  const e=(fsState.searchMode?fsState.searchResults:fsState.entries).find(x=>x.path===path);
  const kind=e?e.kind:'file';
  fsState.previewList=fsVisible().filter(x=>!x.dir&&x.kind===kind).map(x=>x.path);
  document.getElementById('fs-prev-title').textContent=e?e.name:path.split('/').pop();
  const body=document.getElementById('fs-prev-body');
  const raw='/api/fs/raw?path='+encodeURIComponent(path);
  if(kind==='image'){body.innerHTML=`<img src="${raw}" alt="${esc(e?e.name:'')}">`}
  else if(kind==='video'){body.innerHTML=`<video controls preload="metadata" src="${raw}"></video>`}
  else if(kind==='audio'){body.innerHTML=`<audio controls preload="metadata" src="${raw}"></audio>`}
  else if(kind==='pdf'){body.innerHTML=`<iframe src="${raw}"></iframe>`}
  else if(kind==='text'){
    body.innerHTML='<div class="muted">加载中...</div>';
    try{const d=await fsJson('/api/fs/preview?path='+encodeURIComponent(path));body.innerHTML=`<pre>${esc(d.text)}</pre>${d.truncated?`<div class="muted" style="margin-top:6px">文件较大，仅显示前 ${fsFmtSize(d.text.length)} 预览</div>`:''}`}
    catch(err){body.innerHTML=`<div class="fs-empty">${esc(err.message)}</div>`}
  }else{body.innerHTML=`<div class="fs-empty">此类型不支持在线预览，可点击右上角下载</div>`}
  document.getElementById('fs-prev-edit').style.display=(kind==='text'&&e&&e.size<=2097152)?'':'none';
  document.getElementById('fs-preview').style.display='flex';
}
function fsClosePreview(){document.getElementById('fs-preview').style.display='none';const b=document.getElementById('fs-prev-body');b.innerHTML='';fsState.previewPath=''}
function fsPrevFile(step){
  const list=fsState.previewList;if(!list.length)return;
  const i=list.indexOf(fsState.previewPath);const n=(i+step+list.length)%list.length;fsPreview(list[n]);
}
async function fsSearch(){
  const q=(document.getElementById('fs-query').value||'').trim();
  if(!q){document.getElementById('fs-filter').value='';fsState.searchMode=false;fsRender();return}
  try{
    const d=await fsJson('/api/fs/search?path='+encodeURIComponent(fsState.path)+'&q='+encodeURIComponent(q)+'&limit=200');
    fsState.searchMode=true;fsState.searchResults=d.results||[];fsState.searchTruncated=d.truncated;
    fsState.selected.clear();fsRender();toast(`找到 ${fsState.searchResults.length} 项`);
  }catch(e){toast(e.message)}
}
function fsClearSearch(){document.getElementById('fs-query').value='';document.getElementById('fs-filter').value='';fsState.searchMode=false;fsRender()}
async function fsZip(items,label){
  if(!items.length){toast('请先选择文件或文件夹');return}
  try{
    toast('正在生成 ZIP...');
    const r=await fetch('/api/fs/zip',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({dir:fsState.path,items:items})});
    if(!r.ok){const d=await r.json().catch(()=>({error:'打包失败'}));throw new Error(d.error||'打包失败')}
    const blob=await r.blob();
    const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=(label||'download')+'.zip';a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),5000);
  }catch(e){toast(e.message)}
}
function fsZipSelected(){const items=[...fsState.selected].map(p=>p.startsWith(fsState.path+'/')?p.slice(fsState.path.length+1):p.split('/').pop());fsZip(items,fsState.path.split('/').pop()||'download')}
function fsZipCurrent(){fsZip([],fsState.path.split('/').pop()||'download')}
function fsEdInfo(){
  const t=document.getElementById('fs-ed-text').value;
  const lines=t?t.split('\n').length:1;
  document.getElementById('fs-ed-info').textContent=`${new TextEncoder().encode(t).length} 字节 · ${lines} 行${fsState.editorDirty?' · 未保存':''}`;
}
function fsEditorDirty(){
  const t=document.getElementById('fs-ed-text').value;
  fsState.editorDirty=t!==fsState.editorOrig;
  fsEdInfo();
}
async function fsEdit(path){
  try{
    const d=await fsJson('/api/fs/edit?path='+encodeURIComponent(path));
    fsState.editorPath=d.path;fsState.editorOrig=d.text;fsState.editorDirty=false;
    document.getElementById('fs-ed-title').textContent='编辑 · '+d.path.split('/').pop();
    document.getElementById('fs-ed-path').textContent=d.path;
    document.getElementById('fs-ed-text').value=d.text;
    document.getElementById('fs-editor').style.display='flex';
    fsEdInfo();
    setTimeout(()=>document.getElementById('fs-ed-text').focus(),50);
  }catch(e){toast('打开编辑失败：'+e.message)}
}
function fsCloseEditor(){
  if(fsState.editorDirty&&!confirm('有未保存的修改，确定关闭吗？'))return;
  document.getElementById('fs-editor').style.display='none';
  fsState.editorPath='';fsState.editorDirty=false;
}
async function fsSaveEditor(){
  if(!fsState.editorPath)return;
  const text=document.getElementById('fs-ed-text').value;
  try{
    const d=await fsJson('/api/fs/save',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path:fsState.editorPath,text:text})});
    fsState.editorOrig=text;fsState.editorDirty=false;fsEdInfo();
    toast('已保存 '+fsFmtSize(d.size)+(d.backup?'，已自动备份':''));
    if(fsState.path)fsLoad(fsState.path,true);
  }catch(e){toast('保存失败：'+e.message)}
}
function fsNewFile(){
  document.getElementById('fs-new-dir').textContent=fsState.path||'/';
  document.getElementById('fs-new-name').value='';
  document.getElementById('fs-new-text').value='';
  document.getElementById('fs-new-modal').style.display='flex';
  setTimeout(()=>document.getElementById('fs-new-name').focus(),50);
}
function fsCloseNew(){document.getElementById('fs-new-modal').style.display='none'}
async function fsCreateFile(){
  const name=(document.getElementById('fs-new-name').value||'').trim();
  if(!name){toast('请输入文件名');return}
  try{
    const d=await fsJson('/api/fs/new',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({dir:fsState.path,name:name,text:document.getElementById('fs-new-text').value})});
    fsCloseNew();toast('已创建 '+d.path.split('/').pop());
    if(fsState.path)fsLoad(fsState.path,true);
  }catch(e){toast('新建失败：'+e.message)}
}
async function fsTreeRender(){
  const el=document.getElementById('fs-tree');el.innerHTML='<div class="muted" style="padding:6px;font-size:12px">目录树加载中...</div>';
  const roots=fsState.roots.filter(r=>fsState.path===r||fsState.path.startsWith(r+'/'));
  const base=roots.sort((a,b)=>b.length-a.length)[0]||fsState.root;
  if(!base){el.innerHTML='';return}
  try{
    const d=await fsJson('/api/fs/tree?path='+encodeURIComponent(base));
    fsState.treePaths=[base].concat((d.dirs||[]).map(x=>x.path));
    el.innerHTML=fsState.treePaths.map((p,i)=>
      `<div class="fs-tree-item ${fsState.path===p?'active':''}" onclick="fsTreeGo(${i})">${i===0?esc(p):'↳ '+esc((d.dirs||[])[i-1].name)}</div>`
    ).join('');
  }catch(e){el.innerHTML=''}
}
function fsTreeGo(i){if(fsState.treePaths&&fsState.treePaths[i])fsLoad(fsState.treePaths[i])}
document.addEventListener('keydown',e=>{
  if(document.getElementById('fs-editor').style.display==='flex'){
    if(e.key==='Escape')fsCloseEditor();
    else if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'){e.preventDefault();fsSaveEditor()}
    return;
  }
  if(document.getElementById('fs-new-modal').style.display==='flex'){
    if(e.key==='Escape')fsCloseNew();
    return;
  }
  if(document.getElementById('fs-preview').style.display==='flex'){
    if(e.key==='Escape')fsClosePreview();
    else if(e.key==='ArrowLeft')fsPrevFile(-1);
    else if(e.key==='ArrowRight')fsPrevFile(1);
  }
});
</script>
</body>
</html>"###;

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
