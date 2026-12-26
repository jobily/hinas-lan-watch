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
    title: String,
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

    if path.starts_with("/api/frp/") {
        handle_frp_api(&mut stream, method.as_str(), &path, &body_str);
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
  <button type="button" class="tab active" id="tab-btn-dev" onclick="switchTab('dev')">设备监控</button>
  <button type="button" class="tab" id="tab-btn-frp" onclick="switchTab('frp')">FRP 配置</button>
</nav>
<main id="view-devices">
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
let frpData=null, frpStatus=null, curTab='dev';
function gv(id){return document.getElementById(id).value}
function sv(id,v){document.getElementById(id).value=(v===undefined||v===null?'':v)}
function switchTab(t){
  curTab=t;
  document.getElementById('view-devices').style.display=t==='dev'?'':'none';
  document.getElementById('view-frp').style.display=t==='frp'?'':'none';
  document.getElementById('tab-btn-dev').className='tab'+(t==='dev'?' active':'');
  document.getElementById('tab-btn-frp').className='tab'+(t==='frp'?' active':'');
  if(t==='frp'){frpReloadOverview();frpLoadStatus(true)}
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
