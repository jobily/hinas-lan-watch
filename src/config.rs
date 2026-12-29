use std::collections::BTreeMap;
use std::fs;
use std::net::UdpSocket;
use crate::common::*;

// ---------------- Model ----------------
#[derive(Clone)]
pub(crate) struct Session {
    pub(crate) ip: String,
    pub(crate) start: i64,
    pub(crate) end: i64, // 0 = still online
}

impl Session {
    pub(crate) fn to_json(&self) -> String {
        format!("{{\"ip\":\"{}\",\"start\":{},\"end\":{}}}", json_esc(&self.ip), self.start, self.end)
    }
    pub(crate) fn from_json(v: &JVal) -> Option<Self> {
        Some(Self {
            ip: v.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            start: v.get("start").and_then(|x| x.as_i64()).unwrap_or(0),
            end: v.get("end").and_then(|x| x.as_i64()).unwrap_or(0),
        })
    }
}

#[derive(Clone)]
pub(crate) struct Device {
    pub(crate) mac: String,
    pub(crate) name: String,
    pub(crate) ip: String,
    pub(crate) online: bool,
    pub(crate) is_self: bool,
    pub(crate) first_seen: i64,
    pub(crate) last_seen: i64,
    pub(crate) current_start: i64,
    pub(crate) last_offline: i64,
    pub(crate) miss_count: u32,
    pub(crate) history: Vec<Session>,
}

impl Device {
    pub(crate) fn new(mac: String, ip: String, now: i64, is_self: bool) -> Self {
        Self {
            mac, name: String::new(), ip, online: false, is_self,
            first_seen: now, last_seen: now, current_start: 0, last_offline: 0, miss_count: 0, history: Vec::new(),
        }
    }
    pub(crate) fn to_json(&self) -> String {
        let hist: Vec<String> = self.history.iter().map(|s| s.to_json()).collect();
        format!(
            "{{\"mac\":\"{}\",\"name\":\"{}\",\"vendor\":\"{}\",\"ip\":\"{}\",\"online\":{},\"is_self\":{},\"first_seen\":{},\"last_seen\":{},\"current_start\":{},\"last_offline\":{},\"miss_count\":{},\"history\":[{}]}}",
            json_esc(&self.mac), json_esc(&self.name), json_esc(&guess_vendor(&self.mac)), json_esc(&self.ip),
            self.online, self.is_self, self.first_seen, self.last_seen, self.current_start, self.last_offline,
            self.miss_count, hist.join(",")
        )
    }
    pub(crate) fn from_json(v: &JVal) -> Option<Self> {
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

pub(crate) struct AppState {
    pub(crate) devices: BTreeMap<String, Device>,
    pub(crate) last_scan: i64,
    pub(crate) scanning: bool,
    pub(crate) scan_count: u64,
    pub(crate) subnet: String,
    pub(crate) subnet_pinned: bool,
    pub(crate) interval: u64,
}

impl AppState {
    pub(crate) fn to_json(&self) -> String {
        let devs: Vec<String> = self.devices.values().map(|d| d.to_json()).collect();
        format!(
            "{{\"now\":{},\"last_scan\":{},\"scanning\":{},\"scan_count\":{},\"subnet\":\"{}\",\"subnet_pinned\":{},\"interval\":{},\"devices\":[{}]}}",
            now_ts(), self.last_scan, self.scanning, self.scan_count, json_esc(&self.subnet),
            self.subnet_pinned, self.interval, devs.join(",")
        )
    }
}

pub(crate) fn load_state(path: &str) -> BTreeMap<String, Device> {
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

pub(crate) fn save_state(st: &AppState, path: &str) {
    let json = st.to_json();
    let tmp = format!("{}.tmp", path);
    if fs::write(&tmp, json.as_bytes()).is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

/// Return a subnet explicitly pinned via the Web UI (`subnet_pinned: true`).
pub(crate) fn load_subnet(path: &str) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let v = parse_json(&content)?;
    if !v.get("subnet_pinned").and_then(|x| x.as_bool()).unwrap_or(false) { return None; }
    let s = v.get("subnet")?.as_str()?.trim().to_string();
    if valid_subnet(&s) { Some(s) } else { None }
}

/// Validate a /24 prefix written as `a.b.c`.
pub(crate) fn valid_subnet(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}

/// Guess the /24 of the default-route interface (works with VPN / multi-NIC hosts).
pub(crate) fn detect_default_subnet() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip().to_string();
    let o: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if o.len() != 4 { return None; }
    if o[0] == 0 || o[0] == 127 || (o[0] == 169 && o[1] == 254) { return None; }
    Some(format!("{}.{}.{}", o[0], o[1], o[2]))
}

pub(crate) fn guess_vendor(mac: &str) -> String {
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


pub(crate) struct Config {
    pub(crate) port: u16,
    pub(crate) subnet: String,
    pub(crate) interval: u64,
    pub(crate) data: String,
    pub(crate) title: String,
    pub(crate) fs_root: String,
}

pub(crate) fn state_path_default() -> String {
    #[cfg(windows)]
    {
        let base = std::env::current_exe().ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(std::env::temp_dir);
        base.join("state.json").to_string_lossy().into_owned()
    }
    #[cfg(not(windows))]
    {
        "/mnt/sda1/lan_watch/state.json".to_string()
    }
}
