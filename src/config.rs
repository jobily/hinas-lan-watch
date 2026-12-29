use std::collections::BTreeMap;
use std::fs;
use crate::common::*;
use crate::events::AlertState;
use crate::oui::{mac_kind, vendor_for_mac};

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
    pub(crate) hostname: String,
    pub(crate) device_type: String,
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
            mac, name: String::new(), hostname: String::new(), device_type: String::new(),
            ip, online: false, is_self,
            first_seen: now, last_seen: now, current_start: 0, last_offline: 0, miss_count: 0, history: Vec::new(),
        }
    }
    pub(crate) fn to_json(&self) -> String {
        let hist: Vec<String> = self.history.iter().map(|s| s.to_json()).collect();
        format!(
            "{{\"mac\":\"{}\",\"name\":\"{}\",\"hostname\":\"{}\",\"device_type\":\"{}\",\"vendor\":\"{}\",\"mac_kind\":\"{}\",\"ip\":\"{}\",\"online\":{},\"is_self\":{},\"first_seen\":{},\"last_seen\":{},\"current_start\":{},\"last_offline\":{},\"miss_count\":{},\"history\":[{}]}}",
            json_esc(&self.mac), json_esc(&self.name), json_esc(&self.hostname), json_esc(&self.device_type),
            json_esc(&vendor_for_mac(&self.mac)), mac_kind(&self.mac).as_str(), json_esc(&self.ip),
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
            hostname: v.get("hostname").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            device_type: v.get("device_type").and_then(|x| x.as_str()).unwrap_or("").to_string(),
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
    pub(crate) interval: u64,
    pub(crate) alerts: AlertState,
}

impl AppState {
    pub(crate) fn to_json(&self) -> String {
        let devs: Vec<String> = self.devices.values().map(|d| d.to_json()).collect();
        format!(
            "{{\"now\":{},\"last_scan\":{},\"scanning\":{},\"scan_count\":{},\"subnet\":\"{}\",\"interval\":{},\"alerts\":{},\"devices\":[{}]}}",
            now_ts(), self.last_scan, self.scanning, self.scan_count, json_esc(&self.subnet), self.interval,
            self.alerts.summary_json(), devs.join(",")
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

pub(crate) struct Config {
    pub(crate) port: u16,
    pub(crate) subnet: String,
    pub(crate) subnet_manual: bool,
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
