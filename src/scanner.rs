use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(unix)]
use std::fs;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use crate::common::*;
use crate::config::*;
use crate::name_discovery::{classify_device, discover_mdns, probe_hosts};
use crate::oui::{is_unicast_mac, vendor_for_mac};

pub(crate) const MAX_HISTORY: usize = 200;
pub(crate) const OFFLINE_AFTER_MISSES: u32 = 4;

// ---------------- Scanning ----------------
#[cfg(unix)]
pub(crate) fn ping_ip(ip: &str) -> bool {
    Command::new("ping")
        .args(["-c", "1", "-W", "1", ip])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false)
}

#[cfg(windows)]
pub(crate) fn ping_ip(ip: &str) -> bool {
    Command::new("ping")
        .args(["-n", "1", "-w", "1000", ip])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map(|s| s.success()).unwrap_or(false)
}

pub(crate) fn tcp_probe(ip: &str) -> bool {
    for p in [80u16, 8080, 22, 443, 5357, 554] {
        if let Ok(addr) = format!("{}:{}", ip, p).parse::<SocketAddr>() {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
                return true;
            }
        }
    }
    false
}

pub(crate) fn parallel_filter(items: Vec<String>, batch: usize, f: fn(&str) -> bool) -> HashSet<String> {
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

/// Accept only 12-digit unicast hardware addresses: exclude broadcast,
/// multicast (IEEE group bit = 1), all-zero and unresolved placeholders.
pub(crate) fn valid_mac(mac: &str) -> bool {
    let has_sep = mac.contains(':') || mac.contains('-');
    if !has_sep { return false; }
    let parts: Vec<&str> = if mac.contains(':') { mac.split(':').collect() }
                           else { mac.split('-').collect() };
    if parts.len() != 6 || !parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
        return false;
    }
    is_unicast_mac(&parts.join(""))
}

fn norm_mac(mac: &str) -> String {
    mac.trim().replace('-', ":").to_lowercase()
}

/// Stable locally-administered pseudo-MAC for hosts reachable over L3 routes
/// (e.g. WireGuard / VPN) where no ARP entry exists on this machine.
fn virtual_mac(ip: &str) -> String {
    let o: Vec<u8> = ip.split('.').filter_map(|s| s.parse::<u8>().ok()).collect();
    if o.len() == 4 {
        format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}", o[0], o[1], o[2], o[3])
    } else {
        format!("02:00:00:00:00:00")
    }
}

#[cfg(unix)]
pub(crate) fn read_arp(subnet: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let prefix = format!("{}.", subnet);
    // Prefer `ip -4 neigh show` (modern Linux: carries reachability state).
    let out = cached_cmd(3000, "ip", &["-4", "neigh", "show"]);
    for line in out.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || !parts[0].starts_with(&prefix) { continue; }
        let state = parts.last().copied().unwrap_or("");
        if !matches!(state, "REACHABLE" | "STALE" | "DELAY" | "PROBE" | "FRESH") { continue; }
        let mut mac = "";
        for i in 0..parts.len().saturating_sub(1) {
            if parts[i] == "lladdr" { mac = parts[i + 1]; break; }
        }
        let mac = norm_mac(mac);
        if valid_mac(&mac) { map.insert(parts[0].to_string(), mac); }
    }
    if !map.is_empty() { return map; }
    // Fallback for minimal images without iproute2.
    if let Ok(content) = fs::read_to_string("/proc/net/arp") {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 { continue; }
            let flags = u32::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let mac = norm_mac(parts[3]);
            if flags & 0x2 != 0 && parts[0].starts_with(&prefix) && valid_mac(&mac) {
                map.insert(parts[0].to_string(), mac);
            }
        }
    }
    map
}

/// Windows `arp -a` format:
///   Internet Address      Physical Address      Type
///   192.168.1.1            aa-bb-cc-dd-ee-ff     dynamic
/// Skip `static` (hand-pinned) and `invalid` rows; non-English Windows type
/// columns are left to the unicast-MAC filter.
#[cfg(windows)]
pub(crate) fn read_arp(subnet: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let prefix = format!("{}.", subnet);
    let out = cached_cmd(3000, "arp", &["-a"]);
    for line in out.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 { continue; }
        let typ = parts[2].to_lowercase();
        if typ == "static" || typ == "invalid" { continue; }
        if !parts[0].starts_with(&prefix) { continue; }
        let mac = norm_mac(parts[1]);
        if valid_mac(&mac) {
            map.insert(parts[0].to_string(), mac);
        }
    }
    map
}

fn detect_local_ip(subnet: &str) -> Option<String> {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect(format!("{}.1:80", subnet)).is_ok() {
            return sock.local_addr().ok().map(|a| a.ip().to_string());
        }
    }
    None
}

#[cfg(unix)]
pub(crate) fn local_net_info(subnet: &str) -> (Option<String>, Option<String>) {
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
    local_ip = detect_local_ip(subnet);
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

#[cfg(windows)]
pub(crate) fn local_net_info(subnet: &str) -> (Option<String>, Option<String>) {
    let local_ip = detect_local_ip(subnet);
    let mut local_mac = None;
    let out = cached_cmd(60000, "getmac", &["/fo", "csv", "/nh"]);
    for line in out.lines() {
        let first = line.split(',').next().unwrap_or("").trim().trim_matches('"');
        let mac = norm_mac(first);
        if valid_mac(&mac) { local_mac = Some(mac); break; }
    }
    (local_ip, local_mac)
}

pub(crate) fn run_scan(st: &Arc<Mutex<AppState>>, data_path: &str, subnet_manual: bool) {
    let subnet = {
        let mut g = st.lock().unwrap();
        if g.scanning { return; }
        g.scanning = true;
        if !subnet_manual {
            if let Some((sub, ip)) = crate::net_detect::detect_lan_subnet() {
                if sub != g.subnet {
                    println!("LAN adapter changed ({}), subnet {} -> {}", ip, g.subnet, sub);
                    g.subnet = sub;
                }
            }
        }
        g.subnet.clone()
    };
    let ips: Vec<String> = (1..=254u8).map(|i| format!("{}.{}", subnet, i)).collect();
    let ping_ok = parallel_filter(ips, 64, ping_ip);
    let arp = read_arp(&subnet);
    let not_ping: Vec<String> = arp.keys().filter(|ip| !ping_ok.contains(*ip)).cloned().collect();
    let tcp_ok = parallel_filter(not_ping, 64, tcp_probe);
    let mut online_ips = ping_ok;
    online_ips.extend(tcp_ok);

    let (self_ip, self_mac) = local_net_info(&subnet);
    if let Some(sip) = &self_ip { online_ips.insert(sip.clone()); }

    // Hostname & service discovery: NetBIOS NBSTAT + feature ports per online
    // host, and one multicast mDNS query, run concurrently.
    let probe_ips: Vec<String> = online_ips.iter().cloned().collect();
    let probe_handle = thread::spawn(move || probe_hosts(&probe_ips));
    let mdns_handle = thread::spawn(discover_mdns);
    let probed = probe_handle.join().unwrap_or_default();
    let mdns = mdns_handle.join().unwrap_or_default();

    let prefix = format!("{}.", subnet);
    for ip in mdns.keys() {
        if ip.starts_with(&prefix) { online_ips.insert(ip.clone()); }
    }
    // ip -> (hostname, mdns_service_type, open feature ports)
    let mut host_info: HashMap<String, (String, String, Vec<u16>)> = HashMap::new();
    for (ip, (name, ports)) in probed {
        host_info.insert(ip, (name, String::new(), ports));
    }
    for (ip, (name, svc_type)) in mdns {
        let entry = host_info.entry(ip).or_insert_with(|| (String::new(), String::new(), Vec::new()));
        if entry.0.is_empty() { entry.0 = name; }
        if !svc_type.is_empty() { entry.1 = svc_type; }
    }

    let mut found: HashMap<String, String> = HashMap::new();
    let mut real_ip_macs: HashMap<String, String> = HashMap::new();
    for ip in &online_ips {
        let mac: Option<String> = if self_ip.as_deref() == Some(ip.as_str()) {
            Some(self_mac.clone().unwrap_or_else(|| virtual_mac(ip)))
        } else {
            arp.get(ip).cloned()
        };
        if let Some(mac) = mac {
            real_ip_macs.insert(ip.clone(), mac.clone());
            found.insert(mac, ip.clone());
        }
    }
    if let (Some(sip), Some(smac)) = (&self_ip, &self_mac) {
        found.insert(smac.clone(), sip.clone());
        real_ip_macs.insert(sip.clone(), smac.clone());
    }
    // Only synthesize a virtual MAC for online hosts that truly lack an ARP entry.
    for ip in &online_ips {
        if !real_ip_macs.contains_key(ip) {
            found.insert(virtual_mac(ip), ip.clone());
        }
    }

    let now = now_ts();
    let produced = {
        let mut g = st.lock().unwrap();
        let before: BTreeMap<String, (bool, String, String)> = g.devices.iter()
            .map(|(mac, d)| (mac.clone(), (d.online, d.ip.clone(), d.name.clone()))).collect();
        for (mac, ip) in &found {
            let is_self = self_mac.as_deref() == Some(mac.as_str())
                || self_ip.as_deref() == Some(ip.as_str());
            let entry = g.devices.entry(mac.clone()).or_insert_with(|| Device::new(mac.clone(), ip.clone(), now, is_self));
            let vendor = vendor_for_mac(mac);
            let info = host_info.get(ip);
            let hostname = info.map(|x| x.0.clone()).unwrap_or_default();
            let svc_type = info.map(|x| x.1.as_str()).unwrap_or("");
            let ports = info.map(|x| x.2.as_slice()).unwrap_or(&[]);
            entry.hostname = hostname.clone();
            entry.device_type = if !svc_type.is_empty() {
                svc_type.to_string()
            } else {
                classify_device(&vendor, &hostname, ports)
            };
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
        let stale_prefix = format!("{}.", subnet);
        let mut prune: Vec<String> = Vec::new();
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
            // Drop stale IP-derived virtual MACs once a real MAC is known for
            // that IP, or when they belong to a previous subnet.
            if mac.starts_with("02:00:")
                && (!found.contains_key(mac) || !dev.ip.starts_with(&stale_prefix)) {
                prune.push(mac.clone());
            }
        }
        for mac in prune { g.devices.remove(&mac); }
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
        let produced = crate::events::detect_events(&mut g, &before, now);
        crate::events::save_alert_state(&g.alerts, data_path);
        produced
    };
    crate::events::deliver_events(Arc::clone(st), produced, data_path);
}
