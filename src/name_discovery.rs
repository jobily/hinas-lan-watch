//! Zero-dependency hostname discovery (NetBIOS NBSTAT + mDNS/DNS-SD) and
//! device classification. Inspired by LAN-Orangutan's scanner design.
//!
//! Both probes use plain UDP sockets with short deadlines and bounded
//! concurrency, so a scan never stalls on silent hosts.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

// ---------------- NetBIOS NBSTAT ----------------

const NETBIOS_TIMEOUT_MS: u64 = 450;

/// Standard node-status request for wildcard name "*" (type NBSTAT, class IN).
fn nbstat_query() -> Vec<u8> {
    let mut pkt = vec![
        0x00, 0x00, // transaction id
        0x00, 0x00, // flags: standard query
        0x00, 0x01, // questions: 1
        0x00, 0x00, // answers
        0x00, 0x00, // authority
        0x00, 0x00, // additional
        0x20,       // name length (32 encoded chars)
        b'C', b'K', // '*' (0x2A) first-level encoded
    ];
    pkt.extend_from_slice(&[b'A'; 30]); // 15 NUL bytes encoded
    pkt.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]); // terminator, NBSTAT, IN
    pkt
}

/// Ask a host for its NetBIOS workstation name. No privileges required.
pub(crate) fn netbios_name(ip: &str) -> String {
    let Ok(addr) = format!("{}:137", ip).parse::<SocketAddr>() else { return String::new() };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return String::new() };
    let timeout = Duration::from_millis(NETBIOS_TIMEOUT_MS);
    if sock.set_read_timeout(Some(timeout)).is_err() { return String::new(); }
    if sock.send_to(&nbstat_query(), addr).is_err() { return String::new(); }
    let mut buf = [0u8; 1024];
    let Ok((n, _)) = sock.recv_from(&mut buf) else { return String::new() };
    parse_nbstat_name(&buf[..n])
}

fn parse_nbstat_name(resp: &[u8]) -> String {
    if resp.len() < 12 { return String::new(); }
    let ancount = (resp[6] as usize) << 8 | (resp[7] as usize);
    if ancount == 0 { return String::new(); }
    let mut pos = 12usize;
    if resp[pos] & 0xC0 == 0xC0 {
        pos += 2; // compression pointer
    } else {
        pos += 1 + resp[pos] as usize + 1; // length + encoded name + terminator
    }
    pos += 10; // type(2) + class(2) + ttl(4) + rdlength(2)
    if pos >= resp.len() { return String::new(); }
    let num_names = resp[pos] as usize;
    pos += 1;
    for _ in 0..num_names {
        if pos + 18 > resp.len() { break; }
        let suffix = resp[pos + 15];
        let flags = (resp[pos + 16] as u16) << 8 | (resp[pos + 17] as u16);
        let group = flags & 0x8000 != 0;
        if suffix == 0x00 && !group {
            let raw = &resp[pos..pos + 15];
            let name = std::str::from_utf8(raw).unwrap_or("").trim_end_matches(|c| c == ' ' || c == '\0');
            if !name.is_empty() && name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return name.to_string();
            }
        }
        pos += 18;
    }
    String::new()
}

// ---------------- mDNS / DNS-SD ----------------

const MDNS_WINDOW_MS: u64 = 1800;
const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;
const QTYPE_SRV: u16 = 33;

const MDNS_SERVICES: &[&str] = &[
    "_services._dns-sd._udp.local",
    "_ipp._tcp.local",
    "_ipps._tcp.local",
    "_printer._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_spotify-connect._tcp.local",
    "_sonos._tcp.local",
    "_hap._tcp.local",
    "_ssh._tcp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",
    "_companion-link._tcp.local",
    "_apple-mobdev2._tcp.local",
    "_http._tcp.local",
    "_workstation._tcp.local",
];

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        if label.is_empty() { continue; }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn build_mdns_query(name: &str) -> Vec<u8> {
    let mut pkt = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    pkt.extend_from_slice(&encode_dns_name(name));
    pkt.extend_from_slice(&[0, QTYPE_PTR as u8, 0x80, 0x01]); // PTR, QU bit + IN
    pkt
}

fn decode_dns_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        if off >= msg.len() { return None; }
        let b = msg[off];
        if b == 0x00 {
            off += 1;
            break;
        }
        if b & 0xC0 == 0xC0 {
            if off + 1 >= msg.len() { return None; }
            if next.is_none() { next = Some(off + 2); }
            jumps += 1;
            if jumps > 20 { return None; }
            off = ((b & 0x3F) as usize) << 8 | (msg[off + 1] as usize);
            continue;
        }
        let len = b as usize;
        off += 1;
        if off + len > msg.len() { return None; }
        labels.push(String::from_utf8_lossy(&msg[off..off + len]).into_owned());
        off += len;
    }
    Some((labels.join("."), next.unwrap_or(off)))
}

fn parse_mdns_packet(msg: &[u8], a: &mut HashMap<String, String>,
                     srv: &mut HashMap<String, String>, ptrs: &mut Vec<(String, String)>) {
    if msg.len() < 12 { return; }
    let qd = ((msg[4] as usize) << 8 | (msg[5] as usize)).min(64);
    let total = ((msg[6] as usize) << 8 | (msg[7] as usize))
        + ((msg[8] as usize) << 8 | (msg[9] as usize))
        + ((msg[10] as usize) << 8 | (msg[11] as usize));
    let mut off = 12usize;
    for _ in 0..qd {
        let Some((_, no)) = decode_dns_name(msg, off) else { return };
        if no + 4 > msg.len() { return; }
        off = no + 4;
    }
    for _ in 0..total.min(256) {
        let Some((name, no)) = decode_dns_name(msg, off) else { return };
        off = no;
        if off + 10 > msg.len() { return; }
        let rtype = (msg[off] as u16) << 8 | (msg[off + 1] as u16);
        let rdlen = (msg[off + 8] as usize) << 8 | (msg[off + 9] as usize);
        off += 10;
        if off + rdlen > msg.len() { return; }
        let rdata = &msg[off..off + rdlen];
        match rtype {
            QTYPE_A if rdata.len() == 4 => {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string();
                a.insert(name, ip);
            }
            QTYPE_PTR => {
                if let Some((target, _)) = decode_dns_name(msg, off) {
                    ptrs.push((name, target));
                }
            }
            QTYPE_SRV if rdlen > 6 => {
                if let Some((target, _)) = decode_dns_name(msg, off + 6) {
                    srv.insert(name, target);
                }
            }
            _ => {}
        }
        off += rdlen;
    }
}

fn clean_mdns_name(host: &str) -> String {
    host.trim_end_matches('.')
        .trim_end_matches(".local")
        .trim_end_matches('.')
        .to_string()
}

fn mdns_type_for_service(service: &str) -> Option<&'static str> {
    let label = service.split('.').next().unwrap_or("");
    match label {
        "_ipp" | "_ipps" | "_printer" | "_pdl-datastream" => Some("printer"),
        "_airplay" | "_raop" | "_googlecast" | "_spotify-connect" | "_sonos" => Some("media_player"),
        "_hap" | "_homekit" | "_hue" => Some("iot"),
        "_ssh" | "_sftp-ssh" | "_smb" | "_afpovertcp" | "_nfs" | "_workstation" => Some("server"),
        "_apple-mobdev2" | "_companion-link" => Some("phone"),
        _ => None,
    }
}

/// One-shot mDNS service query: send PTR queries with unicast-response bit,
/// listen briefly on an ephemeral port, return IP -> (hostname, device_type).
pub(crate) fn discover_mdns() -> HashMap<String, (String, String)> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return HashMap::new() };
    let dst = match "224.0.0.251:5353".parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => return HashMap::new(),
    };
    for svc in MDNS_SERVICES {
        let _ = sock.send_to(&build_mdns_query(svc), dst);
    }
    if sock.set_read_timeout(Some(Duration::from_millis(MDNS_WINDOW_MS))).is_err() {
        return HashMap::new();
    }
    let mut a: HashMap<String, String> = HashMap::new();
    let mut srv: HashMap<String, String> = HashMap::new();
    let mut ptrs: Vec<(String, String)> = Vec::new();
    let mut buf = [0u8; 9000];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => parse_mdns_packet(&buf[..n], &mut a, &mut srv, &mut ptrs),
            Err(_) => break,
        }
    }
    let mut instance_type: HashMap<String, &'static str> = HashMap::new();
    for (service, instance) in &ptrs {
        if let Some(t) = mdns_type_for_service(service) {
            instance_type.insert(instance.clone(), t);
        }
    }
    let mut host_type: HashMap<String, &'static str> = HashMap::new();
    for (instance, host) in &srv {
        if let Some(t) = instance_type.get(instance) {
            host_type.insert(host.clone(), *t);
        }
    }
    let mut out: HashMap<String, (String, String)> = HashMap::new();
    for (host, ip) in a {
        let name = clean_mdns_name(&host);
        let typ = host_type.get(&host).copied().unwrap_or("");
        out.insert(ip, (name, typ.to_string()));
    }
    out
}

// ---------------- Device classification ----------------

const FEATURE_PORTS: &[u16] = &[9100, 631, 515, 62078, 32400, 8096, 5000, 5001, 548];

pub(crate) fn probe_feature_ports(ip: &str) -> Vec<u16> {
    let mut open = Vec::new();
    for &p in FEATURE_PORTS {
        if let Ok(addr) = format!("{}:{}", ip, p).parse::<SocketAddr>() {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(180)).is_ok() {
                open.push(p);
            }
        }
    }
    open
}

fn match_rules(s: &str, rules: &[(&[&str], &str)]) -> String {
    let lower = s.to_lowercase();
    for (needles, typ) in rules {
        if needles.iter().any(|n| lower.contains(n)) {
            return typ.to_string();
        }
    }
    String::new()
}

/// Classify a device as one of: phone, computer, printer, tv, media_player,
/// router, server, iot, console, or "" (unknown). Hostname is the strongest
/// signal, then definitive ports, then MAC vendor, then indicative ports.
pub(crate) fn classify_device(vendor: &str, hostname: &str, ports: &[u16]) -> String {
    let by_host = match_rules(hostname, &[
        (&["xbox", "playstation", "ps4", "ps5", "nintendo"], "console"),
        (&["appletv", "apple-tv", "firetv", "fire-tv", "roku", "chromecast", "shield", "plex", "kodi", "sonos"], "media_player"),
        (&["printer", "officejet", "laserjet", "deskjet", "envy", "mfc", "brother", "epson", "canon", "-hp"], "printer"),
        (&["iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "-phone"], "phone"),
        (&["macbook", "imac", "-mac", "desktop-", "laptop", "thinkpad", "surface", "-pc", "windows"], "computer"),
        (&["bravia", "vizio", "webos", "samsungtv", "-tv", "smarttv"], "tv"),
        (&["router", "gateway", "unifi", "ubnt", "openwrt", "dd-wrt", "eero", "orbi", "-ap", "accesspoint", "gl-inet", "glinet"], "router"),
        (&["nas", "synology", "diskstation", "qnap", "truenas", "raspberrypi", "raspberry", "pihole", "pi-hole", "proxmox", "server", "ubuntu", "debian"], "server"),
        (&["esp32", "esp8266", "esp-", "shelly", "sonoff", "tasmota", "tuya", "nest", "ring", "wyze", "-hue", "smartthings", "echo", "alexa"], "iot"),
    ]);
    if !by_host.is_empty() { return by_host; }

    for &p in ports {
        match p {
            9100 | 631 | 515 => return "printer".to_string(),
            62078 => return "phone".to_string(),
            _ => {}
        }
    }
    let by_vendor = match_rules(vendor, &[
        (&["hewlett packard ent", "aruba"], "router"),
        (&["canon", "epson", "brother", "lexmark", "xerox", "kyocera", "ricoh", "hewlett-packard", "hp inc"], "printer"),
        (&["ubiquiti", "tp-link", "netgear", "d-link", "mikrotik", "cisco", "juniper", "ruckus", "zyxel", "meraki", "eero", "gl technologies", "gl-inet"], "router"),
        (&["synology", "qnap", "raspberry pi", "western digital", "supermicro"], "server"),
        (&["roku", "sonos", "google, inc"], "media_player"),
        (&["vizio", "tcl", "hisense", "skyworth"], "tv"),
        (&["espressif", "tuya", "shelly", "sonoff", "signify", "philips lighting", "wyze", "ecobee", "particle"], "iot"),
        (&["nintendo", "sony interactive"], "console"),
        (&["intel", "dell", "lenovo", "asustek", "micro-star", "gigabyte", "framework", "apple"], "computer"),
    ]);
    if !by_vendor.is_empty() { return by_vendor; }

    for &p in ports {
        match p {
            32400 | 8096 => return "media_player".to_string(),
            5000 | 5001 | 548 => return "server".to_string(),
            _ => {}
        }
    }
    String::new()
}

/// Per-IP NetBIOS + feature-port probe, bounded concurrency.
/// Returns IP -> (hostname, open feature ports).
pub(crate) fn probe_hosts(ips: &[String]) -> HashMap<String, (String, Vec<u16>)> {
    let mut out = HashMap::new();
    for chunk in ips.chunks(16) {
        let handles: Vec<_> = chunk.iter().map(|ip| {
            let ip = ip.clone();
            thread::spawn(move || {
                let name = netbios_name(&ip);
                let ports = probe_feature_ports(&ip);
                (ip, name, ports)
            })
        }).collect();
        for h in handles {
            if let Ok((ip, name, ports)) = h.join() {
                out.insert(ip, (name, ports));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nbstat_extracts_unique_workstation_name() {
        let mut resp = vec![0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        resp.extend_from_slice(&[0xC0, 0x0C]); // compressed answer name
        resp.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0, 0, 20]); // NBSTAT, IN, ttl, rdlen
        resp.push(2); // number of names
        let mut entry = |name: &str, suffix: u8, flags: u16| {
            let mut v = [0u8; 15];
            let bytes = name.as_bytes();
            v[..bytes.len()].copy_from_slice(bytes);
            resp.extend_from_slice(&v);
            resp.push(suffix);
            resp.extend_from_slice(&flags.to_be_bytes());
        };
        entry("WORKGROUP", 0x20, 0x8000); // group name, skip
        entry("DESKTOP-PC1", 0x00, 0x0000); // unique workstation
        assert_eq!(parse_nbstat_name(&resp), "DESKTOP-PC1");
    }

    #[test]
    fn dns_name_decodes_compression_pointer() {
        let msg = b"\x03nas\x05local\x00\xc0\x00";
        let (name, next) = decode_dns_name(msg, 11).unwrap();
        assert_eq!(name, "nas.local");
        assert_eq!(next, 13);
    }

    #[test]
    fn parse_mdns_a_ptr_srv_records() {
        let mut msg = vec![0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
        // A: nas.local -> 192.168.1.10
        msg.extend_from_slice(&encode_dns_name("nas.local"));
        msg.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 168, 1, 10]);
        // PTR: _smb._tcp.local -> NAS._smb._tcp.local
        msg.extend_from_slice(&encode_dns_name("_smb._tcp.local"));
        msg.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 0]);
        let ptr_target = encode_dns_name("NAS._smb._tcp.local");
        msg.extend_from_slice(&(ptr_target.len() as u16).to_be_bytes());
        msg.extend_from_slice(&ptr_target);
        // SRV: NAS._smb._tcp.local -> nas.local
        msg.extend_from_slice(&ptr_target);
        let srv_target = encode_dns_name("nas.local");
        let rdlen = 6 + srv_target.len();
        msg.extend_from_slice(&[0, 33, 0, 1, 0, 0, 0, 0]);
        msg.extend_from_slice(&(rdlen as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0, 0x01, 0xBD]); // priority, weight, port 445
        msg.extend_from_slice(&srv_target);

        let mut a = HashMap::new();
        let mut srv = HashMap::new();
        let mut ptrs = Vec::new();
        parse_mdns_packet(&msg, &mut a, &mut srv, &mut ptrs);
        assert_eq!(a.get("nas.local").map(String::as_str), Some("192.168.1.10"));
        assert_eq!(srv.get("NAS._smb._tcp.local").map(String::as_str), Some("nas.local"));
        assert_eq!(ptrs.len(), 1);
        assert_eq!(mdns_type_for_service(&ptrs[0].0), Some("server"));
    }

    #[test]
    fn classify_uses_hostname_then_ports_then_vendor() {
        assert_eq!(classify_device("Apple, Inc.", "My-iPhone", &[]), "phone");
        assert_eq!(classify_device("Micro-Star INTL", "DESKTOP-PC", &[631]), "computer");
        assert_eq!(classify_device("Unknown", "", &[9100]), "printer");
        assert_eq!(classify_device("Unknown", "", &[62078]), "phone");
        assert_eq!(classify_device("Micro-Star INTL", "ASGOD-SERVER", &[]), "server");
        assert_eq!(classify_device("Dell Inc.", "", &[]), "computer");
        assert_eq!(classify_device("Unknown", "esp32-livingroom", &[]), "iot");
        assert_eq!(classify_device("Unknown", "", &[32400]), "media_player");
    }
}
