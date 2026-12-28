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

// ---------------- WireGuard Server Management ----------------
pub(crate) fn valid_iface(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 15 || !b[0].is_ascii_alphanumeric() { return false; }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
}

pub(crate) fn wg_conf_path(iface: &str) -> String { format!("/etc/wireguard/{}.conf", iface) }
pub(crate) fn wg_svc_name(iface: &str) -> String { format!("wg-quick@{}", iface) }

pub(crate) fn run_cmd_stdin(cmd: &str, args: &[&str], input: &str) -> (bool, String) {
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

pub(crate) fn wg_bin() -> Option<String> { find_bin(&["/usr/bin/wg", "/usr/local/bin/wg"]) }
pub(crate) fn wg_quick_bin() -> Option<String> { find_bin(&["/usr/bin/wg-quick", "/usr/local/bin/wg-quick"]) }

pub(crate) fn wg_gen_keypair() -> Option<(String, String)> {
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

pub(crate) fn wg_pubkey_of(priv_key: &str) -> String {
    if let Some(wg) = wg_bin() {
        let (ok, out) = run_cmd_stdin(&wg, &["pubkey"], &format!("{}\n", priv_key.trim()));
        if ok { return out.lines().next().unwrap_or("").trim().to_string(); }
    }
    String::new()
}

pub(crate) fn valid_wg_key(k: &str) -> bool {
    let t = k.trim();
    (43..=44).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

pub(crate) fn default_route_iface() -> String {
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

pub(crate) fn wg_strip_inline(key: &str, val: &str) -> String {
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
pub(crate) struct WgIface {
    pub(crate) address: String,
    pub(crate) port: String,
    pub(crate) private_key: String,
    pub(crate) dns: String,
    pub(crate) mtu: String,
    pub(crate) post_up: String,
    pub(crate) post_down: String,
    pub(crate) table: String,
    pub(crate) extra: Vec<String>,
}

#[derive(Clone, Default)]
pub(crate) struct WgPeer {
    pub(crate) name: String,
    public_key: String,
    pub(crate) preshared_key: String,
    pub(crate) allowed_ips: String,
    pub(crate) keepalive: String,
}

pub(crate) fn parse_wg_conf(raw: &str) -> (WgIface, Vec<WgPeer>) {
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

pub(crate) fn build_wg_conf(ic: &WgIface, peers: &[WgPeer]) -> String {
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

pub(crate) fn hot_sig(ic: &WgIface) -> String {
    format!("{}|{}|{}|{}|{}|{}|{}|{}|{:?}", ic.address, ic.port, ic.private_key, ic.dns, ic.mtu, ic.post_up, ic.post_down, ic.table, ic.extra)
}

pub(crate) fn validate_wg_fields(ic: &WgIface, peers: &[WgPeer]) -> Result<(), String> {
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

pub(crate) struct WgCandidate { pub(crate) dir: String, pub(crate) path: String, pub(crate) stripped: String }

pub(crate) fn wg_prepare_candidate(iface: &str, content: &str) -> Result<WgCandidate, String> {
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

pub(crate) fn cleanup_candidate(c: &WgCandidate) {
    let _ = fs::remove_file(&c.path);
    let _ = fs::remove_dir_all(&c.dir);
}

pub(crate) fn iface_is_up(iface: &str) -> bool {
    run_cmd("wg", &["show", iface, "private-key"]).0
}

pub(crate) fn write_conf_atomic(path: &str, content: &str) -> Result<(), String> {
    let tmp = format!("{}.tmp_{}", path, std::process::id());
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("写入临时配置失败: {}", e))?;
    let _ = Command::new("chmod").args(["600", &tmp]).status();
    fs::rename(&tmp, path).or_else(|_| fs::write(path, content.as_bytes())).map_err(|e| format!("替换配置文件失败: {}", e))?;
    let _ = Command::new("chmod").args(["600", path]).status();
    Ok(())
}

pub(crate) fn apply_wg_config(iface: &str, content: &str, dry_run: bool, force_restart: bool) -> Result<String, String> {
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

pub(crate) fn build_client_conf(iface: &str, ic: &WgIface, peer: &WgPeer, priv_key: &str, endpoint_host: &str, client_addr: &str, client_allowed: &str, client_dns: &str) -> String {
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

pub(crate) fn suggest_client_ip(ic: &WgIface, peers: &[WgPeer]) -> String {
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

pub(crate) fn peer_to_json(p: &WgPeer, live: Option<&(String, i64, i64, i64)>, now: i64) -> String {
    let (ep, hs, rx, tx) = live.cloned().unwrap_or_else(|| (String::new(), 0, 0, 0));
    let online = hs > 0 && (now - hs) < 180;
    format!(
        "{{\"name\":\"{}\",\"publicKey\":\"{}\",\"presharedKey\":\"{}\",\"allowedIPs\":\"{}\",\"keepalive\":\"{}\",\"endpoint\":\"{}\",\"handshake\":{},\"rx\":{},\"tx\":{},\"online\":{}}}",
        json_esc(&p.name), json_esc(&p.public_key), json_esc(&p.preshared_key), json_esc(&p.allowed_ips), json_esc(&p.keepalive),
        json_esc(&ep), hs, rx, tx, online
    )
}

pub(crate) fn list_wg_confs() -> Vec<String> {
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

pub(crate) fn wg_overview(iface: &str) -> String {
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

pub(crate) fn next_peer_from_body(v: &JVal, existing_peers: &[WgPeer], old_pub: &str, iface_cfg: &WgIface) -> Result<(WgPeer, String, bool), String> {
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

pub(crate) fn handle_wg_api(stream: &mut TcpStream, method: &str, path: &str, query: &str, body: &str) {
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
