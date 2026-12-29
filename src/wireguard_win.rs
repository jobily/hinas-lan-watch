//! Windows WireGuard client (tunnel) management.
//!
//! Manages tunnel configurations under WireGuard's Data\\Configurations folder,
//! uses `wg.exe` for key generation and live interface status, and controls
//! `WireGuardTunnel$<name>` services plus `wireguard.exe` tunnel installation.

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::common::*;
use crate::win_svc;

#[derive(Clone, Default)]
struct WgWinIface {
    address: String,
    private_key: String,
    dns: String,
    mtu: String,
    extra: Vec<String>,
}

#[derive(Clone, Default)]
struct WgWinPeer {
    name: String,
    public_key: String,
    preshared_key: String,
    allowed_ips: String,
    endpoint: String,
    keepalive: String,
}

impl WgWinPeer {
    fn to_json(&self, live: Option<&(String, String)>) -> String {
        let (rx, tx) = live.cloned().unwrap_or_default();
        format!(
            "{{\"name\":\"{}\",\"publicKey\":\"{}\",\"presharedKey\":\"{}\",\"allowedIPs\":\"{}\",\"endpoint\":\"{}\",\"keepalive\":\"{}\",\"rx\":\"{}\",\"tx\":\"{}\",\"live\":{}}}",
            json_esc(&self.name), json_esc(&self.public_key), json_esc(&self.preshared_key),
            json_esc(&self.allowed_ips), json_esc(&self.endpoint), json_esc(&self.keepalive),
            json_esc(&rx), json_esc(&tx), live.is_some()
        )
    }
}

fn valid_iface(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 31 || !b[0].is_ascii_alphanumeric() { return false; }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
}

fn valid_wg_key(k: &str) -> bool {
    let t = k.trim();
    (43..=44).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

fn wg_dir() -> PathBuf {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    for base in [pf, pf86] {
        let dir = Path::new(&base).join("WireGuard").join("Data").join("Configurations");
        if dir.is_dir() { return dir; }
        let wg_exe = Path::new(&base).join("WireGuard").join("wg.exe");
        if wg_exe.is_file() { return dir; }
    }
    Path::new(r"C:\Program Files\WireGuard\Data\Configurations").to_path_buf()
}

fn wg_exe() -> String {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    for base in [pf, pf86] {
        let p = Path::new(&base).join("WireGuard").join("wg.exe");
        if p.is_file() { return p.to_string_lossy().into_owned(); }
    }
    String::new()
}

fn wireguard_exe() -> String {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
    for base in [pf, pf86] {
        let p = Path::new(&base).join("WireGuard").join("wireguard.exe");
        if p.is_file() { return p.to_string_lossy().into_owned(); }
    }
    String::new()
}

fn svc_name(iface: &str) -> String { format!("WireGuardTunnel${}", iface) }

fn sc_query(svc: &str) -> (bool, bool) {
    let (exists, active, _, _) = win_svc::svc_info(svc);
    (exists, active)
}

fn sc_start_type(svc: &str) -> String { win_svc::svc_info(svc).2 }

fn list_tunnels() -> Vec<String> {
    let mut map: BTreeMap<String, ()> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(wg_dir()) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            for suffix in [".conf", ".conf.dpapi"] {
                if let Some(base) = name.strip_suffix(suffix) {
                    if valid_iface(base) { map.insert(base.to_string(), ()); }
                }
            }
        }
    }
    // Also include installed WireGuardTunnel$ services whose config may be encrypted
    for full in win_svc::svc_names_with_prefix("WireGuardTunnel$") {
        if let Some(name) = full.strip_prefix("WireGuardTunnel$") {
            if valid_iface(name) { map.insert(name.to_string(), ()); }
        }
    }
    map.into_keys().collect()
}

fn strip_inline_comment(val: &str) -> String {
    let v = val.trim();
    let bytes = v.as_bytes();
    for i in 1..bytes.len() {
        if (bytes[i] == b'#' || bytes[i] == b';') && bytes[i - 1].is_ascii_whitespace() {
            return v[..i].trim().to_string();
        }
    }
    v.to_string()
}

fn parse_client_conf(raw: &str) -> (WgWinIface, Vec<WgWinPeer>) {
    let mut ic = WgWinIface::default();
    let mut peers: Vec<WgWinPeer> = Vec::new();
    let mut section = String::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() { continue; }
        if t.starts_with('[') && t.ends_with(']') {
            section = t[1..t.len() - 1].trim().to_lowercase();
            if section == "peer" { peers.push(WgWinPeer::default()); }
            continue;
        }
        if section == "peer" {
            if let Some(rest) = t.strip_prefix("# Name:").or_else(|| t.strip_prefix("# name:")) {
                if let Some(p) = peers.last_mut() { p.name = rest.trim().to_string(); }
                continue;
            }
        }
        if t.starts_with('#') || t.starts_with(';') { continue; }
        if let Some((k, v)) = t.split_once('=') {
            let key = k.trim().to_lowercase();
            let val = strip_inline_comment(v);
            if section == "interface" {
                match key.as_str() {
                    "address" => ic.address = val,
                    "privatekey" => ic.private_key = val,
                    "dns" => ic.dns = val,
                    "mtu" => ic.mtu = val,
                    _ => ic.extra.push(format!("{} = {}", k.trim(), val)),
                }
            } else if section == "peer" {
                if let Some(p) = peers.last_mut() {
                    match key.as_str() {
                        "publickey" => p.public_key = val,
                        "presharedkey" => p.preshared_key = val,
                        "allowedips" => p.allowed_ips = val,
                        "endpoint" => p.endpoint = val,
                        "persistentkeepalive" => p.keepalive = val,
                        _ => {}
                    }
                }
            }
        }
    }
    (ic, peers)
}

fn validate_client_conf(raw: &str) -> Result<(), String> {
    let (ic, peers) = parse_client_conf(raw);
    if ic.private_key.is_empty() && ic.address.is_empty() && peers.is_empty() {
        return Err("配置文件内容为空或格式不正确（需包含 [Interface] / [Peer] 段）".to_string());
    }
    if !ic.private_key.is_empty() && !valid_wg_key(&ic.private_key) {
        return Err("[Interface] PrivateKey 不是有效的 44 位 base64 密钥".to_string());
    }
    for (i, p) in peers.iter().enumerate() {
        if !valid_wg_key(&p.public_key) {
            return Err(format!("第 {} 个 [Peer] 的 PublicKey 格式无效", i + 1));
        }
        if !p.preshared_key.is_empty() && !valid_wg_key(&p.preshared_key) {
            return Err(format!("第 {} 个 [Peer] 的 PresharedKey 格式无效", i + 1));
        }
    }
    Ok(())
}

fn build_client_conf(ic: &WgWinIface, peers: &[WgWinPeer]) -> String {
    let mut s = String::from("[Interface]\n");
    if !ic.address.is_empty() { s.push_str(&format!("Address = {}\n", ic.address)); }
    if !ic.private_key.is_empty() { s.push_str(&format!("PrivateKey = {}\n", ic.private_key)); }
    if !ic.dns.is_empty() { s.push_str(&format!("DNS = {}\n", ic.dns)); }
    if !ic.mtu.is_empty() { s.push_str(&format!("MTU = {}\n", ic.mtu)); }
    for e in &ic.extra {
        if !e.trim().is_empty() && !e.to_lowercase().starts_with("address ")
            && !e.to_lowercase().starts_with("privatekey ")
            && !e.to_lowercase().starts_with("dns ")
            && !e.to_lowercase().starts_with("mtu ") {
            s.push_str(e);
            s.push('\n');
        }
    }
    for p in peers {
        if p.public_key.trim().is_empty() { continue; }
        s.push_str("\n[Peer]\n");
        if !p.name.trim().is_empty() { s.push_str(&format!("# Name: {}\n", p.name.trim().replace('\n', " "))); }
        s.push_str(&format!("PublicKey = {}\n", p.public_key.trim()));
        if !p.preshared_key.trim().is_empty() { s.push_str(&format!("PresharedKey = {}\n", p.preshared_key.trim())); }
        if !p.allowed_ips.trim().is_empty() { s.push_str(&format!("AllowedIPs = {}\n", p.allowed_ips.trim())); }
        if !p.endpoint.trim().is_empty() { s.push_str(&format!("Endpoint = {}\n", p.endpoint.trim())); }
        if !p.keepalive.trim().is_empty() { s.push_str(&format!("PersistentKeepalive = {}\n", p.keepalive.trim())); }
    }
    s
}

/// Parse `wg.exe show <iface>` output to get live public key, listening port and peer endpoint/transfer.
fn parse_wg_show(out: &str) -> (String, String, BTreeMap<String, (String, String, String)>) {
    let mut pub_key = String::new();
    let mut port = String::new();
    let mut live: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    let mut cur_pk = String::new();
    let mut cur_ep = String::new();
    for line in out.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("public key:") {
            if pub_key.is_empty() { pub_key = rest.trim().to_string(); }
        } else if let Some(rest) = t.strip_prefix("listening port:") {
            port = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("peer:") {
            cur_pk = rest.trim().to_string();
            cur_ep.clear();
        } else if !cur_pk.is_empty() && t.starts_with("endpoint:") {
            cur_ep = t.trim_start_matches("endpoint:").trim().to_string();
        } else if !cur_pk.is_empty() && t.starts_with("transfer:") {
            let x = t.trim_start_matches("transfer:").trim();
            if let Some((rx, tx)) = x.split_once(',') {
                let rx = rx.trim().trim_end_matches("received").trim().to_string();
                let tx = tx.trim().trim_end_matches("sent").trim().to_string();
                live.insert(cur_pk.clone(), (cur_ep.clone(), rx, tx));
            }
            cur_pk.clear();
            cur_ep.clear();
        }
    }
    (pub_key, port, live)
}

fn wg_show(iface: &str) -> (String, String, BTreeMap<String, (String, String, String)>) {
    let exe = wg_exe();
    if exe.is_empty() { return (String::new(), String::new(), BTreeMap::new()); }
    let (ok, out) = run_cmd(&exe, &["show", iface]);
    if ok { parse_wg_show(&out) } else { (String::new(), String::new(), BTreeMap::new()) }
}

fn config_file(iface: &str) -> PathBuf { wg_dir().join(format!("{}.conf", iface)) }
fn dpapi_file(iface: &str) -> PathBuf { wg_dir().join(format!("{}.conf.dpapi", iface)) }

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    let tmp = path.with_extension(format!("conf.tmp_{}", std::process::id()));
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("写入临时配置失败: {}", e))?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(path);
            fs::rename(&tmp, path).or_else(|_| fs::write(path, content.as_bytes()))
                .map_err(|e| format!("替换配置文件失败: {}", e))
        }
    }
}

fn wait_svc(svc: &str, want_running: bool, ms: u64) -> bool {
    for _ in 0..(ms / 200).max(1) {
        let (exists, active) = sc_query(svc);
        if exists && active == want_running { return true; }
        thread::sleep(Duration::from_millis(200));
    }
    false
}

fn sc_cmd(action: &str, svc: &str) -> (bool, String) {
    let res = match action {
        "start" => win_svc::svc_start(svc),
        "stop" => win_svc::svc_stop(svc),
        "enable" => win_svc::svc_set_auto_start(svc, true),
        "disable" => win_svc::svc_set_auto_start(svc, false),
        _ => Err(format!("不支持的服务操作: {}", action)),
    };
    match res {
        Ok(()) => (true, String::new()),
        Err(e) => (false, e),
    }
}

fn install_tunnel(iface: &str, conf: &Path) -> Result<String, String> {
    let exe = wireguard_exe();
    if exe.is_empty() { return Err("未找到 wireguard.exe".to_string()); }
    let svc = svc_name(iface);
    let (exists, _) = sc_query(&svc);
    if exists {
        let _ = run_cmd(&exe, &["/uninstalltunnelservice", iface]);
        wait_svc(&svc, false, 4000);
    }
    let p = conf.to_string_lossy().into_owned();
    let (ok, out) = run_cmd(&exe, &["/installtunnelservice", &p]);
    if ok {
        let _ = wait_svc(&svc, true, 4000);
        Ok(format!("已通过 WireGuard 安装隧道服务 {}（配置：{}）", svc, p))
    } else {
        Err(format!("安装隧道服务 {} 失败（可能需要管理员权限）：\n{}", iface, out))
    }
}

fn apply_tunnel(iface: &str, content: &str, install: bool) -> Result<String, String> {
    validate_client_conf(content)?;
    let path = config_file(iface);
    let old = fs::read_to_string(&path).ok();
    let bak = if old.is_some() {
        let b = format!("{}.bak_{}", path.to_string_lossy(), now_ts());
        let _ = fs::write(&b, old.as_ref().unwrap().as_bytes());
        Some(b)
    } else { None };
    write_atomic(&path, content)?;

    let svc = svc_name(iface);
    let (svc_exists, active) = sc_query(&svc);
    if install || !svc_exists {
        match install_tunnel(iface, &path) {
            Ok(msg) => return Ok(format!("{}{}", msg, bak.map(|b| format!("\n原配置备份：{}", b)).unwrap_or_default())),
            Err(e) => {
                if let Some(ref o) = old { let _ = write_atomic(&path, o); }
                return Err(e);
            }
        }
    }
    if active {
        let (_, stop_out) = sc_cmd("stop", &svc);
        let _ = wait_svc(&svc, false, 5000);
        let (start_ok, start_out) = sc_cmd("start", &svc);
        let ran = start_ok && wait_svc(&svc, true, 6000);
        if ran {
            return Ok(format!("配置已保存并重启隧道服务 {} 生效（备份：{}）", svc, bak.unwrap_or_else(|| "无".to_string())));
        }
        if let Some(ref o) = old { let _ = write_atomic(&path, o); }
        let _ = sc_cmd("start", &svc);
        let rolled = wait_svc(&svc, true, 6000);
        return Err(format!(
            "新配置重启隧道服务 {} 失败！已回滚旧配置（回滚后：{}）。\n停止：{}\n启动：{}",
            svc, if rolled { "已恢复运行" } else { "未运行" }, stop_out, start_out
        ));
    }
    Ok(format!("配置已保存到 {}（隧道服务当前未运行，启动后生效；备份：{}）", path.display(), bak.unwrap_or_else(|| "无".to_string())))
}

pub(crate) fn wg_overview_win(iface: &str) -> String {
    let confs = list_tunnels();
    let iface = if iface.is_empty() {
        // Prefer a running tunnel, then one with a readable plaintext .conf.
        confs.iter().find(|c| sc_query(&svc_name(c)).1)
            .or_else(|| confs.iter().find(|c| config_file(c).is_file()))
            .or_else(|| confs.first())
            .cloned().unwrap_or_else(|| "wanos".to_string())
    } else { iface.to_string() };
    let path = config_file(&iface);
    let dpapi = dpapi_file(&iface);
    let (raw, exists, encrypted) = match fs::read_to_string(&path) {
        Ok(s) => (s, true, false),
        Err(_) => (String::new(), false, dpapi.is_file()),
    };
    let (ic, peers) = parse_client_conf(&raw);
    let (live_pub, live_port, live_map) = wg_show(&iface);
    let svc = svc_name(&iface);
    let (svc_exists, active) = sc_query(&svc);
    let enabled = sc_start_type(&svc) == "auto";
    let peer_jsons: Vec<String> = peers.iter().map(|p| {
        let key = p.public_key.trim().to_string();
        let live = live_map.get(&key);
        let mut p2 = p.clone();
        let live2 = live.map(|(_, rx, tx)| (rx.clone(), tx.clone()));
        if let Some((ep, _, _)) = live {
            if p2.endpoint.is_empty() { p2.endpoint = ep.clone(); }
        }
        p2.to_json(live2.as_ref())
    }).collect();
    let conf_jsons: Vec<String> = confs.iter().map(|c| format!("\"{}\"", json_esc(c))).collect();
    let note = if encrypted {
        "该隧道配置为 Windows DPAPI 加密（.conf.dpapi），无法直接读取明文；可在下方重新粘贴明文配置并保存，或点击「导入/安装隧道」重新安装以启用 Web 编辑。"
    } else {
        ""
    };
    format!(
        "{{\"ok\":true,\"platform\":\"windows\",\"iface\":\"{}\",\"confs\":[{}],\"configPath\":\"{}\",\"configDir\":\"{}\",\"exists\":{},\"encrypted\":{},\"raw\":\"{}\",\"serviceExists\":{},\"active\":{},\"enabled\":{},\"serviceName\":\"{}\",\"address\":\"{}\",\"privateKey\":\"{}\",\"dns\":\"{}\",\"mtu\":\"{}\",\"publicKey\":\"{}\",\"listenPort\":\"{}\",\"wgBin\":{},\"note\":\"{}\",\"peers\":[{}]}}",
        json_esc(&iface), conf_jsons.join(","), json_esc(&path.to_string_lossy()), json_esc(&wg_dir().to_string_lossy()),
        exists, encrypted, json_esc(&raw), svc_exists, active, enabled, json_esc(&svc),
        json_esc(&ic.address), json_esc(&ic.private_key), json_esc(&ic.dns), json_esc(&ic.mtu),
        json_esc(&live_pub), json_esc(&live_port), !wg_exe().is_empty(), json_esc(note), peer_jsons.join(",")
    )
}

fn gen_keys(psk: bool) -> Result<String, String> {
    let exe = wg_exe();
    if exe.is_empty() { return Err("未找到 C:\\Program Files\\WireGuard\\wg.exe，无法生成密钥".to_string()); }
    let (ok1, priv_k) = run_cmd(&exe, &["genkey"]);
    if !ok1 || priv_k.trim().is_empty() { return Err("wg.exe genkey 失败".to_string()); }
    let priv_k = priv_k.lines().next().unwrap_or("").trim().to_string();
    let (ok2, pub_k) = run_cmd_stdin_win(&exe, &["pubkey"], &format!("{}\n", priv_k));
    if !ok2 { return Err("wg.exe pubkey 失败".to_string()); }
    let pub_k = pub_k.lines().next().unwrap_or("").trim().to_string();
    let mut psk_v = String::new();
    if psk {
        let (ok3, p) = run_cmd(&exe, &["genpsk"]);
        if ok3 { psk_v = p.lines().next().unwrap_or("").trim().to_string(); }
    }
    Ok(format!("{{\"ok\":true,\"privateKey\":\"{}\",\"publicKey\":\"{}\",\"psk\":\"{}\"}}",
        json_esc(&priv_k), json_esc(&pub_k), json_esc(&psk_v)))
}

fn run_cmd_stdin_win(cmd: &str, args: &[&str], input: &str) -> (bool, String) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let sp = Command::new(cmd).args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    match sp {
        Ok(mut child) => {
            if let Some(mut sin) = child.stdin.take() { let _ = sin.write_all(input.as_bytes()); }
            match child.wait_with_output() {
                Ok(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_string()),
                Err(e) => (false, format!("{}", e)),
            }
        }
        Err(e) => (false, format!("{}", e)),
    }
}

fn wg_log() -> String {
    let exe = wireguard_exe();
    if exe.is_empty() { return "未找到 wireguard.exe".to_string(); }
    let (ok, out) = run_cmd(&exe, &["/dumplog"]);
    if ok && !out.trim().is_empty() {
        let lines: Vec<&str> = out.lines().collect();
        let tail = if lines.len() > 40 { &lines[lines.len() - 40..] } else { &lines[..] };
        tail.join("\n")
    } else {
        "WireGuard 日志不可用（可能需要管理员权限或暂无日志）".to_string()
    }
}

pub(crate) fn handle_wg_api_win(stream: &mut TcpStream, method: &str, path: &str, query: &str, body: &str) {
    match (method, path) {
        ("GET", "/api/wg/overview") => {
            let iface = fs_query_get(query, "iface");
            if !iface.is_empty() && !valid_iface(&iface) {
                api_json(stream, "400 Bad Request", &j_err("隧道名不合法"));
                return;
            }
            api_json(stream, "200 OK", &wg_overview_win(&iface));
        }
        ("POST", "/api/wg/genkey") => {
            let v = parse_json(body).unwrap_or(JVal::Obj(BTreeMap::new()));
            let psk = v.get("psk").and_then(|x| x.as_bool()).unwrap_or(false);
            match gen_keys(psk) {
                Ok(s) => api_json(stream, "200 OK", &s),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/wg/service") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("隧道名不合法")); return; }
            let action = json_str(&v, "action");
            let svc = svc_name(&iface);
            let conf = config_file(&iface);
            let msg = match action.as_str() {
                "install" => match install_tunnel(&iface, &conf) {
                    Ok(m) => m, Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
                },
                "uninstall" => {
                    let exe = wireguard_exe();
                    if exe.is_empty() { api_json(stream, "400 Bad Request", &j_err("未找到 wireguard.exe")); return; }
                    let (ok, out) = run_cmd(&exe, &["/uninstalltunnelservice", &iface]);
                    if !ok { api_json(stream, "400 Bad Request", &j_err(&format!("卸载隧道服务失败：\n{}", out))); return; }
                    format!("已卸载隧道服务 {}", svc)
                }
                "start" | "stop" | "restart" | "enable" | "disable" => {
                    let (exists, _) = sc_query(&svc);
                    if !exists { api_json(stream, "400 Bad Request", &j_err(&format!("隧道服务 {} 未安装，请先点击「安装隧道服务」", svc))); return; }
                    let (ok, out) = match action.as_str() {
                        "restart" => {
                            let (_, s) = sc_cmd("stop", &svc);
                            let _ = wait_svc(&svc, false, 5000);
                            let (r, t) = sc_cmd("start", &svc);
                            (r, format!("{}\n{}", s, t))
                        }
                        a => sc_cmd(a, &svc),
                    };
                    if !ok { api_json(stream, "400 Bad Request", &j_err(&format!("{} {} 失败：\n{}", action, svc, out))); return; }
                    if action == "start" || action == "restart" { let _ = wait_svc(&svc, true, 6000); }
                    if action == "stop" { let _ = wait_svc(&svc, false, 5000); }
                    format!("已执行 {} {}", action, svc)
                }
                _ => { api_json(stream, "400 Bad Request", &j_err("不支持的操作")); return; }
            };
            let (_, active) = sc_query(&svc);
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"message\":\"{}\",\"active\":{}}}", json_esc(&msg), active));
        }
        ("POST", "/api/wg/client/save") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let iface = json_str(&v, "iface");
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("隧道名不合法")); return; }
            let content = if v.get("mode").and_then(|x| x.as_str()) == Some("form") {
                let ic = WgWinIface {
                    address: json_str(&v, "address"), private_key: json_str(&v, "privateKey"),
                    dns: json_str(&v, "dns"), mtu: json_str(&v, "mtu"), extra: Vec::new(),
                };
                let peers: Vec<WgWinPeer> = v.get("peers").and_then(|x| x.as_arr()).map(|arr| arr.iter().map(|pv| WgWinPeer {
                    name: json_str(pv, "name"), public_key: json_str(pv, "publicKey"),
                    preshared_key: json_str(pv, "presharedKey"), allowed_ips: json_str(pv, "allowedIPs"),
                    endpoint: json_str(pv, "endpoint"), keepalive: json_str(pv, "keepalive"),
                }).collect()).unwrap_or_default();
                build_client_conf(&ic, &peers)
            } else {
                json_str(&v, "raw")
            };
            let install = v.get("install").and_then(|x| x.as_bool()).unwrap_or(false);
            let dry_run = v.get("dryRun").and_then(|x| x.as_bool()).unwrap_or(false);
            if dry_run {
                match validate_client_conf(&content) {
                    Ok(_) => api_json(stream, "200 OK", &j_ok("配置校验通过（预检模式，未写入文件）")),
                    Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
                }
                return;
            }
            match apply_tunnel(&iface, &content, install) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/wg/client/import") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("JSON 解析失败")); return; } };
            let mut iface = json_str(&v, "name");
            let raw = json_str(&v, "raw");
            if iface.is_empty() {
                let (ic, _) = parse_client_conf(&raw);
                let first = ic.address.split(',').next().unwrap_or("").trim().split('/').next().unwrap_or("");
                iface = first.replace('.', "-");
            }
            if !valid_iface(&iface) { api_json(stream, "400 Bad Request", &j_err("隧道名须为 1-31 位字母数字、- 或 _")); return; }
            match apply_tunnel(&iface, &raw, true) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&format!("已导入隧道 {}。{}", iface, msg))),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("GET", "/api/wg/log") => {
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"log\":\"{}\"}}", json_esc(&wg_log())));
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}
