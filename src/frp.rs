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

pub(crate) fn frps_bin_path() -> Option<String> {
    find_bin(&["/usr/local/bin/frps", "/usr/bin/frps"])
}

pub(crate) fn frpc_bin_path() -> Option<String> {
    find_bin(&["/usr/local/bin/frpc", "/usr/bin/frpc", "/root/frp_0.72.0_linux_arm64/frpc"])
}

pub(crate) fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ").replace('\r', ""))
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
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

pub(crate) fn square_balance(s: &str) -> i32 {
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

pub(crate) fn toml_unquote(v: &str) -> String {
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

pub(crate) fn toml_get_raw(raw: &str, target: &str) -> Option<String> {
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

pub(crate) fn toml_get_str(raw: &str, key: &str) -> String {
    toml_get_raw(raw, key).map(|v| toml_unquote(&v)).unwrap_or_default()
}

pub(crate) fn toml_get_u16(raw: &str, key: &str, def: u16) -> u16 {
    match toml_get_raw(raw, key) {
        Some(v) => {
            let u = toml_unquote(&v);
            u.trim().parse::<u16>().unwrap_or(def)
        }
        None => def,
    }
}

pub(crate) fn toml_set_dotted(raw: &str, key: &str, val_expr: &str) -> String {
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

pub(crate) fn num_after_key(seg: &str, key: &str) -> Option<u32> {
    let idx = seg.find(key)?;
    let rest = &seg[idx + key.len()..];
    let eq = rest.find('=')?;
    let after = rest[eq + 1..].trim();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

pub(crate) fn parse_allow_ports_display(raw: &str) -> String {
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

pub(crate) fn format_allow_ports(input: &str) -> Result<String, String> {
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

pub(crate) fn csv_to_toml_arr(s: &str) -> String {
    let items: Vec<String> = s.split(|c: char| c == ',' || c == '\u{ff0c}' || c == ' ')
        .map(|x| x.trim()).filter(|x| !x.is_empty()).map(toml_str).collect();
    format!("[{}]", items.join(", "))
}

pub(crate) fn domains_raw_to_csv(raw: &str) -> String {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let mut list: Vec<String> = Vec::new();
    for part in inner.split(',') {
        let p = toml_unquote(part.trim());
        if !p.trim().is_empty() { list.push(p.trim().to_string()); }
    }
    list.join(", ")
}

pub(crate) struct ProxyInfo {
    pub(crate) name: String,
    pub(crate) ptype: String,
    pub(crate) local_ip: String,
    pub(crate) local_port: String,
    pub(crate) remote_port: String,
    pub(crate) domains: String,
    pub(crate) subdomain: String,
    pub(crate) has_plugin: bool,
}

impl ProxyInfo {
    pub(crate) fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"{}\",\"type\":\"{}\",\"localIP\":\"{}\",\"localPort\":\"{}\",\"remotePort\":\"{}\",\"customDomains\":\"{}\",\"subdomain\":\"{}\",\"hasPlugin\":{}}}",
            json_esc(&self.name), json_esc(&self.ptype), json_esc(&self.local_ip), json_esc(&self.local_port),
            json_esc(&self.remote_port), json_esc(&self.domains), json_esc(&self.subdomain), self.has_plugin
        )
    }
}

pub(crate) fn proxy_span_name(lines: &[&str], s: usize, e: usize) -> String {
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

pub(crate) fn proxy_spans(lines: &[&str]) -> Vec<(usize, usize)> {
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

pub(crate) fn parse_frpc_proxies(raw: &str) -> Vec<ProxyInfo> {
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


pub(crate) fn build_proxy_toml(v: &JVal) -> Result<(String, String), String> {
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

pub(crate) fn upsert_proxy_toml(raw: &str, match_name: &str, block: &str) -> String {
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

pub(crate) fn delete_proxy_toml(raw: &str, target: &str) -> Option<String> {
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

pub(crate) fn apply_fnp_config(cfg_path: &str, content: &str, svc: &str, bin: &str, restart: bool, dry_run: bool) -> Result<String, String> {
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

pub(crate) fn frp_overview() -> String {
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

pub(crate) fn curl_auth_get(url: &str, user: &str, pass: &str) -> Option<String> {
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


pub(crate) fn frp_status() -> String {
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

pub(crate) fn handle_frp_api(stream: &mut TcpStream, method: &str, path: &str, body: &str) {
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
