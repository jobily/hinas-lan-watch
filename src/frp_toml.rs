//! Platform-independent FRP TOML parsing and editing helpers.

use crate::common::*;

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

#[cfg(unix)]
pub(crate) fn num_after_key(seg: &str, key: &str) -> Option<u32> {
    let idx = seg.find(key)?;
    let rest = &seg[idx + key.len()..];
    let eq = rest.find('=')?;
    let after = rest[eq + 1..].trim();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

#[cfg(unix)]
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

#[cfg(unix)]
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
