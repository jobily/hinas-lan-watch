use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) fn now_ts() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub(crate) fn json_esc(s: &str) -> String {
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
pub(crate) enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    pub(crate) fn get(&self, k: &str) -> Option<&JVal> {
        match self { JVal::Obj(m) => m.get(k), _ => None }
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self { JVal::Str(s) => Some(s.as_str()), _ => None }
    }
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self { JVal::Num(n) => Some(*n as i64), _ => None }
    }
    pub(crate) fn as_f64(&self) -> Option<f64> {
        match self { JVal::Num(n) => Some(*n), _ => None }
    }
    pub(crate) fn as_obj(&self) -> Option<&BTreeMap<String, JVal>> {
        match self { JVal::Obj(m) => Some(m), _ => None }
    }
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self { JVal::Bool(b) => Some(*b), _ => None }
    }
    pub(crate) fn as_arr(&self) -> Option<&Vec<JVal>> {
        match self { JVal::Arr(a) => Some(a), _ => None }
    }
}

pub(crate) struct JParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JParser<'a> {
    pub(crate) fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }
    pub(crate) fn hex4(&mut self) -> Option<u32> {
        if self.i + 4 > self.b.len() { return None; }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).ok()?;
        self.i += 4;
        u32::from_str_radix(s, 16).ok()
    }
    pub(crate) fn parse_str(&mut self) -> Option<String> {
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
    pub(crate) fn val(&mut self) -> Option<JVal> {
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

pub(crate) fn parse_json(s: &str) -> Option<JVal> {
    let mut p = JParser { b: s.as_bytes(), i: 0 };
    p.val()
}


pub(crate) fn http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n",
        status, content_type, body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

pub(crate) fn html_esc(s: &str) -> String {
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

pub(crate) fn api_json(stream: &mut TcpStream, status: &str, body: &str) {
    http_response(stream, status, "application/json; charset=utf-8", body.as_bytes());
}

#[cfg(unix)]
pub(crate) fn j_ok(msg: &str) -> String {
    format!("{{\"ok\":true,\"message\":\"{}\"}}", json_esc(msg))
}

pub(crate) fn j_err(msg: &str) -> String {
    format!("{{\"ok\":false,\"error\":\"{}\"}}", json_esc(msg))
}

pub(crate) fn run_cmd(cmd: &str, args: &[&str]) -> (bool, String) {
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
pub(crate) static CMD_CACHE: Mutex<Vec<(String, Instant, String)>> = Mutex::new(Vec::new());

pub(crate) fn cached_cmd(ttl_ms: u64, cmd: &str, args: &[&str]) -> String {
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

#[cfg(unix)]
pub(crate) fn svc_active(svc: &str) -> bool {
    run_cmd("systemctl", &["is-active", svc]).1.trim() == "active"
}

#[cfg(unix)]
pub(crate) fn svc_enabled(svc: &str) -> bool {
    run_cmd("systemctl", &["is-enabled", svc]).1.trim().starts_with("enabled")
}

#[cfg(unix)]
pub(crate) fn unit_exists(unit: &str) -> bool {
    run_cmd("systemctl", &["cat", unit]).0
}

#[cfg(unix)]
pub(crate) fn find_bin(cands: &[&str]) -> Option<String> {
    for p in cands {
        if fs::metadata(p).map(|m| m.is_file()).unwrap_or(false) {
            return Some(p.to_string());
        }
    }
    None
}


#[cfg(unix)]
pub(crate) fn json_num(v: &JVal, key: &str) -> Option<i64> {
    match v.get(key) {
        Some(JVal::Num(n)) => Some(*n as i64),
        Some(JVal::Str(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

#[cfg(unix)]
pub(crate) fn json_str(v: &JVal, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
}

#[cfg(unix)]
pub(crate) fn jval_to_json(v: &JVal) -> String {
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

#[cfg(unix)]
pub(crate) fn query_get(q: &str, key: &str) -> String {
    for pair in q.split('&') {
        if let Some(pos) = pair.find('=') {
            if &pair[..pos] == key {
                return pair[pos + 1..].replace("%2D", "-").replace("%5F", "_").replace("%2E", ".");
            }
        }
    }
    String::new()
}


pub(crate) fn url_decode(s: &str) -> String {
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

pub(crate) fn fs_query_get(q: &str, key: &str) -> String {
    for pair in q.split('&') {
        if let Some(pos) = pair.find('=') {
            if &pair[..pos] == key { return url_decode(&pair[pos + 1..]); }
        }
    }
    String::new()
}


#[cfg(unix)]
pub(crate) fn read_trim(path: &str) -> String {
    fs::read(path)
        .map(|b| {
            let s = String::from_utf8_lossy(&b);
            s.trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
        })
        .unwrap_or_default()
}

pub(crate) fn jstr(s: &str) -> String {
    format!("\"{}\"", json_esc(s))
}

pub(crate) fn num2(v: f64) -> String {
    format!("{:.1}", v)
}

// returns Vec of (idle, total) jiffies; index 0 is aggregate, 1.. are individual cores
