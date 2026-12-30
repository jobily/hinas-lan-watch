//! Application navigation links: host-aware builtin presets, reachability
//! probing and persisted user-defined shortcuts.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::thread;
use std::time::Duration;

use crate::common::*;
use crate::config::Config;

const ICONS: &[&str] = &[
    "sync", "frp", "bt", "terminal", "download", "photo", "media", "globe", "folder", "star", "cloud", "link",
];

#[derive(Clone)]
pub(crate) struct NavLink {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) port: u16,
    pub(crate) path: String, // builtin path suffix, e.g. "/ariang/" or "/?app=album"
    pub(crate) url: String, // empty for builtins -> derived from Host header + port + path
    pub(crate) icon: String,
    pub(crate) desc: String,
    pub(crate) builtin: bool,
    pub(crate) wanos_only: bool,
    pub(crate) hinas_only: bool,
}

fn builtin_links() -> Vec<NavLink> {
    let defs: &[(&str, &str, u16, &str, &str, &str, bool, bool)] = &[
        ("builtin:8886", "威力同步", 8886, "", "sync", "VerySync 威力同步 Web 管理", false, false),
        ("builtin:7500", "frps管理", 7500, "", "frp", "FRP 服务端管理面板", false, false),
        ("builtin:9091", "Bt下载", 9091, "", "bt", "Transmission BT 下载", false, false),
        ("builtin:7681", "网页终端", 7681, "", "terminal", "ttyd 网页终端", false, false),
        ("builtin:ariang", "直链下载", 80, "/ariang/", "download", "AriaNg 直链下载", false, false),
        ("builtin:8080", "相册", 8080, "", "photo", "HiNAS 相册（PiGallery 2）", false, true),
        ("builtin:wanos_album", "相册", 80, "/?app=album", "photo", "玩客云相册", true, false),
        ("builtin:5678", "小雅", 5678, "", "media", "小雅影音资源", true, false),
    ];
    defs.iter().map(|(id, name, port, path, icon, desc, wanos_only, hinas_only)| NavLink {
        id: (*id).to_string(),
        name: (*name).to_string(),
        port: *port,
        path: (*path).to_string(),
        url: String::new(),
        icon: (*icon).to_string(),
        desc: (*desc).to_string(),
        builtin: true,
        wanos_only: *wanos_only,
        hinas_only: *hinas_only,
    }).collect()
}

pub(crate) fn nav_path(data_path: &str) -> String {
    if let Some(base) = data_path.strip_suffix(".json") {
        format!("{}.nav.json", base)
    } else {
        format!("{}.nav.json", data_path)
    }
}

fn load_custom(data_path: &str) -> Vec<NavLink> {
    let mut out = Vec::new();
    let content = match fs::read_to_string(nav_path(data_path)) { Ok(c) => c, Err(_) => return out };
    let root = match parse_json(&content) { Some(v) => v, None => return out };
    let arr = match root.get("links").and_then(|v| v.as_arr()) { Some(a) => a, None => return out };
    for item in arr {
        let id = match item.get("id").and_then(|v| v.as_str()) { Some(s) if s.starts_with("c_") => s.to_string(), _ => continue };
        let url = match item.get("url").and_then(|v| v.as_str()) { Some(s) => s.to_string(), _ => continue };
        if !valid_url(&url) { continue; }
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("自定义链接").to_string();
        let icon = item.get("icon").and_then(|v| v.as_str()).unwrap_or("link").to_string();
        let desc = item.get("desc").and_then(|v| v.as_str()).unwrap_or("").to_string();
        out.push(NavLink { id, name, port: 0, path: String::new(), url, icon, desc, builtin: false, wanos_only: false, hinas_only: false });
    }
    out
}

fn save_custom(links: &[NavLink], data_path: &str) -> Result<(), String> {
    let items: Vec<String> = links.iter().map(|l| format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"url\":\"{}\",\"icon\":\"{}\",\"desc\":\"{}\"}}",
        json_esc(&l.id), json_esc(&l.name), json_esc(&l.url), json_esc(&l.icon), json_esc(&l.desc)
    )).collect();
    let body = format!("{{\"links\":[{}]}}\n", items.join(","));
    let path = nav_path(data_path);
    let tmp = format!("{}.tmp", path);
    let mut f = fs::File::create(&tmp).map_err(|e| format!("无法写入导航配置: {}", e))?;
    f.write_all(body.as_bytes()).map_err(|e| format!("无法写入导航配置: {}", e))?;
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| format!("无法保存导航配置: {}", e))
}

fn valid_url(u: &str) -> bool {
    if u.len() > 500 || u.is_empty() { return false; }
    if !(u.starts_with("http://") || u.starts_with("https://")) { return false; }
    !u.chars().any(|c| c.is_whitespace() || c == '"' || c == '<' || c == '>')
}

fn host_from_headers(headers: &HashMap<String, String>) -> String {
    let raw = headers.get("host").map(|s| s.trim()).unwrap_or("");
    let host = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        raw.split(':').next().unwrap_or("")
    };
    let host = host.trim();
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '"' || c == '/') {
        "127.0.0.1".to_string()
    } else {
        host.to_string()
    }
}

fn host_for_url(host: &str) -> String {
    if host.contains(':') { format!("[{}]", host) } else { host.to_string() }
}

fn resolve_url(link: &NavLink, host: &str) -> String {
    if link.builtin {
        if link.port == 80 {
            format!("http://{}{}", host_for_url(host), link.path)
        } else {
            format!("http://{}:{}{}", host_for_url(host), link.port, link.path)
        }
    } else {
        link.url.clone()
    }
}

fn probe_addr(host: &str, port: u16) -> bool {
    if host.is_empty() || port == 0 { return false; }
    let target = format!("{}:{}", host, port);
    let addrs = match target.to_socket_addrs() { Ok(a) => a, Err(_) => return false };
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(180)).is_ok() {
            return true;
        }
    }
    false
}

fn probe_target(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.split('?').next().unwrap_or("");
    let (h, port) = if let Some(r) = authority.strip_prefix('[') {
        let host = r.split(']').next().unwrap_or("");
        let p = r.split(']').nth(1).and_then(|s| s.strip_prefix(':')).and_then(|s| s.parse::<u16>().ok());
        (host.to_string(), p)
    } else {
        let mut it = authority.split(':');
        let host = it.next().unwrap_or("").to_string();
        let p = it.next().and_then(|s| s.parse::<u16>().ok());
        (host, p)
    };
    if h.is_empty() { return None; }
    let default_port = if url.starts_with("https://") { 443 } else { 80 };
    Some((h, port.unwrap_or(default_port)))
}

fn link_json(link: &NavLink, host: &str, online: bool) -> String {
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"url\":\"{}\",\"port\":{},\"icon\":\"{}\",\"desc\":\"{}\",\"builtin\":{},\"wanos_only\":{},\"online\":{}}}",
        json_esc(&link.id), json_esc(&link.name), json_esc(&resolve_url(link, host)), link.port,
        json_esc(&link.icon), json_esc(&link.desc), link.builtin, link.wanos_only, online
    )
}

fn probe_all(links: &[NavLink]) -> BTreeMap<String, bool> {
    let targets: Vec<(String, String, u16)> = links.iter().map(|l| {
        let (h, p) = if l.builtin {
            ("127.0.0.1".to_string(), l.port)
        } else {
            probe_target(&l.url).unwrap_or((String::new(), 0))
        };
        (l.id.clone(), h, p)
    }).collect();
    let results: Vec<(String, bool)> = thread::scope(|s| {
        let handles: Vec<_> = targets.iter().map(|(id, h, p)| {
            s.spawn(move || (id.clone(), probe_addr(h, *p)))
        }).collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    results.into_iter().collect()
}

pub(crate) fn handle_nav_api(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    body: &str,
    headers: &HashMap<String, String>,
    cfg: &Config,
) {
    let host = host_from_headers(headers);
    let custom = load_custom(&cfg.data);
    let is_wanos = host == "192.168.1.44"
        || host.to_lowercase().contains("wanos")
        || host.to_lowercase().contains("onecloud")
        || probe_addr("127.0.0.1", 5678);

    let mut links: Vec<NavLink> = builtin_links().into_iter()
        .filter(|l| (!l.wanos_only || is_wanos) && (!l.hinas_only || !is_wanos))
        .collect();
    links.extend(custom.iter().cloned());

    match (method, path) {
        ("GET", "/api/nav") => {
            let status = probe_all(&links);
            let items: Vec<String> = links.iter()
                .map(|l| link_json(l, &host, *status.get(&l.id).unwrap_or(&false)))
                .collect();
            api_json(stream, "200 OK", &format!(
                "{{\"ok\":true,\"host\":\"{}\",\"is_wanos\":{},\"links\":[{}]}}",
                json_esc(&host), is_wanos, items.join(",")
            ));
        }
        ("POST", "/api/nav/add") | ("POST", "/api/nav/update") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON 数据")); return; }
            };
            let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            let url = v.get("url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            let desc = v.get("desc").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
            let icon = v.get("icon").and_then(|x| x.as_str()).unwrap_or("link").to_string();
            if name.is_empty() || name.chars().count() > 40 {
                api_json(stream, "400 Bad Request", &j_err("名称不能为空且不超过 40 个字"));
                return;
            }
            if !valid_url(&url) {
                api_json(stream, "400 Bad Request", &j_err("网址需以 http:// 或 https:// 开头"));
                return;
            }
            if desc.chars().count() > 120 {
                api_json(stream, "400 Bad Request", &j_err("备注不能超过 120 个字"));
                return;
            }
            let icon = if ICONS.contains(&icon.as_str()) { icon } else { "link".to_string() };
            let mut list = custom;
            let id = if path == "/api/nav/add" {
                let id = format!("c_{}_{:x}", now_ts(), (now_ts() as u64).wrapping_mul(6364136223846793005) & 0xffff);
                list.push(NavLink { id: id.clone(), name, port: 0, path: String::new(), url, icon, desc, builtin: false, wanos_only: false, hinas_only: false });
                id
            } else {
                let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if !id.starts_with("c_") {
                    api_json(stream, "400 Bad Request", &j_err("内置应用不可修改"));
                    return;
                }
                match list.iter_mut().find(|l| l.id == id) {
                    Some(l) => { l.name = name; l.url = url; l.icon = icon; l.desc = desc; }
                    None => { api_json(stream, "404 Not Found", &j_err("链接不存在")); return; }
                }
                id
            };
            if let Err(e) = save_custom(&list, &cfg.data) {
                api_json(stream, "500 Internal Server Error", &j_err(&e));
                return;
            }
            api_json(stream, "200 OK", &format!("{{\"ok\":true,\"id\":\"{}\"}}", json_esc(&id)));
        }
        ("POST", "/api/nav/delete") => {
            let v = match parse_json(body) {
                Some(v) => v,
                None => { api_json(stream, "400 Bad Request", &j_err("无效的 JSON 数据")); return; }
            };
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
            if !id.starts_with("c_") {
                api_json(stream, "400 Bad Request", &j_err("内置应用不可删除"));
                return;
            }
            let before = custom.len();
            let list: Vec<NavLink> = custom.into_iter().filter(|l| l.id != id).collect();
            if list.len() == before {
                api_json(stream, "404 Not Found", &j_err("链接不存在"));
                return;
            }
            if let Err(e) = save_custom(&list, &cfg.data) {
                api_json(stream, "500 Internal Server Error", &j_err(&e));
                return;
            }
            api_json(stream, "200 OK", &j_ok("已删除链接"));
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_and_host_resolution() {
        let links = builtin_links();
        assert_eq!(links.len(), 8);
        let ports: Vec<u16> = links.iter().map(|l| l.port).collect();
        assert_eq!(ports, vec![8886, 7500, 9091, 7681, 80, 8080, 80, 5678]);
        assert_eq!(resolve_url(&links[0], "192.168.1.44"), "http://192.168.1.44:8886");
        assert_eq!(links[4].name, "直链下载");
        assert_eq!(resolve_url(&links[4], "192.168.1.44"), "http://192.168.1.44/ariang/");
        assert_eq!(links[5].name, "相册");
        assert!(links[5].hinas_only);
        assert_eq!(resolve_url(&links[5], "192.168.1.200"), "http://192.168.1.200:8080");
        assert!(links[6].wanos_only);
        assert_eq!(resolve_url(&links[6], "192.168.1.44"), "http://192.168.1.44/?app=album");
        assert!(links[7].wanos_only);
        assert_eq!(host_from_headers(&{
            let mut m = HashMap::new();
            m.insert("host".to_string(), "192.168.1.200:18090".to_string());
            m
        }), "192.168.1.200");
    }

    #[test]
    fn url_validation_and_probe_target() {
        assert!(valid_url("http://192.168.1.44:8886"));
        assert!(valid_url("https://example.com/path?a=1"));
        assert!(!valid_url("192.168.1.44:8886"));
        assert!(!valid_url("javascript:alert(1)"));
        assert!(!valid_url("http://bad host/"));
        assert_eq!(probe_target("http://192.168.1.44:8886/"), Some(("192.168.1.44".to_string(), 8886)));
        assert_eq!(probe_target("https://example.com/"), Some(("example.com".to_string(), 443)));
    }
}
