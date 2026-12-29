//! Windows FRP client (frpc) management.
//!
//! Discovers an NSSM-managed or native frpc Windows service, reads/updates its
//! frpc.toml, validates changes with `frpc.exe verify -c`, and manages the
//! service lifecycle. The API shape mirrors the Linux frpc endpoints so the
//! web UI can share all frpc-related forms and actions.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::common::*;
use crate::frp_toml::*;
use crate::win_svc;

const SERVICE_CANDIDATES: &[&str] = &["frp", "frpc", "frpc-service", "frp-service"];

#[derive(Clone, Default)]
struct FrpcInstall {
    service_name: String,
    service_exists: bool,
    active: bool,
    enabled: bool,
    bin: String,
    config: String,
    app_dir: String,
    stdout_log: String,
    stderr_log: String,
}

fn reg_param(svc: &str, name: &str) -> String { win_svc::svc_param(svc, name) }

fn sc_query(svc: &str) -> (bool, bool) {
    let (exists, active, _, _) = win_svc::svc_info(svc);
    (exists, active)
}

fn sc_start_type(svc: &str) -> String { win_svc::svc_info(svc).2 }
fn sc_binary_path(svc: &str) -> String { win_svc::svc_info(svc).3 }

fn file_exists(p: &str) -> bool {
    !p.is_empty() && fs::metadata(p).map(|m| m.is_file()).unwrap_or(false)
}

fn dir_exists(p: &str) -> bool {
    !p.is_empty() && fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false)
}

fn join_if_relative(base: &str, p: &str) -> String {
    if p.is_empty() { return String::new(); }
    let path = Path::new(p);
    if path.is_absolute() { p.to_string() } else { Path::new(base).join(path).to_string_lossy().into_owned() }
}

fn config_from_params(params: &str, app_dir: &str) -> String {
    let toks: Vec<&str> = params.split_whitespace().collect();
    for i in 0..toks.len() {
        if (toks[i] == "-c" || toks[i] == "--config") && i + 1 < toks.len() {
            let mut val = toks[i + 1].trim_matches('"').to_string();
            if val.starts_with('=') { val = val[1..].to_string(); }
            if val.is_empty() { continue; }
            let p = join_if_relative(app_dir, &val);
            if file_exists(&p) { return p; }
        }
    }
    let d = Path::new(app_dir).join("frpc.toml").to_string_lossy().into_owned();
    if file_exists(&d) { return d; }
    let ini = Path::new(app_dir).join("frpc.ini").to_string_lossy().into_owned();
    if file_exists(&ini) { return ini; }
    d
}

fn scan_common_frpc() -> (String, String, String) {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(c) = std::env::current_dir() { roots.push(c); }
    if let Ok(e) = std::env::current_exe() {
        if let Some(p) = e.parent() { roots.push(p.to_path_buf()); }
    }
    for drive in ["C:\\", "D:\\", "E:\\"] {
        let d = Path::new(drive);
        roots.push(d.join("frp"));
        roots.push(d.join("frp_0.71.1_windows_amd64"));
        roots.push(d.join("frp_0.72.0_windows_amd64"));
        roots.push(d.join("Program Files\\frp"));
        roots.push(d.join("Data"));
        if let Ok(rd) = fs::read_dir(d) {
            for ent in rd.flatten().take(200) {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.to_lowercase().starts_with("frp") && ent.path().is_dir() {
                    roots.push(ent.path());
                }
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for dir in roots {
        let ds = dir.to_string_lossy().into_owned();
        if !dir_exists(&ds) || !seen.insert(ds.clone()) { continue; }
        let exe = dir.join("frpc.exe").to_string_lossy().into_owned();
        if file_exists(&exe) {
            let cfg = dir.join("frpc.toml").to_string_lossy().into_owned();
            return (exe, if file_exists(&cfg) { cfg } else { String::new() }, ds);
        }
        // one level down (e.g. D:\Data\frp_0.71.1_windows_amd64)
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten().take(60) {
                if !ent.path().is_dir() { continue; }
                let sub = ent.path();
                let exe2 = sub.join("frpc.exe").to_string_lossy().into_owned();
                if file_exists(&exe2) {
                    let ds2 = sub.to_string_lossy().into_owned();
                    let cfg = sub.join("frpc.toml").to_string_lossy().into_owned();
                    return (exe2, if file_exists(&cfg) { cfg } else { String::new() }, ds2);
                }
            }
        }
    }
    (String::new(), String::new(), String::new())
}

fn detect_frpc() -> FrpcInstall {
    let mut found = FrpcInstall::default();
    for &svc in SERVICE_CANDIDATES {
        let (exists, active) = sc_query(svc);
        if !exists { continue; }
        let bin_path = sc_binary_path(svc);
        let app_dir = reg_param(svc, "AppDirectory");
        let app_bin = reg_param(svc, "Application");
        let params = reg_param(svc, "AppParameters");
        let base = if !app_dir.is_empty() {
            app_dir.clone()
        } else if !bin_path.is_empty() {
            Path::new(&bin_path).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
        } else {
            String::new()
        };
        let bin = if file_exists(&app_bin) {
            app_bin.clone()
        } else if !bin_path.is_empty() && bin_path.to_lowercase().ends_with("frpc.exe") {
            bin_path.clone()
        } else {
            Path::new(&base).join("frpc.exe").to_string_lossy().into_owned()
        };
        let cfg = config_from_params(&params, &base);
        found = FrpcInstall {
            service_name: svc.to_string(),
            service_exists: true,
            active,
            enabled: sc_start_type(svc) == "auto",
            bin,
            config: cfg,
            app_dir: base,
            stdout_log: reg_param(svc, "AppStdout"),
            stderr_log: reg_param(svc, "AppStderr"),
        };
        break;
    }
    if found.bin.is_empty() || !file_exists(&found.bin) {
        let (b, c, d) = scan_common_frpc();
        if found.bin.is_empty() || !file_exists(&found.bin) { found.bin = b; }
        if found.config.is_empty() { found.config = c; }
        if found.app_dir.is_empty() { found.app_dir = d; }
    }
    if found.config.is_empty() && !found.app_dir.is_empty() {
        found.config = Path::new(&found.app_dir).join("frpc.toml").to_string_lossy().into_owned();
    }
    found
}

fn frpc_version(bin: &str) -> String {
    if !file_exists(bin) { return String::new(); }
    let (_, out) = run_cmd(bin, &["--version"]);
    out.lines().next().unwrap_or("").trim().to_string()
}

fn tail_file(path: &str, max_lines: usize) -> String {
    if !file_exists(path) { return String::new(); }
    let Ok(mut f) = fs::File::open(path) else { return String::new(); };
    let Ok(len) = f.metadata().map(|m| m.len()) else { return String::new(); };
    let start = len.saturating_sub(96 * 1024);
    if f.seek(SeekFrom::Start(start)).is_err() { return String::new(); }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().collect();
    let tail = if lines.len() > max_lines { &lines[lines.len() - max_lines..] } else { &lines[..] };
    tail.join("\n")
}

fn default_frpc_toml() -> String {
    "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nauth.method = \"token\"\nauth.token = \"\"\n".to_string()
}

fn read_frpc_raw(ins: &FrpcInstall) -> (String, bool) {
    if ins.config.is_empty() { return (default_frpc_toml(), false); }
    match fs::read_to_string(&ins.config) {
        Ok(s) => (s, true),
        Err(_) => (default_frpc_toml(), false),
    }
}

pub(crate) fn frp_overview_win() -> String {
    let ins = detect_frpc();
    let (raw, exists) = read_frpc_raw(&ins);
    let ver = frpc_version(&ins.bin);
    let proxies: Vec<String> = parse_frpc_proxies(&raw).iter().map(|p| p.to_json()).collect();
    let frps_json = format!(
        "{{\"installed\":false,\"serviceExists\":false,\"configExists\":false,\"binaryPath\":\"\",\"version\":\"\",\"configPath\":\"\",\"active\":false,\"enabled\":false,\"bindPort\":0,\"token\":\"\",\"webAddr\":\"\",\"webPort\":0,\"webUser\":\"\",\"webPassword\":\"\",\"allowPorts\":\"\",\"logLevel\":\"info\",\"logTo\":\"\",\"raw\":\"\"}}"
    );
    let frpc_json = format!(
        "{{\"installed\":{},\"serviceExists\":{},\"configExists\":{},\"binaryPath\":\"{}\",\"version\":\"{}\",\"configPath\":\"{}\",\"serviceName\":\"{}\",\"active\":{},\"enabled\":{},\"serverAddr\":\"{}\",\"serverPort\":{},\"token\":\"{}\",\"proxies\":[{}],\"raw\":\"{}\",\"logPath\":\"{}\"}}",
        file_exists(&ins.bin), ins.service_exists, exists,
        json_esc(&ins.bin), json_esc(&ver), json_esc(&ins.config), json_esc(&ins.service_name),
        ins.active, ins.enabled,
        json_esc(&toml_get_str(&raw, "serverAddr")), toml_get_u16(&raw, "serverPort", 7000),
        json_esc(&toml_get_str(&raw, "auth.token")), proxies.join(","),
        json_esc(&raw), json_esc(&ins.stdout_log)
    );
    format!("{{\"ok\":true,\"platform\":\"windows\",\"frps\":{},\"frpc\":{}}}", frps_json, frpc_json)
}

pub(crate) fn frp_status_win() -> String {
    let ins = detect_frpc();
    let mut log = String::new();
    for lp in [&ins.stdout_log, &ins.stderr_log] {
        let t = tail_file(lp, 25);
        if !t.is_empty() {
            if !log.is_empty() { log.push('\n'); }
            log.push_str(&t);
        }
    }
    if log.is_empty() {
        log = "未配置 NSSM 日志文件（AppStdout / AppStderr），或暂无输出".to_string();
    }
    format!(
        "{{\"ok\":true,\"frpsActive\":false,\"frpcActive\":{},\"frpcUnitExists\":{},\"dashOk\":false,\"dashError\":\"Windows 版仅管理本机 frpc 客户端，不提供 frps Dashboard\",\"serverInfo\":null,\"tunnels\":[],\"frpsLog\":\"\",\"frpcLog\":\"{}\"}}",
        ins.active, ins.service_exists, json_esc(&log)
    )
}

fn write_atomic(path: &str, content: &str) -> Result<(), String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = format!("{}.tmp_{}", path, std::process::id());
    fs::write(&tmp, content.as_bytes()).map_err(|e| format!("写入临时配置失败: {}", e))?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(path);
            if let Err(e) = fs::rename(&tmp, path) {
                let _ = fs::write(path, content.as_bytes());
                return Err(format!("替换配置文件失败: {}", e));
            }
            Ok(())
        }
    }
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

fn wait_svc(svc: &str, want_running: bool, ms: u64) -> bool {
    let steps = (ms / 200).max(1);
    for _ in 0..steps {
        let (exists, active) = sc_query(svc);
        if exists && active == want_running { return true; }
        thread::sleep(Duration::from_millis(200));
    }
    false
}

fn apply_frpc_win(ins: &FrpcInstall, content: &str, restart: bool, dry_run: bool) -> Result<String, String> {
    if content.trim().is_empty() { return Err("配置内容不能为空".to_string()); }
    if ins.config.is_empty() { return Err("未找到 frpc.toml 配置文件路径，无法确定保存位置".to_string()); }
    if !file_exists(&ins.bin) { return Err("未找到 frpc.exe，无法校验配置语法".to_string()); }

    let cand = format!("{}.candidate", ins.config);
    fs::write(&cand, content.as_bytes()).map_err(|e| format!("写入校验临时文件失败: {}", e))?;
    let (ok, out) = run_cmd(&ins.bin, &["verify", "-c", &cand]);
    let _ = fs::remove_file(&cand);
    if !ok {
        return Err(format!("frpc 配置语法校验未通过，未修改线上配置：\n{}", out));
    }
    if dry_run {
        return Ok(format!("配置校验通过（预检模式，未写入文件，未重启服务）。\n{}", out));
    }

    let old = fs::read_to_string(&ins.config).ok();
    let bak = format!("{}.bak_{}", ins.config, now_ts());
    if let Some(ref o) = old { let _ = fs::write(&bak, o.as_bytes()); }
    write_atomic(&ins.config, content)?;

    let do_restart = restart && ins.service_exists && ins.active;
    if !do_restart {
        return Ok(format!("配置已校验并保存到 {}（当前 frpc 服务未重启，下次启动后生效；备份：{}）", ins.config, bak));
    }

    let svc = &ins.service_name;
    let (_, stop_out) = sc_cmd("stop", svc);
    wait_svc(svc, false, 5000);
    let (start_ok, start_out) = sc_cmd("start", svc);
    let ran = start_ok && wait_svc(svc, true, 6000);
    if ran {
        Ok(format!("配置已校验并保存，Windows 服务 {} 已重启运行（备份：{}）", svc, bak))
    } else {
        let mut rolled = false;
        if let Some(ref o) = old {
            let _ = write_atomic(&ins.config, o);
            let _ = sc_cmd("start", svc);
            rolled = wait_svc(svc, true, 6000);
        }
        Err(format!(
            "新配置启动服务 {} 失败！已自动回滚旧配置（回滚后状态：{}）。\n停止输出：{}\n启动输出：{}",
            svc, if rolled { "已恢复运行" } else { "未运行，请检查" }, stop_out, start_out
        ))
    }
}

pub(crate) fn handle_frp_api_win(stream: &mut TcpStream, method: &str, path: &str, body: &str) {
    match (method, path) {
        ("GET", "/api/frp/overview") => api_json(stream, "200 OK", &frp_overview_win()),
        ("GET", "/api/frp/status") => api_json(stream, "200 OK", &frp_status_win()),
        ("POST", "/api/frp/service") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; } };
            let which = json_str(&v, "which");
            let action = json_str(&v, "action");
            if which != "frpc" {
                api_json(stream, "400 Bad Request", &j_err("Windows 版仅管理本机 frpc 客户端，不支持 frps 服务端操作"));
                return;
            }
            let ins = detect_frpc();
            if !ins.service_exists {
                api_json(stream, "400 Bad Request", &j_err("未找到 frpc Windows 服务，无法执行服务操作"));
                return;
            }
            let svc = ins.service_name.clone();
            let (ok, out) = match action.as_str() {
                "start" | "stop" | "restart" => {
                    if action == "restart" {
                        let (_, s) = sc_cmd("stop", &svc);
                        wait_svc(&svc, false, 5000);
                        let (r, t) = sc_cmd("start", &svc);
                        (r, format!("{}\n{}", s, t))
                    } else {
                        sc_cmd(&action, &svc)
                    }
                }
                "enable" | "disable" => sc_cmd(&action, &svc),
                _ => { api_json(stream, "400 Bad Request", &j_err("不支持的操作")); return; }
            };
            if ok {
                if action == "start" || action == "restart" { let _ = wait_svc(&svc, true, 6000); }
                if action == "stop" { let _ = wait_svc(&svc, false, 5000); }
                let (_, active) = sc_query(&svc);
                api_json(stream, "200 OK", &format!(
                    "{{\"ok\":true,\"message\":\"已执行 {} {} {}\",\"active\":{}}}",
                    action, svc, if action == "enable" { "（开机自启）" } else if action == "disable" { "（手动启动）" } else { "" }, active
                ));
            } else {
                api_json(stream, "400 Bad Request", &j_err(&format!("操作 {} {} 失败：\n{}", action, svc, out)));
            }
        }
        ("POST", "/api/frp/client/save") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; } };
            let ins = detect_frpc();
            let dry_run = v.get("dryRun").and_then(|x| x.as_bool()).unwrap_or(false);
            let (raw_cfg, _) = read_frpc_raw(&ins);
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
                if !tk.is_empty() { c = toml_set_dotted(&c, "auth.method", "\"token\""); }
                c = toml_set_dotted(&c, "auth.token", &toml_str(&tk));
                c
            };
            let restart = if dry_run { false } else { v.get("restart").and_then(|x| x.as_bool()).unwrap_or(ins.active) };
            match apply_frpc_win(&ins, &content, restart, dry_run) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/frp/client/proxy") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; } };
            let (name, block) = match build_proxy_toml(&v) {
                Ok(x) => x, Err(e) => { api_json(stream, "400 Bad Request", &j_err(&e)); return; }
            };
            let old_name = json_str(&v, "oldName");
            let match_name = if old_name.is_empty() { name.clone() } else { old_name };
            let ins = detect_frpc();
            let (raw_cfg, _) = read_frpc_raw(&ins);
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
            let restart = v.get("restart").and_then(|x| x.as_bool()).unwrap_or(ins.active);
            match apply_frpc_win(&ins, &content, restart, false) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&msg)),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        ("POST", "/api/frp/client/proxy/delete") => {
            let v = match parse_json(body) { Some(v) => v, None => { api_json(stream, "400 Bad Request", &j_err("请求 JSON 解析失败")); return; } };
            let name = json_str(&v, "name");
            let ins = detect_frpc();
            let (raw_cfg, _) = read_frpc_raw(&ins);
            let content = match delete_proxy_toml(&raw_cfg, &name) {
                Some(c) => c,
                None => { api_json(stream, "404 Not Found", &j_err("未找到该名称的隧道")); return; }
            };
            let restart = v.get("restart").and_then(|x| x.as_bool()).unwrap_or(ins.active);
            match apply_frpc_win(&ins, &content, restart, false) {
                Ok(msg) => api_json(stream, "200 OK", &j_ok(&format!("已删除隧道 {}。{}", name, msg))),
                Err(e) => api_json(stream, "400 Bad Request", &j_err(&e)),
            }
        }
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}
