use std::fs;
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use crate::common::*;
use crate::frp_toml::*;

pub(crate) fn frps_bin_path() -> Option<String> {
    find_bin(&["/usr/local/bin/frps", "/usr/bin/frps"])
}

pub(crate) fn frpc_bin_path() -> Option<String> {
    find_bin(&["/usr/local/bin/frpc", "/usr/bin/frpc", "/root/frp_0.72.0_linux_arm64/frpc"])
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
