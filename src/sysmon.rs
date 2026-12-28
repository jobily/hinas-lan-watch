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

// ---------------- System Monitor ----------------

pub(crate) fn read_cpu_jiffies() -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let txt = fs::read_to_string("/proc/stat").unwrap_or_default();
    for line in txt.lines() {
        if !line.starts_with("cpu") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts[0] == "cpu" || parts[0][3..].chars().all(|c| c.is_ascii_digit()) {
            if parts.len() < 5 {
                continue;
            }
            let vals: Vec<u64> = parts[1..].iter().filter_map(|v| v.parse::<u64>().ok()).collect();
            let total: u64 = vals.iter().sum();
            let idle = vals.get(3).copied().unwrap_or(0) + vals.get(4).copied().unwrap_or(0);
            if parts[0] == "cpu" {
                if out.is_empty() {
                    out.push((idle, total));
                } else {
                    out.insert(0, (idle, total));
                }
            } else {
                out.push((idle, total));
            }
        }
    }
    if out.is_empty() {
        out.push((0, 0));
    }
    out
}

pub(crate) struct RawProc {
    pub(crate) pid: i32,
    pub(crate) comm: String,
    pub(crate) state: String,
    pub(crate) jiffies: u64,
    pub(crate) rss_pages: u64,
    pub(crate) threads: u64,
    pub(crate) cmdline: String,
}

pub(crate) fn snapshot_procs() -> Vec<RawProc> {
    let mut list = Vec::new();
    let rd = match fs::read_dir("/proc") {
        Ok(r) => r,
        Err(_) => return list,
    };
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid: i32 = match fname.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let stat = match fs::read_to_string(format!("/proc/{}/stat", pid)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let lp = match stat.rfind(')') {
            Some(p) => p,
            None => continue,
        };
        let rp = match stat.find('(') {
            Some(p) => p,
            None => continue,
        };
        if lp <= rp {
            continue;
        }
        let comm = stat[rp + 1..lp].to_string();
        let rest: Vec<&str> = stat[lp + 1..].split_whitespace().collect();
        if rest.len() < 22 {
            continue;
        }
        let state = rest[0].to_string();
        let utime: u64 = rest[11].parse().unwrap_or(0);
        let stime: u64 = rest[12].parse().unwrap_or(0);
        let threads: u64 = rest[17].parse().unwrap_or(0);
        let rss_pages: u64 = rest[21].parse::<i64>().unwrap_or(0).max(0) as u64;
        // cmdline is read lazily only for the processes actually displayed
        list.push(RawProc { pid, comm, state, jiffies: utime + stime, rss_pages, threads, cmdline: String::new() });
    }
    list
}

pub(crate) fn handle_sys_api(stream: &mut TcpStream, method: &str, path: &str, _query: &str) {
    match (method, path) {
        ("GET", "/api/sys/overview") => api_json(stream, "200 OK", &sys_overview_json()),
        _ => api_json(stream, "404 Not Found", &j_err("not found")),
    }
}

// Short TTL response cache: multiple/tab-refresh requests within 2s reuse the last snapshot.
pub(crate) static SYS_CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);
// Previous full sample for period-averaged per-process CPU (avoids self-observation spikes).
pub(crate) static LAST_SYS_SAMPLE: Mutex<Option<(Instant, u64, HashMap<i32, u64>)>> = Mutex::new(None);

pub(crate) fn sys_overview_json() -> String {
    if let Ok(g) = SYS_CACHE.lock() {
        if let Some((ts, ref body)) = *g {
            if ts.elapsed().as_millis() < 2000 {
                return body.clone();
            }
        }
    }
    let body = sys_overview_json_uncached();
    if let Ok(mut g) = SYS_CACHE.lock() {
        *g = Some((Instant::now(), body.clone()));
    }
    body
}

pub(crate) fn sys_overview_json_uncached() -> String {
    let page_size: f64 = 4096.0;

    // --- sample t1 ---
    let cpu1 = read_cpu_jiffies();
    let p1 = snapshot_procs();
    let mut p1_map: HashMap<i32, u64> = HashMap::new();
    for p in &p1 {
        p1_map.insert(p.pid, p.jiffies);
    }
    thread::sleep(Duration::from_millis(150));
    // --- sample t2 ---
    let cpu2 = read_cpu_jiffies();
    let p2 = snapshot_procs();
    let mem2 = read_meminfo();

    // CPU overall and cores
    let (idle1, tot1) = cpu1.get(0).copied().unwrap_or((0, 0));
    let (idle2, tot2) = cpu2.get(0).copied().unwrap_or((0, 0));
    let dtot = tot2.saturating_sub(tot1);
    let didle = idle2.saturating_sub(idle1);
    let cpu_pct = if dtot > 0 { (100.0 * (dtot - didle.min(dtot)) as f64 / dtot as f64).max(0.0).min(100.0) } else { 0.0 };
    let ncores = cpu2.len().saturating_sub(1).max(1);
    let mut cores_pct = String::from("[");
    for i in 1..cpu2.len() {
        let (ci1, ct1) = cpu1.get(i).copied().unwrap_or((0, 0));
        let (ci2, ct2) = cpu2[i];
        let dt = ct2.saturating_sub(ct1);
        let di = ci2.saturating_sub(ci1);
        let cp = if dt > 0 { (100.0 * (dt - di.min(dt)) as f64 / dt as f64).max(0.0).min(100.0) } else { 0.0 };
        if i > 1 { cores_pct.push(','); }
        cores_pct.push_str(&num2(cp));
    }
    cores_pct.push(']');

    // Load avg
    let loadavg = read_trim("/proc/loadavg");
    let lparts: Vec<&str> = loadavg.split_whitespace().collect();
    let load1: f64 = lparts.get(0).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load5: f64 = lparts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let load15: f64 = lparts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);

    // Frequencies
    let mut freqs = Vec::new();
    let mut max_freq = 0.0f64;
    for c in 0..ncores {
        let base = format!("/sys/devices/system/cpu/cpu{}/cpufreq", c);
        for fname in &["scaling_cur_freq", "cpuinfo_cur_freq"] {
            let v = read_trim(&format!("{}/{}", base, fname));
            if let Ok(khz) = v.parse::<f64>() {
                if khz > 0.0 { freqs.push(khz / 1000.0); break; }
            }
        }
        for mname in &["scaling_max_freq", "cpuinfo_max_freq"] {
            if let Ok(khz) = read_trim(&format!("{}/{}", base, mname)).parse::<f64>() {
                if khz > max_freq { max_freq = khz / 1000.0; }
            }
        }
    }
    let avg_freq = if !freqs.is_empty() { freqs.iter().sum::<f64>() / freqs.len() as f64 } else { 0.0 };

    // Temperatures
    let mut temps_json = String::from("[");
    let mut max_temp = 0.0f64;
    let mut tcount = 0;
    for z in 0..16 {
        let zdir = format!("/sys/class/thermal/thermal_zone{}", z);
        let tpath = format!("{}/temp", zdir);
        if fs::metadata(&tpath).is_err() { continue; }
        if let Ok(mut tv) = read_trim(&tpath).parse::<f64>() {
            if tv > 1000.0 { tv /= 1000.0; }
            if tv > 0.0 && tv < 150.0 {
                let name = {
                    let t = read_trim(&format!("{}/type", zdir));
                    if t.is_empty() { format!("zone{}", z) } else { t }
                };
                if tv > max_temp { max_temp = tv; }
                if tcount > 0 { temps_json.push(','); }
                temps_json.push_str(&format!("{{\"name\":{},\"tempC\":{}}}", jstr(&name), num2(tv)));
                tcount += 1;
            }
        }
    }
    temps_json.push(']');

    // Uptime
    let up_txt = read_trim("/proc/uptime");
    let uptime_sec: f64 = up_txt.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let now = now_ts();

    // Memory
    let mt = mem2.get("MemTotal").copied().unwrap_or(0.0) / 1024.0;
    let mf = mem2.get("MemFree").copied().unwrap_or(0.0) / 1024.0;
    let ma = mem2.get("MemAvailable").copied().unwrap_or(mf) / 1024.0;
    let mc = (mem2.get("Cached").copied().unwrap_or(0.0) + mem2.get("Buffers").copied().unwrap_or(0.0)) / 1024.0;
    let mu = (mt - ma).max(0.0);
    let mp = if mt > 0.0 { 100.0 * mu / mt } else { 0.0 };
    let st = mem2.get("SwapTotal").copied().unwrap_or(0.0) / 1024.0;
    let sf = mem2.get("SwapFree").copied().unwrap_or(0.0) / 1024.0;
    let su = (st - sf).max(0.0);
    let sp = if st > 0.0 { 100.0 * su / st } else { 0.0 };

    // Model / cpu info / os
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut cpu_model = String::new();
    let mut hw_model = String::new();
    let mut cores_cpuinfo = 0;
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k == "model name" || k == "Processor" {
                if cpu_model.is_empty() && !v.contains("ARMv") && k == "model name" { cpu_model = v.to_string(); }
                if cpu_model.is_empty() { cpu_model = v.to_string(); }
            }
            if (k == "Hardware" || k == "Model") && hw_model.is_empty() { hw_model = v.to_string(); }
        }
        if line.starts_with("processor") { cores_cpuinfo += 1; }
    }
    let mut model = read_trim("/sys/firmware/devicetree/base/model");
    if model.is_empty() { model = hw_model; }
    if model.is_empty() { model = read_trim("/sys/devices/virtual/dmi/id/product_name"); }
    if model.is_empty() { model = "ARM 开发板 / NAS".to_string(); }
    if cpu_model.is_empty() { cpu_model = "ARM CPU".to_string(); }

    let mut os_name = String::new();
    for line in fs::read_to_string("/etc/os-release").unwrap_or_default().lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            os_name = v.trim_matches('"').to_string();
        }
    }
    let hostname = {
        let h = read_trim("/proc/sys/kernel/hostname");
        if h.is_empty() { read_trim("/etc/hostname") } else { h }
    };
    let kernel = {
        let k = read_trim("/proc/sys/kernel/osrelease");
        if k.is_empty() { cached_cmd(60000, "uname", &["-r"]) } else { k }
    };
    let arch = match std::env::consts::ARCH {
        "arm" => "armv7l".to_string(),
        other => other.to_string(),
    };
    let ncores_actual = if cores_cpuinfo > 0 { cores_cpuinfo } else { ncores };

    // Storage (df)
    let mut disks_json = String::from("[");
    let mut dcount = 0;
    let mut df_out = cached_cmd(8000, "df", &["-hPT"]);
    if df_out.is_empty() { df_out = cached_cmd(8000, "df", &["-hP"]); }
    let mut seen_mounts: HashSet<String> = HashSet::new();
    for (idx, line) in df_out.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() { continue; }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 { continue; }
        let (fsdev, fstype, size, used, avail, pct_str, mnt_idx) = if parts.len() >= 7 {
            (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], 6)
        } else {
            (parts[0], "ext?", parts[1], parts[2], parts[3], parts[4], 5)
        };
        let mnt = parts[mnt_idx..].join(" ");
        let pseudo = ["tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "securityfs", "debugfs", "pstore", "configfs", "fusectl", "mqueue", "hugetlbfs", "tracefs", "autofs", "binfmt_misc", "bpf", "efivarfs", "nsfs", "devpts", "ramfs", "squashfs"];
        if pseudo.contains(&fstype) { continue; }
        if mnt.starts_with("/sys") || mnt.starts_with("/proc") || mnt.starts_with("/dev") || mnt.starts_with("/run") || mnt.contains("/docker/") || mnt.contains("/containers/") { continue; }
        if fstype == "overlay" && mnt != "/" { continue; }
        if !seen_mounts.insert(mnt.clone()) { continue; }
        let pct: f64 = pct_str.trim_end_matches('%').parse().unwrap_or(0.0);
        if dcount > 0 { disks_json.push(','); }
        disks_json.push_str(&format!(
            "{{\"fs\":{},\"type\":{},\"size\":{},\"used\":{},\"avail\":{},\"percent\":{},\"mount\":{}}}",
            jstr(fsdev), jstr(fstype), jstr(size), jstr(used), jstr(avail), num2(pct), jstr(&mnt)
        ));
        dcount += 1;
    }
    disks_json.push(']');

    let lsblk = cached_cmd(15000, "lsblk", &["-o", "NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT"]);

    // Network interfaces
    let ip_out = cached_cmd(8000, "ip", &["-4", "-o", "addr"]);
    let mut nets_json = String::from("[");
    let mut ncount = 0;
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        let mut ifaces: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        ifaces.sort();
        for iface in ifaces {
            if iface == "lo" || iface.starts_with("br-") || iface.starts_with("veth") || iface.starts_with("docker") { continue; }
            let mut ips = Vec::new();
            for line in ip_out.lines() {
                if line.contains(&format!(" {} ", iface)) || line.contains(&format!(" {}@", iface)) {
                    let toks: Vec<&str> = line.split_whitespace().collect();
                    for w in 0..toks.len().saturating_sub(1) {
                        if toks[w] == "inet" { ips.push(toks[w + 1].to_string()); }
                    }
                }
            }
            let speed: i64 = read_trim(&format!("/sys/class/net/{}/speed", iface)).parse().unwrap_or(0);
            let speed = if speed < 0 { 0 } else { speed };
            let mac = read_trim(&format!("/sys/class/net/{}/address", iface));
            let up = read_trim(&format!("/sys/class/net/{}/operstate", iface)) == "up";
            if ncount > 0 { nets_json.push(','); }
            nets_json.push_str(&format!(
                "{{\"iface\":{},\"ips\":[{}],\"speed\":{},\"mac\":{},\"up\":{}}}",
                jstr(&iface),
                ips.iter().map(|s| jstr(s)).collect::<Vec<_>>().join(","),
                speed,
                jstr(&mac),
                up
            ));
            ncount += 1;
        }
    }
    nets_json.push(']');

    // Processes with CPU% (averaged over the full interval between snapshots) & MEM
    let total_mem_kb = mem2.get("MemTotal").copied().unwrap_or(1.0).max(1.0);
    let now_inst = Instant::now();
    let (long_dtot, long_prev) = {
        if let Ok(g) = LAST_SYS_SAMPLE.lock() {
            match *g {
                Some((ts, ptot, ref pmap)) if now_inst.duration_since(ts).as_millis() >= 1000 => {
                    (tot2.saturating_sub(ptot), Some(pmap.clone()))
                }
                _ => (0, None),
            }
        } else { (0, None) }
    };
    let mut p2_map: HashMap<i32, u64> = HashMap::new();
    for p in &p2 { p2_map.insert(p.pid, p.jiffies); }
    if long_prev.is_some() {
        if let Ok(mut g) = LAST_SYS_SAMPLE.lock() {
            *g = Some((now_inst, tot2, p2_map.clone()));
        }
    } else if let Ok(mut g) = LAST_SYS_SAMPLE.lock() {
        if g.is_none() { *g = Some((now_inst, tot2, p2_map.clone())); }
    }
    let mut proc_items: Vec<(f64, f64, i32, &RawProc)> = Vec::new();
    for p in &p2 {
        if p.state == "Z" { continue; }
        let j1 = match &long_prev {
            Some(pmap) => pmap.get(&p.pid).copied().unwrap_or_else(|| p1_map.get(&p.pid).copied().unwrap_or(p.jiffies)),
            None => p.jiffies, // first sample has no baseline: show 0 instead of self-observation spike
        };
        let dj = p.jiffies.saturating_sub(j1);
        let denom = if long_dtot > 0 { long_dtot } else { dtot };
        let cpu_pct_p = if denom > 0 { 100.0 * dj as f64 * ncores as f64 / denom as f64 } else { 0.0 };
        let mem_mb = p.rss_pages as f64 * page_size / (1024.0 * 1024.0);
        proc_items.push((cpu_pct_p, mem_mb, p.pid, p));
    }
    // Take top 45 by CPU and top 45 by MEM, merge by pid
    let mut by_cpu: Vec<usize> = (0..proc_items.len()).collect();
    by_cpu.sort_by(|&a, &b| proc_items[b].0.partial_cmp(&proc_items[a].0).unwrap_or(std::cmp::Ordering::Equal));
    let mut by_mem: Vec<usize> = (0..proc_items.len()).collect();
    by_mem.sort_by(|&a, &b| proc_items[b].1.partial_cmp(&proc_items[a].1).unwrap_or(std::cmp::Ordering::Equal));
    let mut chosen: HashSet<i32> = HashSet::new();
    for &idx in by_cpu.iter().take(45) { chosen.insert(proc_items[idx].2); }
    for &idx in by_mem.iter().take(45) { chosen.insert(proc_items[idx].2); }
    let mut selected: Vec<(f64, f64, &RawProc)> = proc_items.iter()
        .filter(|x| chosen.contains(&x.2))
        .map(|x| (x.0, x.1, x.3))
        .collect();
    selected.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut procs_json = String::from("[");
    for (i, (cp, mm, p)) in selected.iter().enumerate() {
        if i > 0 { procs_json.push(','); }
        let mp = if total_mem_kb > 0.0 { 100.0 * (p.rss_pages as f64 * page_size / 1024.0) / total_mem_kb } else { 0.0 };
        let cmd_raw = fs::read(format!("/proc/{}/cmdline", p.pid)).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmd_raw).replace('\0', " ").trim().to_string();
        let mut cmd_disp = if cmdline.is_empty() { format!("[{}]", p.comm) } else { cmdline };
        if cmd_disp.chars().count() > 110 {
            cmd_disp = cmd_disp.chars().take(110).collect::<String>() + "...";
        }
        procs_json.push_str(&format!(
            "{{\"pid\":{},\"name\":{},\"state\":{},\"cpu\":{},\"memMB\":{},\"memPct\":{},\"threads\":{},\"cmd\":{}}}",
            p.pid, jstr(&p.comm), jstr(&p.state), num2(*cp), num2(*mm), num2(mp), p.threads, jstr(&cmd_disp)
        ));
    }
    procs_json.push(']');

    // Services (active or failed)
    let mut services_json = String::from("[");
    let s_out = cached_cmd(10000, "systemctl", &["list-units", "--type=service", "--all", "--no-legend", "--no-pager"]);
    let mut s_items: Vec<(bool, String, String, String, String)> = Vec::new();
    for line in s_out.lines() {
        let mut t = line.trim_start();
        while t.starts_with('●') || t.starts_with('○') || t.starts_with('*') || t.starts_with(' ') {
            t = t[1..].trim_start();
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].ends_with(".service") { continue; }
        let unit = parts[0];
        let active = parts[2];
        let sub = parts[3];
        let bytes = t.as_bytes();
        let mut pos = 0usize;
        let mut fields = 0;
        while pos < bytes.len() && fields < 4 {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() { pos += 1; }
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() { pos += 1; }
            fields += 1;
        }
        let desc = if pos < t.len() { t[pos..].trim() } else { "" };
        let show = (active == "active" && sub != "dead") || active == "failed" || sub == "running";
        if show {
            let priority = unit.starts_with("lan-watch") || unit.starts_with("frp") || unit.starts_with("wg-quick")
                || unit.starts_with("docker") || unit.starts_with("smbd") || unit.starts_with("verysync")
                || unit.starts_with("sshd") || unit.starts_with("ssh.");
            s_items.push((!priority, unit.to_string(), active.to_string(), sub.to_string(), desc.to_string()));
        }
    }
    s_items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut scount = 0;
    for (_, unit, active, sub, desc) in s_items.iter().take(60) {
        if scount > 0 { services_json.push(','); }
        services_json.push_str(&format!(
            "{{\"unit\":{},\"active\":{},\"sub\":{},\"desc\":{}}}",
            jstr(unit), jstr(active), jstr(sub), jstr(desc)
        ));
        scount += 1;
    }
    services_json.push(']');

    // Docker containers
    let mut docker_json = String::from("[");
    let d_out = cached_cmd(10000, "timeout", &["4", "docker", "ps", "--format", "{{.Names}}|{{.Status}}|{{.Image}}"]);
    let mut dcount2 = 0;
    for line in d_out.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 3 { continue; }
        if dcount2 > 0 { docker_json.push(','); }
        docker_json.push_str(&format!("{{\"name\":{},\"status\":{},\"image\":{}}}", jstr(parts[0]), jstr(parts[1]), jstr(parts[2])));
        dcount2 += 1;
    }
    docker_json.push(']');

    format!(
        "{{\"ok\":true,\"ts\":{},\"host\":{{\"hostname\":{},\"model\":{},\"os\":{},\"kernel\":{},\"arch\":{},\"cpuModel\":{},\"cpuCores\":{},\"freqMhz\":{},\"maxFreqMhz\":{},\"uptimeSec\":{},\"bootTime\":{}}},\"cpu\":{{\"percent\":{},\"cores\":{},\"load1\":{:.2},\"load5\":{:.2},\"load15\":{:.2},\"tempC\":{},\"temps\":{}}},\"mem\":{{\"totalMB\":{:.0},\"usedMB\":{:.0},\"availMB\":{:.0},\"percent\":{},\"cachedMB\":{:.0},\"swapTotalMB\":{:.0},\"swapUsedMB\":{:.0},\"swapPercent\":{}}},\"disks\":{},\"lsblk\":{},\"nets\":{},\"procs\":{},\"procTotal\":{},\"services\":{},\"docker\":{}}}",
        now,
        jstr(&hostname), jstr(&model), jstr(&os_name), jstr(&kernel), jstr(&arch), jstr(&cpu_model),
        ncores_actual, num2(avg_freq), num2(max_freq), format!("{:.0}", uptime_sec), now - uptime_sec as i64,
        num2(cpu_pct), cores_pct, load1, load5, load15, num2(max_temp), temps_json,
        mt, mu, ma, num2(mp), mc, st, su, num2(sp),
        disks_json, jstr(&lsblk), nets_json, procs_json, p2.len(), services_json, docker_json
    )
}

pub(crate) fn read_meminfo() -> HashMap<&'static str, f64> {
    let mut m = HashMap::new();
    let keys: [&'static str; 7] = ["MemTotal", "MemFree", "MemAvailable", "Cached", "Buffers", "SwapTotal", "SwapFree"];
    let txt = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in txt.lines() {
        if let Some((k, v)) = line.split_once(':') {
            for kk in keys.iter() {
                if k.trim() == *kk {
                    let kb = v.trim().split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                    m.insert(*kk, kb);
                }
            }
        }
    }
    m
}
