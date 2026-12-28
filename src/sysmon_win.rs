//! Windows system telemetry via a single PowerShell CIM/process snapshot.
//! Output JSON shape is identical to the Unix `/api/sys/overview` endpoint.

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Instant, Duration};
use crate::common::*;

const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$ErrorActionPreference='SilentlyContinue'
$os=Get-CimInstance Win32_OperatingSystem
$cs=Get-CimInstance Win32_ComputerSystem
$cp=Get-CimInstance Win32_Processor | Select-Object -First 1
$cpuAll=@(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor)
$tot=$cpuAll | Where-Object {$_.Name -eq '_Total'} | Select-Object -First 1
$cores=@($cpuAll | Where-Object {$_.Name -ne '_Total'})
$sys=Get-CimInstance Win32_PerfFormattedData_PerfOS_System | Select-Object -First 1
$up=[math]::Max(0,[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds)
$cpuPct=[double]$tot.PercentProcessorTime
$corePct=@($cores | ForEach-Object {[double]$_.PercentProcessorTime})
$memTotal=[math]::Round($os.TotalVisibleMemorySize/1024,0)
$memFree=[math]::Round($os.FreePhysicalMemory/1024,0)
$memUsed=[math]::Max(0,$memTotal-$memFree)
$memPct=if($memTotal -gt 0){[math]::Round(100*$memUsed/$memTotal,1)}else{0}
$swapTotal=[math]::Round($os.TotalVirtualMemorySize/1024,0)
$swapUsed=[math]::Max(0,$swapTotal-$memTotal)
$swapPct=if($swapTotal -gt 0){[math]::Round(100*$swapUsed/$swapTotal,1)}else{0}
$disks=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  $size=[double]$_.Size; $free=[double]$_.FreeSpace; $used=$size-$free
  $pct=if($size -gt 0){[math]::Round(100*$used/$size,1)}else{0}
  [pscustomobject]@{fs=$_.DeviceID;type=[string]$_.FileSystem;size=[math]::Round($size/1GB,1).ToString()+'G';used=[math]::Round($used/1GB,1).ToString()+'G';avail=[math]::Round($free/1GB,1).ToString()+'G';percent=$pct;mount=$_.DeviceID}
})
$nets=@(Get-CimInstance Win32_NetworkAdapter | Where-Object {$_.NetConnectionStatus -eq 2} | ForEach-Object {
  $cfg=Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($_.InterfaceIndex)"
  $ips=@($cfg.IPAddress | Where-Object {$_ -match '^\d+\.\d+\.\d+\.\d+$'})
  [pscustomobject]@{iface=[string]$_.Name;ips=$ips;speed=[math]::Round([double]$_.Speed/1000000,0);mac=[string]$_.MACAddress;up=$true}
})
$p1=@{}
foreach($p in Get-Process){$p1[$p.Id]=[double]$p.CPU}
Start-Sleep -Milliseconds 300
$all=@(Get-Process)
$nc=[math]::Max(1,$cores.Count)
$plist=@()
foreach($p in $all){
  $old=if($p1.ContainsKey($p.Id)){[double]$p1[$p.Id]}else{0}
  $dcpu=[math]::Max(0,[double]$p.CPU-$old)
  $cp=[math]::Min(100,[math]::Round(100*$dcpu/0.3/$nc,1))
  $ws=[double]$p.WorkingSet64
  $mm=[math]::Round($ws/1MB,1)
  $mp=if($memTotal -gt 0){[math]::Round(100*($ws/1MB)/$memTotal,1)}else{0}
  $plist+=[pscustomobject]@{pid=$p.Id;name=[string]$p.ProcessName;state='R';cpu=$cp;memMB=$mm;memPct=$mp;threads=$p.Threads.Count;cmd=[string]$p.Path}
}
$svcs=@(Get-Service | Where-Object {$_.Status -eq 'Running'} | Sort-Object Name | Select-Object -First 60 | ForEach-Object {
  [pscustomobject]@{unit=$_.Name+'.service';active='active';sub='running';desc=[string]$_.DisplayName}
})
$q=[double]$sys.ProcessorQueueLength
$out=[pscustomobject]@{
  hostname=[string]$env:COMPUTERNAME
  model=([string]$cs.Manufacturer+' '+[string]$cs.Model).Trim()
  os=[string]$os.Caption
  kernel=[string]$os.Version
  cpuModel=[string]$cp.Name
  cpuCores=[int]$cp.NumberOfLogicalProcessors
  freqMhz=[math]::Round([double]$cp.CurrentClockSpeed,0)
  maxFreqMhz=[math]::Round([double]$cp.MaxClockSpeed,0)
  uptimeSec=$up
  cpuPercent=$cpuPct
  cores=$corePct
  load1=$q;load5=$q;load15=$q
  memTotalMB=$memTotal;memUsedMB=$memUsed;memAvailMB=$memFree;memPct=$memPct;memCachedMB=0
  swapTotalMB=$swapTotal;swapUsedMB=$swapUsed;swapPct=$swapPct
  disks=$disks;nets=$nets;procs=$plist;services=$svcs
}
$out | ConvertTo-Json -Depth 5 -Compress
"#;

static WIN_CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);

pub(crate) fn sys_overview_json() -> String {
    if let Ok(g) = WIN_CACHE.lock() {
        if let Some((ts, ref body)) = *g {
            if ts.elapsed() < Duration::from_secs(3) { return body.clone(); }
        }
    }
    let body = collect_overview();
    if let Ok(mut g) = WIN_CACHE.lock() {
        *g = Some((Instant::now(), body.clone()));
    }
    body
}

fn get_s(v: &JVal, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn get_f(v: &JVal, k: &str) -> f64 {
    v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0)
}
fn get_i(v: &JVal, k: &str) -> i64 {
    v.get(k).and_then(|x| x.as_i64()).unwrap_or(0)
}
fn get_b(v: &JVal, k: &str) -> bool {
    v.get(k).and_then(|x| x.as_bool()).unwrap_or(false)
}
fn items<'a>(v: &'a JVal, k: &str) -> Vec<&'a JVal> {
    v.get(k).and_then(|x| x.as_arr()).map(|a| a.iter().collect()).unwrap_or_default()
}

fn collect_overview() -> String {
    let out = match Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", PS_SCRIPT])
        .stdin(Stdio::null()).output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => String::new(),
    };
    let v = match parse_json(&out) {
        Some(v) if v.as_obj().is_some() => v,
        _ => return j_err("无法采集 Windows 系统信息"),
    };
    let now = now_ts();
    let uptime = get_i(&v, "uptimeSec").max(0);

    let cores: Vec<String> = items(&v, "cores").iter().map(|x| num2(x.as_f64().unwrap_or(0.0))).collect();
    let disks: Vec<String> = items(&v, "disks").iter().map(|d| format!(
        "{{\"fs\":{},\"type\":{},\"size\":{},\"used\":{},\"avail\":{},\"percent\":{},\"mount\":{}}}",
        jstr(&get_s(d, "fs")), jstr(&get_s(d, "type")), jstr(&get_s(d, "size")),
        jstr(&get_s(d, "used")), jstr(&get_s(d, "avail")), num2(get_f(d, "percent")), jstr(&get_s(d, "mount"))
    )).collect();
    let nets: Vec<String> = items(&v, "nets").iter().map(|n| {
        let ips: Vec<String> = items(n, "ips").iter().filter_map(|x| x.as_str().map(jstr)).collect();
        format!(
            "{{\"iface\":{},\"ips\":[{}],\"speed\":{},\"mac\":{},\"up\":{}}}",
            jstr(&get_s(n, "iface")), ips.join(","), get_i(n, "speed"),
            jstr(&get_s(n, "mac")), get_b(n, "up")
        )
    }).collect();
    let services: Vec<String> = items(&v, "services").iter().map(|s| format!(
        "{{\"unit\":{},\"active\":{},\"sub\":{},\"desc\":{}}}",
        jstr(&get_s(s, "unit")), jstr(&get_s(s, "active")), jstr(&get_s(s, "sub")), jstr(&get_s(s, "desc"))
    )).collect();
    let procs = items(&v, "procs");
    let procs_json: Vec<String> = procs.iter().map(|p| {
        let mut cmd = get_s(p, "cmd");
        if cmd.is_empty() { cmd = format!("[{}]", get_s(p, "name")); }
        if cmd.chars().count() > 110 { cmd = cmd.chars().take(110).collect::<String>() + "..."; }
        format!(
            "{{\"pid\":{},\"name\":{},\"state\":{},\"cpu\":{},\"memMB\":{},\"memPct\":{},\"threads\":{},\"cmd\":{}}}",
            get_i(p, "pid"), jstr(&get_s(p, "name")), jstr(&get_s(p, "state")),
            num2(get_f(p, "cpu")), num2(get_f(p, "memMB")), num2(get_f(p, "memPct")),
            get_i(p, "threads"), jstr(&cmd)
        )
    }).collect();

    let docker_out = cached_cmd(10000, "docker", &["ps", "--format", "{{.Names}}|{{.Status}}|{{.Image}}"]);
    let docker: Vec<String> = docker_out.lines().filter_map(|line| {
        let p: Vec<&str> = line.split('|').collect();
        if p.len() < 3 { return None; }
        Some(format!("{{\"name\":{},\"status\":{},\"image\":{}}}", jstr(p[0]), jstr(p[1]), jstr(p[2])))
    }).collect();

    format!(
        "{{\"ok\":true,\"ts\":{},\"host\":{{\"hostname\":{},\"model\":{},\"os\":{},\"kernel\":{},\"arch\":{},\"cpuModel\":{},\"cpuCores\":{},\"freqMhz\":{},\"maxFreqMhz\":{},\"uptimeSec\":{},\"bootTime\":{}}},\"cpu\":{{\"percent\":{},\"cores\":[{}],\"load1\":{},\"load5\":{},\"load15\":{},\"tempC\":0,\"temps\":[]}},\"mem\":{{\"totalMB\":{},\"usedMB\":{},\"availMB\":{},\"percent\":{},\"cachedMB\":{},\"swapTotalMB\":{},\"swapUsedMB\":{},\"swapPercent\":{}}},\"disks\":[{}],\"lsblk\":\"\",\"nets\":[{}],\"procs\":[{}],\"procTotal\":{},\"services\":[{}],\"docker\":[{}]}}",
        now,
        jstr(&get_s(&v, "hostname")), jstr(&get_s(&v, "model")), jstr(&get_s(&v, "os")),
        jstr(&get_s(&v, "kernel")), jstr(std::env::consts::ARCH), jstr(&get_s(&v, "cpuModel")),
        get_i(&v, "cpuCores"), num2(get_f(&v, "freqMhz")), num2(get_f(&v, "maxFreqMhz")),
        uptime, now - uptime,
        num2(get_f(&v, "cpuPercent")), cores.join(","),
        num2(get_f(&v, "load1")), num2(get_f(&v, "load5")), num2(get_f(&v, "load15")),
        get_i(&v, "memTotalMB"), get_i(&v, "memUsedMB"), get_i(&v, "memAvailMB"),
        num2(get_f(&v, "memPct")), get_i(&v, "memCachedMB"),
        get_i(&v, "swapTotalMB"), get_i(&v, "swapUsedMB"), num2(get_f(&v, "swapPct")),
        disks.join(","), nets.join(","), procs_json.join(","), procs.len(),
        services.join(","), docker.join(",")
    )
}
