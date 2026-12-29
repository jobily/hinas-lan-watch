//! Native Windows Service Control Manager and Registry helpers (Win32 FFI, zero deps).
//! Used to inspect/control frpc and WireGuardTunnel$ services without spawning
//! sc.exe / reg.exe.

#![cfg(windows)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;
const SC_STATUS_PROCESS_INFO: u32 = 0;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_AUTO_START: u32 = 2;
const SERVICE_DEMAND_START: u32 = 3;
const SERVICE_DISABLED: u32 = 4;
const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const ERROR_MORE_DATA: u32 = 234;
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;

#[repr(C)]
#[derive(Default)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[repr(C)]
#[derive(Default)]
struct ServiceStatusProcess {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
    dw_process_id: u32,
    dw_service_flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct QueryServiceConfigW {
    dw_service_type: u32,
    dw_start_type: u32,
    dw_error_control: u32,
    lp_binary_path_name: *const u16,
    lp_load_order_group: *const u16,
    dw_tag_id: u32,
    lp_dependencies: *const u16,
    lp_service_start_name: *const u16,
    lp_display_name: *const u16,
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(lp_machine_name: *const u16, lp_database_name: *const u16, dw_desired_access: u32) -> *mut c_void;
    fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    fn OpenServiceW(h_sc_manager: *mut c_void, lp_service_name: *const u16, dw_desired_access: u32) -> *mut c_void;
    fn QueryServiceStatusEx(h_service: *mut c_void, info_level: u32, lp_buffer: *mut u8, cb_buf_size: u32, pcb_bytes_needed: *mut u32) -> i32;
    fn QueryServiceConfigW(h_service: *mut c_void, lp_service_config: *mut QueryServiceConfigW, cb_buf_size: u32, pcb_bytes_needed: *mut u32) -> i32;
    fn StartServiceW(h_service: *mut c_void, dw_num_service_args: u32, lp_service_arg_vectors: *const *const u16) -> i32;
    fn ControlService(h_service: *mut c_void, dw_control: u32, lp_service_status: *mut ServiceStatus) -> i32;
    fn ChangeServiceConfigW(
        h_service: *mut c_void, dw_service_type: u32, dw_start_type: u32, dw_error_control: u32,
        lp_binary_path_name: *const u16, lp_load_order_group: *const u16, lpdw_tag_id: *mut u32,
        lp_dependencies: *const u16, lp_service_start_name: *const u16, lp_password: *const u16,
        lp_display_name: *const u16,
    ) -> i32;
    fn RegOpenKeyExW(h_key: *mut c_void, lp_sub_key: *const u16, ul_options: u32, sam_desired: u32, ph_result: *mut *mut c_void) -> i32;
    fn RegQueryValueExW(h_key: *mut c_void, lp_value_name: *const u16, lp_reserved: *mut u32, lp_type: *mut u32, lp_data: *mut u8, lpcb_data: *mut u32) -> i32;
    fn RegEnumKeyExW(h_key: *mut c_void, dw_index: u32, lp_name: *mut u16, lpcch_name: *mut u32,
        lp_reserved: *mut u32, lp_class: *mut u16, lpcch_class: *mut u32, lpft_last_write_time: *mut c_void) -> i32;
    fn RegCloseKey(h_key: *mut c_void) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(p: *const u16) -> String {
    if p.is_null() { return String::new(); }
    let mut len = 0usize;
    unsafe {
        while *p.add(len) != 0 && len < 4096 { len += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

fn manager(access: u32) -> *mut c_void {
    unsafe { OpenSCManagerW(null(), null(), access) }
}

fn open_svc(name: &str, access: u32) -> (*mut c_void, *mut c_void) {
    let mgr = manager(SC_MANAGER_CONNECT);
    if mgr.is_null() { return (null_mut(), null_mut()); }
    let w = wide(name);
    let svc = unsafe { OpenServiceW(mgr, w.as_ptr(), access) };
    (mgr, svc)
}

/// Returns (exists, running, start_type, binary_path).
pub(crate) fn svc_info(name: &str) -> (bool, bool, String, String) {
    let (mgr, svc) = open_svc(name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if svc.is_null() {
        if !mgr.is_null() { unsafe { CloseServiceHandle(mgr); } }
        return (false, false, String::new(), String::new());
    }
    let mut sp = ServiceStatusProcess::default();
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, &mut sp as *mut _ as *mut u8,
            std::mem::size_of::<ServiceStatusProcess>() as u32, &mut needed)
    };
    let running = ok != 0 && sp.dw_current_state == SERVICE_RUNNING;

    let mut buf = vec![0u8; 4096];
    let mut cfg_needed = 0u32;
    let mut start_type = String::new();
    let mut binary = String::new();
    let cfg_ok = unsafe {
        QueryServiceConfigW(svc, buf.as_mut_ptr() as *mut QueryServiceConfigW, buf.len() as u32, &mut cfg_needed)
    };
    if cfg_ok != 0 || cfg_needed == ERROR_MORE_DATA {
        if cfg_needed > buf.len() as u32 { buf.resize(cfg_needed as usize + 64, 0); }
        let cfg_ok2 = unsafe {
            QueryServiceConfigW(svc, buf.as_mut_ptr() as *mut QueryServiceConfigW, buf.len() as u32, &mut cfg_needed)
        };
        if cfg_ok2 != 0 {
            let cfg = unsafe { &*(buf.as_ptr() as *const QueryServiceConfigW) };
            start_type = match cfg.dw_start_type {
                SERVICE_AUTO_START => "auto".to_string(),
                SERVICE_DEMAND_START => "demand".to_string(),
                SERVICE_DISABLED => "disabled".to_string(),
                _ => String::new(),
            };
            binary = from_wide(cfg.lp_binary_path_name);
        }
    }
    unsafe { CloseServiceHandle(svc); CloseServiceHandle(mgr); }
    (true, running, start_type, binary)
}

pub(crate) fn svc_start(name: &str) -> Result<(), String> {
    let (mgr, svc) = open_svc(name, SERVICE_START);
    if svc.is_null() {
        if !mgr.is_null() { unsafe { CloseServiceHandle(mgr); } }
        return Err(format!("无法打开服务 {}", name));
    }
    let ok = unsafe { StartServiceW(svc, 0, null()) };
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    unsafe { CloseServiceHandle(svc); CloseServiceHandle(mgr); }
    // ERROR_SERVICE_ALREADY_RUNNING = 1056
    if ok != 0 || err == 1056 { Ok(()) } else { Err(format!("启动服务 {} 失败（Windows 错误码 {}）", name, err)) }
}

pub(crate) fn svc_stop(name: &str) -> Result<(), String> {
    let (mgr, svc) = open_svc(name, SERVICE_STOP);
    if svc.is_null() {
        if !mgr.is_null() { unsafe { CloseServiceHandle(mgr); } }
        return Err(format!("无法打开服务 {}", name));
    }
    let mut st = ServiceStatus::default();
    let ok = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut st) };
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    unsafe { CloseServiceHandle(svc); CloseServiceHandle(mgr); }
    // ERROR_SERVICE_NOT_ACTIVE = 1062
    if ok != 0 || err == 1062 { Ok(()) } else { Err(format!("停止服务 {} 失败（Windows 错误码 {}）", name, err)) }
}

pub(crate) fn svc_set_auto_start(name: &str, auto: bool) -> Result<(), String> {
    let (mgr, svc) = open_svc(name, SERVICE_CHANGE_CONFIG);
    if svc.is_null() {
        if !mgr.is_null() { unsafe { CloseServiceHandle(mgr); } }
        return Err(format!("无法打开服务 {}（可能需要管理员权限）", name));
    }
    let start = if auto { SERVICE_AUTO_START } else { SERVICE_DEMAND_START };
    let ok = unsafe {
        ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, start, SERVICE_NO_CHANGE,
            null(), null(), null_mut(), null(), null(), null(), null())
    };
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    unsafe { CloseServiceHandle(svc); CloseServiceHandle(mgr); }
    if ok != 0 { Ok(()) } else { Err(format!("修改服务 {} 启动类型失败（Windows 错误码 {}）", name, err)) }
}

/// Read a string value from HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters.
pub(crate) fn svc_param(svc: &str, name: &str) -> String {
    let mut key: *mut c_void = null_mut();
    let path = wide(&format!(r"SYSTEM\CurrentControlSet\Services\{}\Parameters", svc));
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE as *mut c_void, path.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) } != 0 {
        return String::new();
    }
    let val_name = wide(name);
    let mut kind = 0u32;
    let mut len = 0u32;
    if unsafe { RegQueryValueExW(key, val_name.as_ptr(), null_mut(), &mut kind, null_mut(), &mut len) } != 0 {
        unsafe { RegCloseKey(key); }
        return String::new();
    }
    if len == 0 || len > 64 * 1024 {
        unsafe { RegCloseKey(key); }
        return String::new();
    }
    let mut buf = vec![0u8; len as usize + 2];
    let mut out_len = len;
    let ok = unsafe { RegQueryValueExW(key, val_name.as_ptr(), null_mut(), &mut kind, buf.as_mut_ptr(), &mut out_len) };
    unsafe { RegCloseKey(key); }
    if ok != 0 { return String::new(); }
    let units: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    if kind == REG_MULTI_SZ {
        let first: Vec<u16> = units.iter().take_while(|&&u| u != 0).copied().collect();
        return String::from_utf16_lossy(&first);
    }
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let s = String::from_utf16_lossy(&units[..end]);
    if kind == REG_EXPAND_SZ {
        // Expand simple %VAR% references using environment variables.
        let mut out = String::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if let Some(end_pct) = s[i + 1..].find('%') {
                    let var = &s[i + 1..i + 1 + end_pct];
                    out.push_str(&std::env::var(var).unwrap_or_else(|_| format!("%{}%", var)));
                    i += end_pct + 2;
                    continue;
                }
            }
            // push full char at byte index i
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        return out;
    }
    s
}

/// Enumerate service names under HKLM\SYSTEM\CurrentControlSet\Services with a prefix.
pub(crate) fn svc_names_with_prefix(prefix: &str) -> Vec<String> {
    let mut key: *mut c_void = null_mut();
    let path = wide(r"SYSTEM\CurrentControlSet\Services");
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE as *mut c_void, path.as_ptr(), 0, KEY_ENUMERATE_SUB_KEYS, &mut key) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut len = name_buf.len() as u32;
        let ok = unsafe { RegEnumKeyExW(key, idx, name_buf.as_mut_ptr(), &mut len, null_mut(), null_mut(), null_mut(), null_mut()) };
        if ok != 0 { break; }
        let name = String::from_utf16_lossy(&name_buf[..len as usize]);
        if name.starts_with(prefix) { out.push(name); }
        idx += 1;
        if idx > 20000 { break; }
    }
    unsafe { RegCloseKey(key); }
    out
}
