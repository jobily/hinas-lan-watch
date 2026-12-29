//! Automatic LAN subnet detection from the host's active physical network adapter.
//!
//! Windows uses `GetAdaptersInfo` (iphlpapi) so VPN / virtual / loopback interfaces
//! are never mistaken for the physical LAN. Linux uses the default-route interface
//! IP. A UDP connect to the default route is used as a tie-breaker when several
//! physical adapters are up.

use std::net::UdpSocket;

fn subnet_of(ip: &str) -> Option<String> {
    let o: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if o.len() != 4 { return None; }
    if o[0] == 0 || o[0] == 127 || (o[0] == 169 && o[1] == 254) || o[0] >= 224 { return None; }
    Some(format!("{}.{}.{}", o[0], o[1], o[2]))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn ipv4_bytes(s: &str) -> Option<[u8; 4]> {
    let o: Vec<u8> = s.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if o.len() == 4 { Some([o[0], o[1], o[2], o[3]]) } else { None }
}

/// IP chosen by the OS default route (read-only UDP connect, no packets sent).
fn default_route_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip().to_string();
    subnet_of(&ip).map(|_| ip)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_private_lan(ip: &str) -> bool {
    match ipv4_bytes(ip) {
        Some([10, _, _, _]) => true,
        Some([172, b, _, _]) if (16..=31).contains(&b) => true,
        Some([192, 168, _, _]) => true,
        _ => false,
    }
}

#[cfg(windows)]
mod win_adapters {
    use super::*;
    use std::ffi::c_void;

    const MAX_ADAPTER_NAME_LENGTH: usize = 256;
    const MAX_ADAPTER_DESCRIPTION_LENGTH: usize = 128;
    const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const MIB_IF_TYPE_ETHERNET: u32 = 6;
    const MIB_IF_TYPE_IEEE80211: u32 = 71;

    #[repr(C)]
    struct IpAddrString {
        next: *mut IpAddrString,
        ip_address: [u8; 16],
        ip_mask: [u8; 16],
        context: u32,
    }

    #[repr(C)]
    struct IpAdapterInfo {
        next: *mut IpAdapterInfo,
        combo_index: u32,
        adapter_name: [u8; MAX_ADAPTER_NAME_LENGTH + 4],
        description: [u8; MAX_ADAPTER_DESCRIPTION_LENGTH + 4],
        address_length: u32,
        address: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
        index: u32,
        if_type: u32,
        dhcp_enabled: u32,
        current_ip_address: *mut c_void,
        ip_address_list: IpAddrString,
        gateway_list: IpAddrString,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersInfo(p_adapter_info: *mut IpAdapterInfo, size_of_adapter_info: *mut u32) -> u32;
    }

    fn cstr(buf: &[u8]) -> String {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).trim().to_string()
    }

    pub(super) fn list() -> Vec<(String, u32, String)> {
        let mut size = 16 * 1024u32;
        let mut buf: Vec<u8> = vec![0; size as usize];
        let ret = unsafe { GetAdaptersInfo(buf.as_mut_ptr() as *mut IpAdapterInfo, &mut size) };
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize + 1024, 0);
            if unsafe { GetAdaptersInfo(buf.as_mut_ptr() as *mut IpAdapterInfo, &mut size) } != 0 {
                return Vec::new();
            }
        } else if ret != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = buf.as_ptr() as *const IpAdapterInfo;
        let mut guard = 0;
        while !cur.is_null() && guard < 64 {
            guard += 1;
            let a = unsafe { &*cur };
            let ip = cstr(&a.ip_address_list.ip_address);
            let gw = cstr(&a.gateway_list.ip_address);
            if subnet_of(&ip).is_some() {
                out.push((ip, a.if_type, gw));
            }
            cur = a.next;
        }
        out
    }

    pub(super) fn is_physical(if_type: u32) -> bool {
        if_type == MIB_IF_TYPE_ETHERNET || if_type == MIB_IF_TYPE_IEEE80211
    }
}

/// Detect the /24 of the active physical LAN adapter.
/// Returns `(subnet, adapter_ip)` so callers can log what was detected.
pub(crate) fn detect_lan_subnet() -> Option<(String, String)> {
    let route_ip = default_route_ip();

    #[cfg(windows)]
    {
        let adapters = win_adapters::list();
        let mut best: Option<(i32, String, String)> = None;
        for (ip, if_type, gw) in adapters {
            let physical = win_adapters::is_physical(if_type);
            let has_gw = subnet_of(&gw).is_some();
            // Skip VPN / tunnel / loopback / APIPA / virtual adapters without a gateway.
            if !physical || !has_gw { continue; }
            let mut score = 0;
            if route_ip.as_deref() == Some(ip.as_str()) { score += 100; }
            if is_private_lan(&ip) { score += 20; }
            if gw.starts_with("192.168.") || gw.starts_with("172.") || gw.starts_with("10.") { score += 5; }
            if best.as_ref().map(|(s, _, _)| score > *s).unwrap_or(true) {
                best = Some((score, ip.clone(), ip));
            }
        }
        if let Some((_, ip, _)) = best {
            if let Some(sub) = subnet_of(&ip) { return Some((sub, ip)); }
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(ip) = &route_ip {
            if let Some(sub) = subnet_of(ip) {
                return Some((sub, ip.clone()));
            }
        }
    }

    // Fallback for Windows when adapter enumeration fails.
    if let Some(ip) = route_ip {
        if let Some(sub) = subnet_of(&ip) {
            return Some((sub, ip));
        }
    }
    None
}
