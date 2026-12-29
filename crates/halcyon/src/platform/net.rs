use std::collections::HashSet;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::ptr;

use halcyon_core::netaddr::{LocalIface, NetInfoProvider};
use halcyon_core::traffic::{is_virtual_adapter, CounterReader, CounterSample};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_BUFFER_OVERFLOW, HANDLE, HMODULE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIfTable2, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LoadLibraryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

use super::security::to_wide;

pub struct WinNetInfo;

#[derive(Clone)]
struct AdapterRow {
    if_index: u32,
    luid: u64,
    name: String,
    desc: String,
    ips: Vec<String>,
    mac: String,
    gateways: Vec<String>,
    dns_suffix: String,
    is_virtual: bool,
}

fn enumerate_adapters() -> Vec<AdapterRow> {
    let mut out = Vec::new();
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 16 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;

    unsafe {
        for _ in 0..3 {
            let words = (size as usize).div_ceil(8).max(1);
            buf.resize(words, 0);
            let rc = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if rc == 0 {
                ok = true;
                break;
            }
            if rc != ERROR_BUFFER_OVERFLOW {
                return out;
            }
        }
        if !ok {
            return out;
        }
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            if a.OperStatus == IfOperStatusUp
                && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                && a.IfType != IF_TYPE_TUNNEL
            {
                let name = pwstr_to_string(a.FriendlyName);
                let desc = pwstr_to_string(a.Description);
                let dns_suffix = pwstr_to_string(a.DnsSuffix).trim().trim_matches('.').to_string();
                let is_virt = is_virtual_adapter(&name, &desc);
                let mac = if a.PhysicalAddressLength == 6 {
                    format!(
                        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        a.PhysicalAddress[0],
                        a.PhysicalAddress[1],
                        a.PhysicalAddress[2],
                        a.PhysicalAddress[3],
                        a.PhysicalAddress[4],
                        a.PhysicalAddress[5]
                    )
                } else {
                    String::new()
                };

                let mut ips = Vec::new();
                let mut ua = a.FirstUnicastAddress;
                while !ua.is_null() {
                    if let Some(ip) = sockaddr_v4(
                        (*ua).Address.lpSockaddr as *const _,
                        (*ua).Address.iSockaddrLength,
                    ) {
                        ips.push(ip);
                    }
                    ua = (*ua).Next;
                }

                let mut gateways = Vec::new();
                let mut gw = a.FirstGatewayAddress;
                while !gw.is_null() {
                    if let Some(ip) = sockaddr_v4(
                        (*gw).Address.lpSockaddr as *const _,
                        (*gw).Address.iSockaddrLength,
                    ) {
                        if ip != "0.0.0.0" {
                            gateways.push(ip);
                        }
                    }
                    gw = (*gw).Next;
                }

                out.push(AdapterRow {
                    if_index: a.Anonymous1.Anonymous.IfIndex,
                    luid: a.Luid.Value,
                    name,
                    desc,
                    ips,
                    mac,
                    gateways,
                    dns_suffix,
                    is_virtual: is_virt,
                });
            }
            cur = a.Next;
        }
    }
    out
}

unsafe fn sockaddr_v4(sa: *const SOCKADDR_IN, len: i32) -> Option<String> {
    if sa.is_null() || len < std::mem::size_of::<SOCKADDR_IN>() as i32 {
        return None;
    }
    if (*sa).sin_family != AF_INET {
        return None;
    }
    let bytes = (*sa).sin_addr.S_un.S_un_b;
    Some(Ipv4Addr::new(bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4).to_string())
}

unsafe fn pwstr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 && len < 1024 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

impl NetInfoProvider for WinNetInfo {
    fn list_ipv4(&self) -> Vec<LocalIface> {
        let mut out = Vec::new();
        for a in enumerate_adapters() {
            for ip in a.ips {
                out.push(LocalIface {
                    name: a.name.clone(),
                    description: a.desc.clone(),
                    ipv4: ip,
                    mac: a.mac.clone(),
                    is_virtual: a.is_virtual,
                });
            }
        }
        out
    }

    fn default_gateways(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for a in enumerate_adapters() {
            if a.is_virtual {
                continue;
            }
            for gw in a.gateways {
                if seen.insert(gw.clone()) {
                    out.push(gw);
                }
            }
        }
        out
    }

    fn dns_suffixes(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for a in enumerate_adapters() {
            if a.is_virtual {
                continue;
            }
            if a.dns_suffix.contains('.') && seen.insert(a.dns_suffix.to_ascii_lowercase()) {
                out.push(a.dns_suffix);
            }
        }
        out
    }

    fn wifi_ssids(&self) -> Vec<String> {
        read_connected_wifi_ssids()
    }
}

// ---- Dynamic wlanapi.dll loader (zero static import dependency) ----

const WLAN_API_VERSION_2_0: u32 = 2;
const WLAN_INTERFACE_STATE_CONNECTED: i32 = 1;
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: i32 = 7;

#[repr(C)]
#[derive(Clone, Copy)]
struct Dot11Ssid {
    u_ssid_length: u32,
    uc_ssid: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanInterfaceInfo {
    interface_guid: GUID,
    str_interface_description: [u16; 256],
    is_state: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanInterfaceInfoList {
    dw_number_of_items: u32,
    dw_index: u32,
    interface_info: [WlanInterfaceInfo; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanAssociationAttributes {
    dot11_ssid: Dot11Ssid,
    dot11_bss_type: i32,
    dot11_bssid: [u8; 6],
    dot11_phy_type: i32,
    u_dot11_phy_index: u32,
    wlan_signal_quality: u32,
    ul_rx_rate: u32,
    ul_tx_rate: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanSecurityAttributes {
    b_security_enabled: i32,
    b_one_x_enabled: i32,
    dot11_auth_algorithm: i32,
    dot11_cipher_algorithm: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanConnectionAttributes {
    is_state: i32,
    wlan_connection_mode: i32,
    str_profile_name: [u16; 256],
    wlan_association_attributes: WlanAssociationAttributes,
    wlan_security_attributes: WlanSecurityAttributes,
}

type FnWlanOpenHandle =
    unsafe extern "system" fn(u32, *const c_void, *mut u32, *mut HANDLE) -> u32;
type FnWlanEnumInterfaces =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut *mut WlanInterfaceInfoList) -> u32;
type FnWlanQueryInterface = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    i32,
    *const c_void,
    *mut u32,
    *mut *mut c_void,
    *mut i32,
) -> u32;
type FnWlanFreeMemory = unsafe extern "system" fn(*const c_void);
type FnWlanCloseHandle = unsafe extern "system" fn(HANDLE, *const c_void) -> u32;

struct DllGuard(HMODULE);
impl Drop for DllGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct WlanHandleGuard {
    handle: HANDLE,
    close_fn: FnWlanCloseHandle,
}
impl Drop for WlanHandleGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                (self.close_fn)(self.handle, ptr::null());
            }
        }
    }
}

struct WlanMemGuard {
    ptr: *const c_void,
    free_fn: FnWlanFreeMemory,
}
impl Drop for WlanMemGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                (self.free_fn)(self.ptr);
            }
        }
    }
}

fn read_connected_wifi_ssids() -> Vec<String> {
    let mut out = Vec::new();
    let dll_name = to_wide("wlanapi.dll");

    unsafe {
        let mut hmod = LoadLibraryExW(
            dll_name.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if hmod.is_null() {
            hmod = LoadLibraryW(dll_name.as_ptr());
        }
        if hmod.is_null() {
            return out;
        }
        let _dll_guard = DllGuard(hmod);

        let p_open = GetProcAddress(hmod, c"WlanOpenHandle".as_ptr().cast());
        let p_enum = GetProcAddress(hmod, c"WlanEnumInterfaces".as_ptr().cast());
        let p_query = GetProcAddress(hmod, c"WlanQueryInterface".as_ptr().cast());
        let p_free = GetProcAddress(hmod, c"WlanFreeMemory".as_ptr().cast());
        let p_close = GetProcAddress(hmod, c"WlanCloseHandle".as_ptr().cast());

        let (Some(p_open), Some(p_enum), Some(p_query), Some(p_free), Some(p_close)) =
            (p_open, p_enum, p_query, p_free, p_close)
        else {
            return out;
        };

        let wlan_open: FnWlanOpenHandle = std::mem::transmute(p_open);
        let wlan_enum: FnWlanEnumInterfaces = std::mem::transmute(p_enum);
        let wlan_query: FnWlanQueryInterface = std::mem::transmute(p_query);
        let wlan_free: FnWlanFreeMemory = std::mem::transmute(p_free);
        let wlan_close: FnWlanCloseHandle = std::mem::transmute(p_close);

        let mut negotiated_ver: u32 = 0;
        let mut client_handle: HANDLE = ptr::null_mut();
        if wlan_open(
            WLAN_API_VERSION_2_0,
            ptr::null(),
            &mut negotiated_ver,
            &mut client_handle,
        ) != 0
            || client_handle.is_null()
        {
            return out;
        }
        let _handle_guard = WlanHandleGuard {
            handle: client_handle,
            close_fn: wlan_close,
        };

        let mut list_ptr: *mut WlanInterfaceInfoList = ptr::null_mut();
        if wlan_enum(client_handle, ptr::null(), &mut list_ptr) != 0 || list_ptr.is_null() {
            return out;
        }
        let _list_guard = WlanMemGuard {
            ptr: list_ptr.cast(),
            free_fn: wlan_free,
        };

        let count = (*list_ptr).dw_number_of_items as usize;
        let base = ptr::addr_of!((*list_ptr).interface_info).cast::<WlanInterfaceInfo>();
        let mut seen = HashSet::new();

        for i in 0..count {
            let info = &*base.add(i);
            if info.is_state != WLAN_INTERFACE_STATE_CONNECTED {
                continue;
            }
            let mut data_size: u32 = 0;
            let mut data_ptr: *mut c_void = ptr::null_mut();
            let mut value_type: i32 = 0;
            let rc = wlan_query(
                client_handle,
                &info.interface_guid,
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                ptr::null(),
                &mut data_size,
                &mut data_ptr,
                &mut value_type,
            );
            if rc != 0 || data_ptr.is_null() {
                continue;
            }
            let _conn_guard = WlanMemGuard {
                ptr: data_ptr.cast_const(),
                free_fn: wlan_free,
            };
            if (data_size as usize) < std::mem::size_of::<WlanConnectionAttributes>() {
                continue;
            }
            let conn = &*data_ptr.cast::<WlanConnectionAttributes>();
            let ssid = &conn.wlan_association_attributes.dot11_ssid;
            let len = (ssid.u_ssid_length as usize).min(ssid.uc_ssid.len());
            if len == 0 {
                continue;
            }
            let text = String::from_utf8_lossy(&ssid.uc_ssid[..len])
                .trim()
                .to_string();
            if !text.is_empty() && seen.insert(text.to_lowercase()) {
                out.push(text);
            }
        }
    }

    out
}

/// 64-bit network byte counter reader backed by `GetIfTable2` (immune to 4 GB wrap).
pub struct WinCounterReader;

impl CounterReader for WinCounterReader {
    fn read(&self, preferred_ip: Option<&str>) -> Option<CounterSample> {
        let adapters = enumerate_adapters();
        let mut table_ptr: *mut MIB_IF_TABLE2 = ptr::null_mut();
        let rc = unsafe { GetIfTable2(&mut table_ptr) };
        if rc != 0 || table_ptr.is_null() {
            return None;
        }
        let rows = unsafe {
            let count = (*table_ptr).NumEntries as usize;
            std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count)
        };

        let find_counts = |luid: u64, if_idx: u32| -> Option<(u64, u64)> {
            rows.iter()
                .find(|r| unsafe { r.InterfaceLuid.Value } == luid || (if_idx != 0 && r.InterfaceIndex == if_idx))
                .map(|r| (r.InOctets, r.OutOctets))
        };

        let result = (|| {
            if let Some(ip) = preferred_ip.map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(a) = adapters.iter().find(|a| a.ips.iter().any(|x| x == ip)) {
                    if let Some((rx, tx)) = find_counts(a.luid, a.if_index) {
                        return Some(CounterSample {
                            id: format!("luid:{}", a.luid),
                            name: a.name.clone(),
                            rx_bytes: rx,
                            tx_bytes: tx,
                        });
                    }
                }
            }
            let mut best: Option<CounterSample> = None;
            let mut best_total: u64 = 0;
            for a in &adapters {
                if a.is_virtual {
                    continue;
                }
                if let Some((rx, tx)) = find_counts(a.luid, a.if_index) {
                    let tot = rx.saturating_add(tx);
                    if best.is_none() || tot > best_total {
                        best_total = tot;
                        best = Some(CounterSample {
                            id: format!("luid:{}", a.luid),
                            name: a.name.clone(),
                            rx_bytes: rx,
                            tx_bytes: tx,
                        });
                    }
                }
            }
            best
        })();

        unsafe { FreeMibTable(table_ptr as _) };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn wlan_struct_layouts_match_windows_abi() {
        assert_eq!(size_of::<Dot11Ssid>(), 36);
        assert_eq!(size_of::<WlanInterfaceInfo>(), 532);
        assert_eq!(offset_of!(WlanInterfaceInfo, str_interface_description), 16);
        assert_eq!(offset_of!(WlanInterfaceInfo, is_state), 528);
        assert_eq!(offset_of!(WlanInterfaceInfoList, interface_info), 8);
        assert_eq!(size_of::<WlanAssociationAttributes>(), 68);
        assert_eq!(offset_of!(WlanAssociationAttributes, dot11_bssid), 40);
        assert_eq!(offset_of!(WlanAssociationAttributes, dot11_phy_type), 48);
        assert_eq!(size_of::<WlanSecurityAttributes>(), 16);
        assert_eq!(size_of::<WlanConnectionAttributes>(), 604);
        assert_eq!(
            offset_of!(WlanConnectionAttributes, wlan_association_attributes),
            520
        );
        assert_eq!(
            offset_of!(WlanConnectionAttributes, wlan_security_attributes),
            588
        );
    }

    #[test]
    fn win_net_info_snapshot_runs_safely() {
        let snap = WinNetInfo.snapshot();
        for s in &snap.ssids {
            assert!(!s.trim().is_empty());
            assert_eq!(s, s.trim());
        }
        for gw in &snap.gateways {
            assert!(gw.parse::<Ipv4Addr>().is_ok(), "invalid gateway: {gw}");
        }
        for ip in &snap.ipv4s {
            assert!(ip.parse::<Ipv4Addr>().is_ok(), "invalid ipv4: {ip}");
        }
    }
}
