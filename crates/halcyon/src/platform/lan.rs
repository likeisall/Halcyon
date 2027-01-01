use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::Once;
use std::time::{Duration, Instant};

use halcyon_core::lan::{ArpNeighbor, LanPlatform, RawLanIface};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GetIpNetTable, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, SendARP,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, ICMP_ECHO_REPLY,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH, MIB_IPNETROW_LH,
    MIB_IPNETTABLE, MIB_IPNET_TYPE_DYNAMIC, MIB_IPNET_TYPE_INVALID, MIB_IPNET_TYPE_STATIC,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    getnameinfo, WSAStartup, AF_INET, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, WSADATA,
};

pub struct WinLanPlatform;

static WSA_INIT: Once = Once::new();

fn ensure_wsa() {
    WSA_INIT.call_once(|| unsafe {
        let mut data: WSADATA = std::mem::zeroed();
        let _ = WSAStartup(0x0202, &mut data);
    });
}

unsafe fn sockaddr_v4(sa: *const SOCKADDR_IN, len: i32) -> Option<Ipv4Addr> {
    if sa.is_null() || len < std::mem::size_of::<SOCKADDR_IN>() as i32 {
        return None;
    }
    let sin = ptr::read_unaligned(sa);
    if sin.sin_family != AF_INET {
        return None;
    }
    let bytes = sin.sin_addr.S_un.S_un_b;
    Some(Ipv4Addr::new(bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4))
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

impl LanPlatform for WinLanPlatform {
    fn list_lan_ifaces(&self) -> Vec<RawLanIface> {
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
                    let description = pwstr_to_string(a.Description);
                    let if_index = a.Anonymous1.Anonymous.IfIndex;
                    let mac = if a.PhysicalAddressLength == 6 {
                        format!(
                            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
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

                    let mut gateway = String::new();
                    let mut gw = a.FirstGatewayAddress;
                    while !gw.is_null() {
                        if let Some(ip) = sockaddr_v4(
                            (*gw).Address.lpSockaddr as *const _,
                            (*gw).Address.iSockaddrLength,
                        ) {
                            if !ip.is_unspecified() {
                                gateway = ip.to_string();
                                break;
                            }
                        }
                        gw = (*gw).Next;
                    }

                    let mut ua = a.FirstUnicastAddress;
                    while !ua.is_null() {
                        if let Some(ip) = sockaddr_v4(
                            (*ua).Address.lpSockaddr as *const _,
                            (*ua).Address.iSockaddrLength,
                        ) {
                            let prefix_len = (*ua).OnLinkPrefixLength;
                            if (1..=32).contains(&prefix_len) {
                                out.push(RawLanIface {
                                    if_index,
                                    name: name.clone(),
                                    description: description.clone(),
                                    ipv4: ip,
                                    prefix_len,
                                    mac: mac.clone(),
                                    gateway: gateway.clone(),
                                });
                            }
                        }
                        ua = (*ua).Next;
                    }
                }
                cur = a.Next;
            }
        }
        out
    }

    fn read_arp_table(&self) -> Vec<ArpNeighbor> {
        let mut out = Vec::new();
        let mut size = 0u32;
        unsafe {
            let rc = GetIpNetTable(ptr::null_mut(), &mut size, 0);
            if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
                return out;
            }
            if size == 0 || size > 4 * 1024 * 1024 {
                return out;
            }
            // Add slack in case table grows between size query and read.
            size = size.saturating_add(2048);
            let mut buf: Vec<u64> = Vec::new();
            let mut ok = false;
            for _ in 0..3 {
                let words = (size as usize).div_ceil(8).max(1);
                buf.resize(words, 0);
                let r = GetIpNetTable(buf.as_mut_ptr() as *mut MIB_IPNETTABLE, &mut size, 0);
                if r == 0 {
                    ok = true;
                    break;
                }
                if r != ERROR_INSUFFICIENT_BUFFER {
                    return out;
                }
                size = size.saturating_add(2048);
            }
            if !ok {
                return out;
            }
            let buf_bytes = buf.len() * std::mem::size_of::<u64>();
            let table_off = std::mem::offset_of!(MIB_IPNETTABLE, table);
            if buf_bytes < table_off {
                return out;
            }
            let table_ptr = buf.as_ptr() as *const MIB_IPNETTABLE;
            let dw_num = ptr::addr_of!((*table_ptr).dwNumEntries).read();
            let row_size = std::mem::size_of::<MIB_IPNETROW_LH>();
            let max_rows = buf_bytes.saturating_sub(table_off) / row_size;
            let count = (dw_num as usize).min(max_rows);
            let base = ptr::addr_of!((*table_ptr).table).cast::<MIB_IPNETROW_LH>();
            for i in 0..count {
                let row = ptr::read(base.add(i));
                let ty = row.Anonymous.Type;
                if ty == MIB_IPNET_TYPE_INVALID {
                    continue;
                }
                if row.dwPhysAddrLen != 6 {
                    continue;
                }
                let b = row.bPhysAddr;
                if b[0..6] == [0, 0, 0, 0, 0, 0] || b[0..6] == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] {
                    continue;
                }
                let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
                let mac = format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    b[0], b[1], b[2], b[3], b[4], b[5]
                );
                let state = if ty == MIB_IPNET_TYPE_DYNAMIC {
                    "reachable"
                } else if ty == MIB_IPNET_TYPE_STATIC {
                    "permanent"
                } else {
                    "stale"
                };
                out.push(ArpNeighbor {
                    ip,
                    mac,
                    if_index: row.dwIndex,
                    state: state.to_string(),
                });
            }
        }
        out
    }

    fn arp_probe(&self, ip: Ipv4Addr, src_ip: Option<Ipv4Addr>) -> Option<String> {
        let dest = u32::from_ne_bytes(ip.octets());
        let src = src_ip.map(|s| u32::from_ne_bytes(s.octets())).unwrap_or(0);
        let mut mac_buf = [0u32; 2];
        let mut mac_len = 6u32;
        let rc = unsafe { SendARP(dest, src, mac_buf.as_mut_ptr() as *mut c_void, &mut mac_len) };
        if rc == 0 && mac_len == 6 {
            let lo = mac_buf[0].to_ne_bytes();
            let hi = mac_buf[1].to_ne_bytes();
            Some(format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]
            ))
        } else {
            None
        }
    }

    fn ping_rtt_ms(&self, ip: Ipv4Addr, timeout: Duration) -> Option<f64> {
        let handle = unsafe { IcmpCreateFile() };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            struct IcmpGuard(windows_sys::Win32::Foundation::HANDLE);
            impl Drop for IcmpGuard {
                fn drop(&mut self) {
                    unsafe {
                        IcmpCloseHandle(self.0);
                    }
                }
            }
            let _guard = IcmpGuard(handle);

            let dest = u32::from_ne_bytes(ip.octets());
            let payload = b"halcyon-lan";
            let reply_size_bytes = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64;
            let words = reply_size_bytes.div_ceil(8).max(1);
            let mut reply_buf = vec![0u64; words];
            let reply_size = (words * 8) as u32;
            let timeout_ms = timeout.as_millis().clamp(100, 5000) as u32;

            let started = Instant::now();
            let count = unsafe {
                IcmpSendEcho(
                    handle,
                    dest,
                    payload.as_ptr() as *const c_void,
                    payload.len() as u16,
                    ptr::null(),
                    reply_buf.as_mut_ptr() as *mut c_void,
                    reply_size,
                    timeout_ms,
                )
            };
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            if count > 0 {
                let reply = unsafe { ptr::read(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
                if reply.Status == 0 {
                    return if reply.RoundTripTime == 0 {
                        Some(elapsed_ms.clamp(0.1, 1.0))
                    } else {
                        Some(reply.RoundTripTime as f64)
                    };
                }
            }
        }

        // Fallback: fast TCP connect/RST RTT probe (works when ICMP is blocked by firewall or Low IL).
        let tcp_timeout = timeout.min(Duration::from_millis(220));
        for port in [17921u16, 445, 80, 443] {
            let addr = std::net::SocketAddr::from((ip, port));
            let started = Instant::now();
            match std::net::TcpStream::connect_timeout(&addr, tcp_timeout) {
                Ok(_) => return Some((started.elapsed().as_secs_f64() * 1000.0).max(0.1)),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    return Some((started.elapsed().as_secs_f64() * 1000.0).max(0.1));
                }
                Err(_) => continue,
            }
        }
        None
    }

    fn resolve_hostname(&self, ip: Ipv4Addr) -> Option<String> {
        ensure_wsa();
        let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        sa.sin_family = AF_INET;
        let o = ip.octets();
        sa.sin_addr.S_un.S_un_b.s_b1 = o[0];
        sa.sin_addr.S_un.S_un_b.s_b2 = o[1];
        sa.sin_addr.S_un.S_un_b.s_b3 = o[2];
        sa.sin_addr.S_un.S_un_b.s_b4 = o[3];

        let mut host_buf = [0u8; 256];
        let rc = unsafe {
            getnameinfo(
                (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
                host_buf.as_mut_ptr(),
                host_buf.len() as u32,
                ptr::null_mut(),
                0,
                NI_NAMEREQD as i32,
            )
        };
        if rc != 0 {
            return None;
        }
        let nul = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
        let name = String::from_utf8_lossy(&host_buf[..nul]).trim().to_string();
        if name.is_empty() || name == ip.to_string() {
            None
        } else {
            Some(name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_lan_platform_enumerates_without_panic() {
        let p = WinLanPlatform;
        let _ifaces = p.list_lan_ifaces();
        let _arp = p.read_arp_table();
        let rtt = p.ping_rtt_ms(Ipv4Addr::LOCALHOST, Duration::from_millis(500));
        assert!(rtt.is_some());
    }
}
