use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", test))]
use std::sync::{Arc, Condvar, Mutex};

use halcyon_core::lan::{ArpNeighbor, LanPlatform, RawLanIface};
use halcyon_core::netaddr::{LocalIface, NetInfoProvider};
use halcyon_core::traffic::{is_virtual_adapter, CounterReader, CounterSample};
use halcyon_core::util::normalize_mac;

#[cfg(target_os = "linux")]
const NETLINK_DEBOUNCE_MS: u64 = 1200;

// Linux netlink / rtnetlink header constants (from uapi/linux/netlink.h & rtnetlink.h).
#[cfg(any(target_os = "linux", test))]
const NLMSG_HDRLEN: usize = 16;
#[cfg(any(target_os = "linux", test))]
const NLMSG_NOOP_TYPE: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const NLMSG_ERROR_TYPE: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const NLMSG_DONE_TYPE: u16 = 3;
#[cfg(any(target_os = "linux", test))]
const RTM_NEWLINK_TYPE: u16 = 16;
#[cfg(any(target_os = "linux", test))]
const RTM_DELLINK_TYPE: u16 = 17;
#[cfg(any(target_os = "linux", test))]
const RTM_NEWADDR_TYPE: u16 = 20;
#[cfg(any(target_os = "linux", test))]
const RTM_DELADDR_TYPE: u16 = 21;
#[cfg(any(target_os = "linux", test))]
const RTM_NEWROUTE_TYPE: u16 = 24;
#[cfg(any(target_os = "linux", test))]
const RTM_DELROUTE_TYPE: u16 = 25;
#[cfg(any(target_os = "linux", test))]
const LINUX_IFF_LOOPBACK: u32 = 0x8;

pub fn chmod_600(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

pub fn open_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !(halcyon_core::util::starts_with_ascii_ci(trimmed, "http://")
        || halcyon_core::util::starts_with_ascii_ci(trimmed, "https://"))
    {
        return Err("仅允许打开 http:// 或 https:// 链接".to_string());
    }
    let cmd = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let mut c = Command::new(cmd);
    if !cfg!(target_os = "macos") {
        c.arg("--");
    }
    c.arg(trimmed).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

// ---- Single-instance lock via non-blocking flock(2) ----

pub struct UnixSingleLock {
    _file: Option<File>,
}

fn set_fd_cloexec(fd: libc::c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn set_fd_nonblock(fd: libc::c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// Acquires an exclusive non-blocking `flock` on `<data_dir>/.halcyon.lock`.
/// Returns `None` if another instance holds the lock; fails open on non-contention OS errors.
pub fn acquire_single_instance(data_dir: &Path) -> Option<UnixSingleLock> {
    let _ = fs::create_dir_all(data_dir);
    let lock_path = data_dir.join(".halcyon.lock");
    let mut file = match OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(_) => return Some(UnixSingleLock { _file: None }),
    };

    let fd = file.as_raw_fd();
    set_fd_cloexec(fd);

    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EINTR {
            continue;
        }
        if err == libc::EWOULDBLOCK || err == libc::EAGAIN {
            return None;
        }
        // Filesystem does not support flock or other unexpected error: fail open.
        return Some(UnixSingleLock { _file: Some(file) });
    }

    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = writeln!(file, "{}", std::process::id());
    Some(UnixSingleLock { _file: Some(file) })
}

// ---- POSIX signal watcher (SIGINT / SIGTERM via async-signal-safe self-pipe) ----

static SIGNAL_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
static SIGNAL_WATCHER_INSTALLED: AtomicBool = AtomicBool::new(false);
static SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_termination_signal(sig: libc::c_int) {
    if !SIGNAL_RECEIVED.swap(true, Ordering::AcqRel) {
        let fd = SIGNAL_PIPE_WRITE_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let b = (sig & 0xff) as u8;
            let _ = unsafe { libc::write(fd, (&b as *const u8).cast::<libc::c_void>(), 1) };
        }
    }
}

fn restore_default_termination_signals() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut sa.sa_mask);
        let _ = libc::sigaction(libc::SIGINT, &sa, ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &sa, ptr::null_mut());
    }
}

/// Catches `SIGINT` and `SIGTERM` using POSIX `sigaction` + an async-signal-safe self-pipe,
/// invoking `on_shutdown` cleanly once on a lightweight background waiter thread.
pub fn start_unix_signal_watcher<F: Fn() + Send + 'static>(on_shutdown: F) {
    if SIGNAL_WATCHER_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }

    let mut fds: [libc::c_int; 2] = [-1, -1];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        SIGNAL_WATCHER_INSTALLED.store(false, Ordering::SeqCst);
        return;
    }
    let read_fd = fds[0];
    let write_fd = fds[1];
    set_fd_cloexec(read_fd);
    set_fd_cloexec(write_fd);
    set_fd_nonblock(write_fd);

    SIGNAL_RECEIVED.store(false, Ordering::Release);
    SIGNAL_PIPE_WRITE_FD.store(write_fd, Ordering::Release);

    let installed = unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART;
        let rc_int = libc::sigaction(libc::SIGINT, &sa, ptr::null_mut());
        let rc_term = libc::sigaction(libc::SIGTERM, &sa, ptr::null_mut());
        rc_int == 0 || rc_term == 0
    };

    if !installed {
        SIGNAL_PIPE_WRITE_FD.store(-1, Ordering::Release);
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        SIGNAL_WATCHER_INSTALLED.store(false, Ordering::SeqCst);
        return;
    }

    let spawn_res = thread::Builder::new()
        .name("unix-signal-wait".into())
        .spawn(move || {
            let mut buf = [0u8; 16];
            let mut triggered = false;
            loop {
                let n = unsafe {
                    libc::read(
                        read_fd,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n > 0 {
                    triggered = true;
                    break;
                }
                if n == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EINTR {
                    continue;
                }
                break;
            }
            restore_default_termination_signals();
            let wfd = SIGNAL_PIPE_WRITE_FD.swap(-1, Ordering::AcqRel);
            unsafe {
                libc::close(read_fd);
                if wfd >= 0 {
                    libc::close(wfd);
                }
            }
            if triggered {
                on_shutdown();
            }
        });

    if spawn_res.is_err() {
        restore_default_termination_signals();
        let wfd = SIGNAL_PIPE_WRITE_FD.swap(-1, Ordering::AcqRel);
        unsafe {
            libc::close(read_fd);
            if wfd >= 0 {
                libc::close(wfd);
            }
        }
        SIGNAL_WATCHER_INSTALLED.store(false, Ordering::SeqCst);
    }
}

// ---- Virtual interface filtering ----

/// Classifies Unix/Linux virtual adapters (containers, bridges for VMs, VPN/TUN/TAP)
/// while preserving real physical and OpenWrt router interfaces (`br-lan`, `eth*`, `wan`,
/// `phy*`, `wlan*`, `enp*`, `ens*`, `pppoe-wan`, etc.).
pub(crate) fn is_unix_virtual_iface(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    if low == "lo" || is_virtual_adapter(&low, "") {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "veth",
        "virbr",
        "docker",
        "podman",
        "wg",
        "tailscale",
        "tun",
        "tap",
        "utun",
        "dummy",
        "ifb",
        "lxcbr",
        "lxdbr",
        "incusbr",
        "vboxnet",
        "vmnet",
        "kube-",
        "flannel.",
        "cni-",
        "zt",
        "ip6tnl",
        "gretap",
    ];
    if VIRTUAL_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    if matches!(low.as_str(), "cni0" | "gre0" | "sit0" | "meta") {
        return true;
    }
    if let Some(rest) = low.strip_prefix("sit") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

// ---- Traffic counter reader (/proc/net/dev) ----

pub struct LinuxCounterReader;

impl CounterReader for LinuxCounterReader {
    fn read(&self, preferred_ip: Option<&str>) -> Option<CounterSample> {
        let txt = fs::read_to_string("/proc/net/dev").ok()?;
        let preferred_iface = preferred_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|ip| {
                UnixNetInfo
                    .list_ipv4()
                    .into_iter()
                    .find(|ifc| ifc.ipv4 == ip)
                    .map(|ifc| ifc.name)
            });
        parse_proc_net_dev(&txt, preferred_iface.as_deref())
    }
}

fn parse_proc_net_dev(content: &str, preferred_iface: Option<&str>) -> Option<CounterSample> {
    let pref = preferred_iface.map(str::trim).filter(|s| !s.is_empty());
    let pref_base = pref.and_then(|p| p.split(':').next());

    let mut exact_match: Option<CounterSample> = None;
    let mut base_match: Option<CounterSample> = None;
    let mut best: Option<CounterSample> = None;
    let mut best_total = 0u64;

    for line in content.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let name = iface.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let nums: Vec<&str> = rest.split_whitespace().collect();
        if nums.len() < 9 {
            continue;
        }
        let Ok(rx) = nums[0].parse::<u64>() else {
            continue;
        };
        let Ok(tx) = nums[8].parse::<u64>() else {
            continue;
        };
        let sample = CounterSample {
            id: name.to_string(),
            name: name.to_string(),
            rx_bytes: rx,
            tx_bytes: tx,
        };
        if let Some(p) = pref {
            if name == p {
                exact_match = Some(sample.clone());
            } else if base_match.is_none() && pref_base == Some(name) {
                base_match = Some(sample.clone());
            }
        }
        if is_unix_virtual_iface(name) {
            continue;
        }
        let tot = rx.saturating_add(tx);
        if best.is_none() || tot > best_total {
            best_total = tot;
            best = Some(sample);
        }
    }

    exact_match.or(base_match).or(best)
}

// ---- Network interface discovery (libc::getifaddrs + /sys/class/net + /proc/net/route) ----

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

#[cfg(target_os = "linux")]
fn read_linux_sysfs_mac(ifname: &str) -> Option<String> {
    if ifname.is_empty() || ifname.contains('/') || ifname.contains("..") {
        return None;
    }
    let path = format!("/sys/class/net/{ifname}/address");
    let raw = fs::read_to_string(path).ok()?;
    let norm = normalize_mac(&raw);
    if norm.len() == 12 && norm != "000000000000" {
        Some(norm)
    } else {
        None
    }
}

fn format_mac_6(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn collect_ipv4_ifaces() -> Vec<LocalIface> {
    let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return Vec::new();
    }
    let _guard = IfAddrsGuard(ifap);

    let mut link_macs: HashMap<String, String> = HashMap::new();
    let mut raw_v4: Vec<(String, String)> = Vec::new();

    unsafe {
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                let family = (*ifa.ifa_addr).sa_family as libc::c_int;

                #[cfg(target_os = "linux")]
                if family == libc::AF_PACKET {
                    let sll = ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_ll>());
                    if sll.sll_halen == 6 {
                        if let Some(mac) = format_mac_6(&sll.sll_addr[..6]) {
                            link_macs.entry(name.clone()).or_insert(mac);
                        }
                    }
                }

                #[cfg(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                ))]
                if family == libc::AF_LINK {
                    let sdl = ifa.ifa_addr.cast::<libc::sockaddr_dl>();
                    let nlen = (*sdl).sdl_nlen as usize;
                    let alen = (*sdl).sdl_alen as usize;
                    let total_len = (*sdl).sdl_len as usize;
                    let data_ptr = ptr::addr_of!((*sdl).sdl_data).cast::<u8>();
                    let header_off = (data_ptr as usize).saturating_sub(sdl as usize);
                    if alen == 6 && header_off.saturating_add(nlen).saturating_add(alen) <= total_len {
                        let bytes = std::slice::from_raw_parts(data_ptr.add(nlen), 6);
                        if let Some(mac) = format_mac_6(bytes) {
                            link_macs.entry(name.clone()).or_insert(mac);
                        }
                    }
                }

                let is_up = (ifa.ifa_flags & (libc::IFF_UP as libc::c_uint)) != 0;
                let is_loopback = (ifa.ifa_flags & (libc::IFF_LOOPBACK as libc::c_uint)) != 0;
                if family == libc::AF_INET && is_up && !is_loopback && name != "lo" {
                    let sin = ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>());
                    let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        raw_v4.push((name, ip.to_string()));
                    }
                }
            }
            cur = ifa.ifa_next;
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw_v4.len());
    for (name, ipv4) in raw_v4 {
        if !seen.insert((name.clone(), ipv4.clone())) {
            continue;
        }
        #[cfg(target_os = "linux")]
        let mac = read_linux_sysfs_mac(&name)
            .or_else(|| {
                name.split(':')
                    .next()
                    .filter(|base| *base != name)
                    .and_then(read_linux_sysfs_mac)
            })
            .or_else(|| link_macs.get(&name).cloned())
            .or_else(|| {
                name.split(':')
                    .next()
                    .and_then(|base| link_macs.get(base).cloned())
            })
            .unwrap_or_default();

        #[cfg(not(target_os = "linux"))]
        let mac = link_macs.get(&name).cloned().unwrap_or_default();

        let is_virtual = is_unix_virtual_iface(&name);
        out.push(LocalIface {
            description: name.clone(),
            name,
            ipv4,
            mac,
            is_virtual,
        });
    }
    out
}

fn parse_iwgetid_output(stdout: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in stdout.lines() {
        let s = line.trim();
        if !s.is_empty() && seen.insert(s.to_string()) {
            out.push(s.to_string());
        }
    }
    out
}

pub struct UnixNetInfo;

impl NetInfoProvider for UnixNetInfo {
    fn list_ipv4(&self) -> Vec<LocalIface> {
        collect_ipv4_ifaces()
    }

    fn default_gateways(&self) -> Vec<String> {
        let Ok(txt) = fs::read_to_string("/proc/net/route") else {
            return Vec::new();
        };
        parse_proc_net_route_gateways(&txt)
    }

    fn dns_suffixes(&self) -> Vec<String> {
        let Ok(txt) = fs::read_to_string("/etc/resolv.conf") else {
            return Vec::new();
        };
        parse_resolv_conf_suffixes(&txt)
    }

    fn wifi_ssids(&self) -> Vec<String> {
        let Ok(output) = Command::new("iwgetid")
            .arg("-r")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        parse_iwgetid_output(&String::from_utf8_lossy(&output.stdout))
    }
}

fn parse_proc_net_route_gateways(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        if is_unix_virtual_iface(iface) {
            continue;
        }
        if cols[1] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let Ok(raw_gw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        if raw_gw == 0 {
            continue;
        }
        let b = raw_gw.to_ne_bytes();
        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
        if seen.insert(ip.clone()) {
            out.push(ip);
        }
    }
    out
}

fn parse_proc_net_route_iface_gateways(content: &str) -> HashMap<String, String> {
    let mut best: HashMap<String, (u32, String)> = HashMap::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        if cols[1] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let Ok(raw_gw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        if raw_gw == 0 {
            continue;
        }
        let metric = cols
            .get(6)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(u32::MAX);
        let b = raw_gw.to_ne_bytes();
        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
        match best.get(iface) {
            Some((prev_metric, _)) if *prev_metric <= metric => {}
            _ => {
                best.insert(iface.to_string(), (metric, ip));
            }
        }
    }
    best.into_iter().map(|(k, (_, v))| (k, v)).collect()
}

fn parse_resolv_conf_suffixes(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in content.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        let mut parts = clean.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key != "search" && key != "domain" {
            continue;
        }
        for tok in parts {
            let t = tok.trim().trim_matches('.');
            if t.contains('.') && seen.insert(t.to_ascii_lowercase()) {
                out.push(t.to_string());
            }
        }
    }
    out
}

// ---- Linux Netlink AF_NETLINK / NETLINK_ROUTE event watcher ----

#[cfg(any(target_os = "linux", test))]
struct DebouncerState {
    pending: Option<(Instant, String)>,
    stopped: bool,
}

#[cfg(any(target_os = "linux", test))]
struct Debouncer {
    state: Mutex<DebouncerState>,
    cv: Condvar,
}

#[cfg(any(target_os = "linux", test))]
impl Debouncer {
    fn new<F: Fn(String) + Send + 'static>(cb: F) -> Arc<Self> {
        let d = Arc::new(Self {
            state: Mutex::new(DebouncerState {
                pending: None,
                stopped: false,
            }),
            cv: Condvar::new(),
        });
        let bg = d.clone();
        let _ = thread::Builder::new()
            .name("netlink-debounce".into())
            .spawn(move || {
                let mut g = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if g.stopped {
                        break;
                    }
                    let Some((when, _)) = g.pending.as_ref() else {
                        g = bg.cv.wait(g).unwrap_or_else(|e| e.into_inner());
                        continue;
                    };
                    let now = Instant::now();
                    if *when <= now {
                        let (_, reason) = g.pending.take().unwrap();
                        drop(g);
                        cb(reason);
                        g = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                    } else {
                        let wait = *when - now;
                        let (ng, _) = bg
                            .cv
                            .wait_timeout(g, wait)
                            .unwrap_or_else(|e| e.into_inner());
                        g = ng;
                    }
                }
            });
        d
    }

    fn schedule(&self, reason: &str, delay: Duration) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.stopped {
            return;
        }
        g.pending = Some((Instant::now() + delay, reason.to_string()));
        self.cv.notify_one();
    }

    fn stop(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.stopped = true;
        self.cv.notify_one();
    }
}

/// Parses a Netlink recv buffer and returns a Chinese trigger reason if any message
/// represents a relevant link, IPv4 address, or IPv4 route change.
#[cfg(any(target_os = "linux", test))]
fn parse_netlink_batch(data: &[u8]) -> Option<&'static str> {
    let mut offset = 0usize;
    let mut best_prio = 0u8;
    let mut best_reason: Option<&'static str> = None;

    while offset.saturating_add(NLMSG_HDRLEN) <= data.len() {
        let len_bytes: [u8; 4] = data[offset..offset + 4].try_into().ok()?;
        let type_bytes: [u8; 2] = data[offset + 4..offset + 6].try_into().ok()?;
        let nlmsg_len = u32::from_ne_bytes(len_bytes) as usize;
        let nlmsg_type = u16::from_ne_bytes(type_bytes);

        if nlmsg_len < NLMSG_HDRLEN || offset.saturating_add(nlmsg_len) > data.len() {
            break;
        }

        let candidate: Option<(u8, &'static str)> = match nlmsg_type {
            RTM_NEWADDR_TYPE | RTM_DELADDR_TYPE => Some((3, "检测到网卡 IPv4 地址变更")),
            RTM_NEWROUTE_TYPE | RTM_DELROUTE_TYPE => Some((2, "检测到路由表变更")),
            RTM_NEWLINK_TYPE | RTM_DELLINK_TYPE => {
                // Skip loopback link events if `ifinfomsg` (16 bytes) is present.
                let is_loopback = if nlmsg_len >= NLMSG_HDRLEN + 12 {
                    let flags_off = offset + NLMSG_HDRLEN + 8;
                    let flags_bytes: [u8; 4] =
                        data[flags_off..flags_off + 4].try_into().unwrap_or([0; 4]);
                    (u32::from_ne_bytes(flags_bytes) & LINUX_IFF_LOOPBACK) != 0
                } else {
                    false
                };
                if is_loopback {
                    None
                } else {
                    Some((1, "检测到网卡链路状态变更"))
                }
            }
            NLMSG_NOOP_TYPE | NLMSG_ERROR_TYPE | NLMSG_DONE_TYPE => None,
            _ => None,
        };

        if let Some((prio, reason)) = candidate {
            if prio > best_prio {
                best_prio = prio;
                best_reason = Some(reason);
            }
        }

        let aligned = (nlmsg_len.saturating_add(3)) & !3;
        if aligned == 0 {
            break;
        }
        offset = offset.saturating_add(aligned);
    }

    best_reason
}

#[cfg(target_os = "linux")]
struct RawFdGuard(libc::c_int);

#[cfg(target_os = "linux")]
impl Drop for RawFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

/// Spawns a zero-polling Linux Netlink (`AF_NETLINK` / `NETLINK_ROUTE`) listener for
/// link, IPv4 address, and IPv4 route changes, debouncing bursts (~1.2s) before invoking `on_event`.
#[cfg(target_os = "linux")]
pub fn start_linux_net_watcher<F: Fn(String) + Send + Sync + 'static>(on_event: F) {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return;
    }
    let fd_guard = RawFdGuard(fd);

    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_pid = 0;
    sa.nl_groups =
        (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32;

    let bind_rc = unsafe {
        libc::bind(
            fd_guard.0,
            (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc != 0 {
        return;
    }

    let debouncer = Debouncer::new(on_event);
    let debouncer_bg = debouncer.clone();
    let spawn_res = thread::Builder::new()
        .name("linux-netlink-watch".into())
        .spawn(move || {
            let _fd = fd_guard;
            // Allocate on heap to keep thread stack minimal on musl (128KB default stack).
            let mut buf = vec![0u8; 8192];
            let delay = Duration::from_millis(NETLINK_DEBOUNCE_MS);
            loop {
                let n = unsafe {
                    libc::recv(
                        _fd.0,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err == libc::EINTR || err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                        continue;
                    }
                    if err == libc::ENOBUFS {
                        debouncer_bg.schedule("检测到网络状态变更", delay);
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
                if let Some(reason) = parse_netlink_batch(&buf[..n as usize]) {
                    debouncer_bg.schedule(reason, delay);
                }
            }
            debouncer_bg.stop();
        });
    if spawn_res.is_err() {
        debouncer.stop();
    }
}

pub struct UnixLanPlatform;

impl LanPlatform for UnixLanPlatform {
    fn list_lan_ifaces(&self) -> Vec<RawLanIface> {
        let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
            return Vec::new();
        }
        let _guard = IfAddrsGuard(ifap);
        let mut out = Vec::new();
        let mut link_macs: HashMap<String, String> = HashMap::new();
        let mut raw_v4: Vec<(u32, String, Ipv4Addr, u8)> = Vec::new();

        unsafe {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                    let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                    let family = (*ifa.ifa_addr).sa_family as libc::c_int;
                    #[cfg(target_os = "linux")]
                    if family == libc::AF_PACKET {
                        let sll = ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_ll>());
                        if sll.sll_halen == 6 {
                            if let Some(mac) = format_mac_6(&sll.sll_addr[..6]) {
                                link_macs.entry(name.clone()).or_insert(mac);
                            }
                        }
                    }
                    let is_up = (ifa.ifa_flags & (libc::IFF_UP as libc::c_uint)) != 0;
                    let is_loopback = (ifa.ifa_flags & (libc::IFF_LOOPBACK as libc::c_uint)) != 0;
                    if family == libc::AF_INET && is_up && !is_loopback && name != "lo" {
                        let sin = ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>());
                        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                        let prefix_len = if !ifa.ifa_netmask.is_null() {
                            let mask_sin = ptr::read_unaligned(ifa.ifa_netmask.cast::<libc::sockaddr_in>());
                            u32::from_be(mask_sin.sin_addr.s_addr).count_ones() as u8
                        } else {
                            24
                        };
                        let idx = libc::if_nametoindex(ifa.ifa_name);
                        raw_v4.push((idx, name, ip, prefix_len));
                    }
                }
                cur = ifa.ifa_next;
            }
        }
        let iface_gateways = fs::read_to_string("/proc/net/route")
            .map(|c| parse_proc_net_route_iface_gateways(&c))
            .unwrap_or_default();
        for (if_index, name, ipv4, prefix_len) in raw_v4 {
            #[cfg(target_os = "linux")]
            let mac = read_linux_sysfs_mac(&name)
                .or_else(|| link_macs.get(&name).cloned())
                .unwrap_or_default();
            #[cfg(not(target_os = "linux"))]
            let mac = link_macs.get(&name).cloned().unwrap_or_default();
            let gateway = iface_gateways
                .get(&name)
                .or_else(|| name.split(':').next().and_then(|base| iface_gateways.get(base)))
                .cloned()
                .unwrap_or_default();
            out.push(RawLanIface {
                if_index,
                description: name.clone(),
                name,
                ipv4,
                prefix_len,
                mac,
                gateway,
            });
        }
        out
    }

    fn read_arp_table(&self) -> Vec<ArpNeighbor> {
        let Ok(content) = fs::read_to_string("/proc/net/arp") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 {
                continue;
            }
            let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
                continue;
            };
            let flags = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap_or(0);
            if flags == 0 {
                continue;
            }
            let mac = cols[3].to_ascii_lowercase();
            if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
                continue;
            }
            let if_index = std::ffi::CString::new(cols[5])
                .ok()
                .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                .unwrap_or(0);
            let state = if (flags & 0x4) != 0 {
                "permanent"
            } else if (flags & 0x2) != 0 {
                "reachable"
            } else {
                "stale"
            };
            out.push(ArpNeighbor {
                ip,
                mac,
                if_index,
                state: state.to_string(),
            });
        }
        out
    }

    fn arp_probe(&self, ip: Ipv4Addr, _src_ip: Option<Ipv4Addr>) -> Option<String> {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            let _ = sock.send_to(b"\0", SocketAddr::from((ip, 9)));
        }
        thread::sleep(Duration::from_millis(40));
        self.read_arp_table()
            .into_iter()
            .find(|n| n.ip == ip)
            .map(|n| n.mac)
    }

    fn ping_rtt_ms(&self, ip: Ipv4Addr, timeout: Duration) -> Option<f64> {
        // Unprivileged TCP connect/RST RTT probe (ECONNREFUSED proves the host actively replied).
        for port in [17921u16, 80, 443, 22, 445, 53] {
            let addr = SocketAddr::from((ip, port));
            let started = Instant::now();
            match TcpStream::connect_timeout(&addr, timeout) {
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
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
        let mut buf = [0 as libc::c_char; 256];
        let rc = unsafe {
            libc::getnameinfo(
                (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                buf.as_mut_ptr(),
                buf.len() as libc::socklen_t,
                ptr::null_mut(),
                0,
                libc::NI_NAMEREQD,
            )
        };
        if rc != 0 {
            return None;
        }
        let name = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        if name.is_empty() || name == ip.to_string() {
            None
        } else {
            Some(name)
        }
    }

    fn local_hostname(&self) -> String {
        fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "Halcyon".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn virtual_iface_filters_containers_and_tunnels_but_keeps_router_and_physical_nics() {
        for virt in [
            "lo",
            "veth0",
            "veth1a2b3c4d",
            "virbr0",
            "virbr0-nic",
            "docker0",
            "podman0",
            "wg0",
            "wg-campus",
            "tailscale0",
            "tun0",
            "tun-clash",
            "tap0",
            "tap-vm",
            "utun3",
            "dummy0",
            "ifb0",
            "ifb4eth0",
            "lxcbr0",
            "lxdbr0",
            "vboxnet0",
            "vmnet8",
            "cni0",
            "cni-podman0",
            "flannel.1",
            "ztks5abc12",
            "sit0",
            "Meta",
            "mihomo",
        ] {
            assert!(
                is_unix_virtual_iface(virt),
                "expected `{virt}` to be classified as virtual"
            );
        }

        for real in [
            "br-lan",
            "eth0",
            "eth0.2",
            "eth1",
            "wan",
            "wan0",
            "pppoe-wan",
            "phy0-ap0",
            "phy0-sta0",
            "wlan0",
            "wlp2s0",
            "enp3s0",
            "ens33",
            "eno1",
            "lan1",
            "usb0",
            "wwan0",
        ] {
            assert!(
                !is_unix_virtual_iface(real),
                "expected `{real}` NOT to be classified as virtual"
            );
        }
    }

    #[test]
    fn parse_proc_net_route_extracts_non_virtual_default_gateways() {
        let gw_hex = |a: u8, b: u8, c: u8, d: u8| -> String {
            format!("{:08X}", u32::from_ne_bytes([a, b, c, d]))
        };
        let content = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             docker0\t00000000\t{}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
             wg0\t00000000\t{}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             br-lan\t00000000\t{}\t0003\t0\t0\t200\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{}\t0001\t0\t0\t0\t00000000\t0\t0\t0\n\
             wlan0\t0001A8C0\t{}\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
            gw_hex(172, 17, 0, 1),
            gw_hex(10, 99, 0, 1),
            gw_hex(10, 10, 0, 1),
            gw_hex(192, 168, 1, 1),
            gw_hex(10, 10, 0, 2),
            gw_hex(192, 168, 1, 254),
        );
        let gws = parse_proc_net_route_gateways(&content);
        assert_eq!(gws, vec!["10.10.0.1".to_string(), "192.168.1.1".to_string()]);

        let per_iface = parse_proc_net_route_iface_gateways(&content);
        assert_eq!(per_iface.get("eth0").map(String::as_str), Some("10.10.0.1"));
        assert_eq!(per_iface.get("br-lan").map(String::as_str), Some("192.168.1.1"));
        assert!(!per_iface.contains_key("wlan0"));
    }

    #[test]
    fn parse_resolv_conf_extracts_deduped_search_and_domain_suffixes() {
        let content = "\
            # generated by resolvconf\n\
            nameserver 114.114.114.114\n\
            search campus.edu.cn. lan local.campus.edu.cn # trailing comment\n\
            domain CAMPUS.EDU.CN\n\
            search wifi.example.edu\n\
        ";
        let suffixes = parse_resolv_conf_suffixes(content);
        assert_eq!(
            suffixes,
            vec![
                "campus.edu.cn".to_string(),
                "local.campus.edu.cn".to_string(),
                "wifi.example.edu".to_string(),
            ]
        );
    }

    #[test]
    fn parse_proc_net_dev_prefers_matching_iface_and_falls_back_to_highest_non_virtual() {
        let content = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   100    0    0    0     0          0         0  9999999   100    0    0    0     0       0          0
docker0: 8888888  100    0    0    0     0          0         0  8888888   100    0    0    0     0       0          0
 veth1: 7777777   100    0    0    0     0          0         0  7777777   100    0    0    0     0       0          0
  eth0:   10000    10    0    0    0     0          0         0     5000    10    0    0    0     0       0          0
br-lan:   50000    50    0    0    0     0          0         0    25000    25    0    0    0     0       0          0
";
        // Fallback picks highest-traffic non-virtual adapter (br-lan over docker0/veth1/lo/eth0).
        let fallback = parse_proc_net_dev(content, None).expect("fallback sample");
        assert_eq!(fallback.name, "br-lan");
        assert_eq!(fallback.rx_bytes, 50000);
        assert_eq!(fallback.tx_bytes, 25000);

        // Preferred exact interface wins even with lower traffic.
        let pref = parse_proc_net_dev(content, Some("eth0")).expect("preferred sample");
        assert_eq!(pref.name, "eth0");
        assert_eq!(pref.rx_bytes, 10000);
        assert_eq!(pref.tx_bytes, 5000);

        // Alias interface `eth0:0` maps cleanly to base `eth0`.
        let alias = parse_proc_net_dev(content, Some("eth0:0")).expect("alias sample");
        assert_eq!(alias.name, "eth0");
        assert_eq!(alias.rx_bytes, 10000);
    }

    #[test]
    fn parse_iwgetid_output_trims_and_dedups() {
        let out = parse_iwgetid_output("  Campus-WiFi \n\nCampus-WiFi\nEduroam\n");
        assert_eq!(out, vec!["Campus-WiFi".to_string(), "Eduroam".to_string()]);
    }

    #[test]
    fn debouncer_collapses_burst_into_single_callback_with_latest_reason() {
        let count = Arc::new(AtomicUsize::new(0));
        let last_reason = Arc::new(Mutex::new(String::new()));
        let c2 = count.clone();
        let r2 = last_reason.clone();

        let debouncer = Debouncer::new(move |reason| {
            c2.fetch_add(1, Ordering::SeqCst);
            *r2.lock().unwrap() = reason;
        });

        debouncer.schedule("event-1", Duration::from_millis(60));
        thread::sleep(Duration::from_millis(15));
        debouncer.schedule("event-2", Duration::from_millis(60));
        thread::sleep(Duration::from_millis(15));
        debouncer.schedule("event-3", Duration::from_millis(60));

        thread::sleep(Duration::from_millis(140));
        debouncer.stop();

        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(*last_reason.lock().unwrap(), "event-3");
    }

    fn make_nlmsg(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (NLMSG_HDRLEN + payload.len()) as u32;
        let aligned = (len as usize + 3) & !3;
        let mut out = vec![0u8; aligned];
        out[0..4].copy_from_slice(&len.to_ne_bytes());
        out[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        out[NLMSG_HDRLEN..NLMSG_HDRLEN + payload.len()].copy_from_slice(payload);
        out
    }

    #[test]
    fn parse_netlink_batch_classifies_rtm_messages_and_ignores_loopback_and_noise() {
        #[cfg(target_os = "linux")]
        assert_eq!(
            (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32,
            0x1 | 0x10 | 0x40
        );

        // NOOP / ERROR / DONE / truncated buffer -> None.
        assert_eq!(parse_netlink_batch(&[]), None);
        assert_eq!(parse_netlink_batch(&[0u8; 8]), None);
        assert_eq!(parse_netlink_batch(&make_nlmsg(NLMSG_NOOP_TYPE, &[])), None);
        assert_eq!(parse_netlink_batch(&make_nlmsg(NLMSG_DONE_TYPE, &[])), None);

        // Loopback RTM_NEWLINK -> ignored.
        let mut lo_info = [0u8; 16];
        lo_info[8..12].copy_from_slice(&LINUX_IFF_LOOPBACK.to_ne_bytes());
        assert_eq!(
            parse_netlink_batch(&make_nlmsg(RTM_NEWLINK_TYPE, &lo_info)),
            None
        );

        // Non-loopback link + IPv4 addr in one batch -> prioritizes IPv4 addr message.
        let eth_info = [0u8; 16];
        let mut batch = make_nlmsg(RTM_NEWLINK_TYPE, &eth_info);
        batch.extend_from_slice(&make_nlmsg(RTM_NEWADDR_TYPE, &[0u8; 8]));
        assert_eq!(
            parse_netlink_batch(&batch),
            Some("检测到网卡 IPv4 地址变更")
        );

        // Route message alone -> route reason.
        assert_eq!(
            parse_netlink_batch(&make_nlmsg(RTM_NEWROUTE_TYPE, &[0u8; 12])),
            Some("检测到路由表变更")
        );
    }

    #[test]
    fn unix_single_lock_blocks_second_acquire_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "halcyon-flock-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = fs::create_dir_all(&dir);

        let guard1 = acquire_single_instance(&dir).expect("first lock should succeed");
        let lock_path = dir.join(".halcyon.lock");
        let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let pid_text = fs::read_to_string(&lock_path).unwrap();
        assert_eq!(pid_text.trim(), std::process::id().to_string());

        // Second non-blocking acquire must fail while guard1 is held.
        assert!(acquire_single_instance(&dir).is_none());

        drop(guard1);

        // Re-acquiring after drop must succeed.
        let guard2 = acquire_single_instance(&dir).expect("lock after drop should succeed");
        drop(guard2);
        let _ = fs::remove_dir_all(&dir);
    }
}
