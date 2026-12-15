//! Network adapter details (a rogue USB NIC can hijack traffic) and COM port names.

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR, SOCKET_ADDRESS};

use super::cfg;
use crate::win::from_wide_ptr;

#[derive(Clone, Debug, Default)]
pub struct NetInfo {
    pub instance: String,
    pub guid: String,
    pub friendly: String,
    pub description: String,
    pub mac: String,
    pub if_type: u32,
    pub oper_up: bool,
    pub ipv4: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_suffix: String,
}

fn ipv4(sa: &SOCKET_ADDRESS) -> Option<String> {
    if sa.lpSockaddr.is_null() || sa.iSockaddrLength < 8 {
        return None;
    }
    let s: &SOCKADDR = unsafe { &*sa.lpSockaddr };
    if s.sa_family != AF_INET {
        return None;
    }
    let b = unsafe { std::slice::from_raw_parts(sa.lpSockaddr as *const u8, 8) };
    Some(format!("{}.{}.{}.{}", b[4], b[5], b[6], b[7]))
}

/// Adapter details for a network device node (matched through its NetCfgInstanceId).
pub fn read(instance: &str) -> Option<NetInfo> {
    let dn = cfg::locate(instance, false)?;
    let guid = cfg::devnode_reg_string(dn, true, "NetCfgInstanceId")?;
    let mut size = 32 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..3 {
        buf = vec![0u64; size as usize / 8 + 1];
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if r == 0 {
            ok = true;
            break;
        }
        if r != 111 {
            return None; // not ERROR_BUFFER_OVERFLOW
        }
    }
    if !ok {
        return None; // never filled: do not walk a zeroed buffer
    }
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        let a = unsafe { &*p };
        let name = if a.AdapterName.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(a.AdapterName as *const i8) }
                .to_string_lossy()
                .to_string()
        };
        if name.eq_ignore_ascii_case(&guid) {
            let mac = a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":");
            let mut info = NetInfo {
                instance: instance.to_string(),
                guid: guid.clone(),
                friendly: unsafe { from_wide_ptr(a.FriendlyName, 256) },
                description: unsafe { from_wide_ptr(a.Description, 256) },
                mac,
                if_type: a.IfType,
                oper_up: a.OperStatus == 1,
                dns_suffix: unsafe { from_wide_ptr(a.DnsSuffix, 256) },
                ..Default::default()
            };
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let ua = unsafe { &*u };
                if let Some(s) = ipv4(&ua.Address) {
                    info.ipv4.push(s);
                }
                u = ua.Next;
            }
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                let ga = unsafe { &*g };
                if let Some(s) = ipv4(&ga.Address) {
                    info.gateways.push(s);
                }
                g = ga.Next;
            }
            return Some(info);
        }
        p = a.Next;
    }
    Some(NetInfo {
        instance: instance.to_string(),
        guid,
        ..Default::default()
    })
}

/// `COMn` name of a serial-port device node.
pub fn com_port(instance: &str) -> Option<String> {
    let dn = cfg::locate(instance, false)?;
    cfg::devnode_reg_string(dn, false, "PortName")
}

pub fn if_type_name(t: u32) -> &'static str {
    match t {
        6 => "Ethernet",
        71 => "Wi-Fi",
        23 => "PPP",
        24 => "Loopback",
        243 | 244 => "Mobile broadband",
        _ => "Other",
    }
}
