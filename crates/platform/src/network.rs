//! Read-only TCP/UDP connection table with owning process names.

use std::collections::HashMap;
use std::ffi::{c_void, OsString};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStringExt;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: u32,
    pub process: String,
}

fn process_names() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = OsString::from_wide(&entry.szExeFile[..len])
                    .to_string_lossy()
                    .to_string();
                map.insert(entry.th32ProcessID, name);
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    map
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "Закрыто",
        2 => "Прослушивание",
        3 => "SYN отправлен",
        4 => "SYN получен",
        5 => "Установлено",
        6 => "FIN ожидание 1",
        7 => "FIN ожидание 2",
        8 => "Закрытие",
        9 => "Закрывается",
        10 => "Последний ACK",
        11 => "TIME_WAIT",
        12 => "Удаление",
        _ => "—",
    }
}

fn u16_at(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn port_bytes(buf: &[u8], off: usize) -> u16 {
    // Ports are stored in network byte order in the low 16 bits of a DWORD.
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn table_buffer(is_tcp: bool, family: u32) -> Option<Vec<u8>> {
    unsafe {
        let mut size = 0u32;
        let call = |buf: Option<*mut c_void>, size: &mut u32| -> u32 {
            if is_tcp {
                GetExtendedTcpTable(
                    buf,
                    size,
                    false,
                    family,
                    windows::Win32::NetworkManagement::IpHelper::TCP_TABLE_CLASS(
                        TCP_TABLE_OWNER_PID_ALL as i32,
                    ),
                    0,
                )
            } else {
                GetExtendedUdpTable(
                    buf,
                    size,
                    false,
                    family,
                    windows::Win32::NetworkManagement::IpHelper::UDP_TABLE_CLASS(
                        UDP_TABLE_OWNER_PID as i32,
                    ),
                    0,
                )
            }
        };
        let first = call(None, &mut size);
        if first != 122 || size == 0 {
            // 122 = ERROR_INSUFFICIENT_BUFFER
            return None;
        }
        size += 4096;
        let mut buf = vec![0u8; size as usize];
        let second = call(Some(buf.as_mut_ptr() as *mut c_void), &mut size);
        if second != 0 {
            return None;
        }
        buf.truncate(size as usize);
        Some(buf)
    }
}

fn fmt_addr_v4(addr: &[u8], port: u16) -> String {
    format!("{}:{}", Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]), port)
}

fn fmt_addr_v6(addr: &[u8], port: u16) -> String {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&addr[..16]);
    format!("[{}]:{}", Ipv6Addr::from(octets), port)
}

/// Collect TCP/UDP connections for IPv4 and IPv6. No DNS or network calls.
pub fn list_connections() -> Vec<ConnectionInfo> {
    let names = process_names();
    let mut out = Vec::new();

    // TCP IPv4
    if let Some(buf) = table_buffer(true, AF_INET) {
        if buf.len() >= 4 {
            let count = u32_at(&buf, 0) as usize;
            for i in 0..count {
                let off = 4 + i * 24;
                if off + 24 > buf.len() {
                    break;
                }
                let state = u32_at(&buf, off);
                let local = fmt_addr_v4(&buf[off + 4..off + 8], port_bytes(&buf, off + 8));
                let remote = fmt_addr_v4(&buf[off + 12..off + 16], port_bytes(&buf, off + 16));
                let pid = u32_at(&buf, off + 20);
                out.push(ConnectionInfo {
                    protocol: "TCP".into(),
                    local,
                    remote,
                    state: tcp_state_name(state).into(),
                    pid,
                    process: names.get(&pid).cloned().unwrap_or_else(|| "—".into()),
                });
            }
        }
    }

    // TCP IPv6
    if let Some(buf) = table_buffer(true, AF_INET6) {
        if buf.len() >= 4 {
            let count = u32_at(&buf, 0) as usize;
            for i in 0..count {
                let off = 4 + i * 56;
                if off + 56 > buf.len() {
                    break;
                }
                let local = fmt_addr_v6(&buf[off..off + 16], port_bytes(&buf, off + 20));
                let remote = fmt_addr_v6(&buf[off + 24..off + 40], port_bytes(&buf, off + 44));
                let state = u32_at(&buf, off + 48);
                let pid = u32_at(&buf, off + 52);
                out.push(ConnectionInfo {
                    protocol: "TCP6".into(),
                    local,
                    remote,
                    state: tcp_state_name(state).into(),
                    pid,
                    process: names.get(&pid).cloned().unwrap_or_else(|| "—".into()),
                });
            }
        }
    }

    // UDP IPv4
    if let Some(buf) = table_buffer(false, AF_INET) {
        if buf.len() >= 4 {
            let count = u32_at(&buf, 0) as usize;
            for i in 0..count {
                let off = 4 + i * 12;
                if off + 12 > buf.len() {
                    break;
                }
                let local = fmt_addr_v4(&buf[off..off + 4], port_bytes(&buf, off + 4));
                let pid = u32_at(&buf, off + 8);
                out.push(ConnectionInfo {
                    protocol: "UDP".into(),
                    local,
                    remote: "—".into(),
                    state: "—".into(),
                    pid,
                    process: names.get(&pid).cloned().unwrap_or_else(|| "—".into()),
                });
            }
        }
    }

    // UDP IPv6
    if let Some(buf) = table_buffer(false, AF_INET6) {
        if buf.len() >= 4 {
            let count = u32_at(&buf, 0) as usize;
            for i in 0..count {
                let off = 4 + i * 28;
                if off + 28 > buf.len() {
                    break;
                }
                let local = fmt_addr_v6(&buf[off..off + 16], port_bytes(&buf, off + 20));
                let pid = u32_at(&buf, off + 24);
                out.push(ConnectionInfo {
                    protocol: "UDP6".into(),
                    local,
                    remote: "—".into(),
                    state: "—".into(),
                    pid,
                    process: names.get(&pid).cloned().unwrap_or_else(|| "—".into()),
                });
            }
        }
    }

    out.sort_by(|a, b| {
        a.process
            .to_lowercase()
            .cmp(&b.process.to_lowercase())
            .then(a.protocol.cmp(&b.protocol))
            .then(a.remote.cmp(&b.remote))
    });
    out
}

#[allow(dead_code)]
fn _unused(_: u16) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_snapshot_does_not_panic() {
        let _ = list_connections();
    }
}
