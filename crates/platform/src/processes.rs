//! Process listing and safe termination helpers.

use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::TOKEN_QUERY;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

use crate::authenticode::{self, SignatureInfo};
use crate::sys::{current_user_sid, token_account, token_sid};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub user: Option<String>,
    pub memory_bytes: u64,
    pub started_at: Option<i64>,
    pub owned_by_current_user: bool,
    pub signature: Option<SignatureInfo>,
}

fn query_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_FORMAT(0), PWSTR(buf.as_mut_ptr()), &mut size)
            .ok()
            .map(|_| OsString::from_wide(&buf[..size as usize]).to_string_lossy().to_string())
    }
}

fn query_memory(handle: HANDLE) -> u64 {
    unsafe {
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(handle, &mut counters, counters.cb).is_ok() {
            counters.WorkingSetSize as u64
        } else {
            0
        }
    }
}

fn query_start_time(handle: HANDLE) -> Option<i64> {
    unsafe {
        let mut created = windows::Win32::Foundation::FILETIME::default();
        let mut exited = windows::Win32::Foundation::FILETIME::default();
        let mut kernel = windows::Win32::Foundation::FILETIME::default();
        let mut user = windows::Win32::Foundation::FILETIME::default();
        GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user).ok()?;
        let ticks = ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64;
        if ticks == 0 {
            return None;
        }
        let unix = ticks / 10_000_000;
        Some(unix as i64 - 11_644_473_600)
    }
}

fn query_user(handle: HANDLE) -> (Option<String>, Option<String>) {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(handle, TOKEN_QUERY, &mut token).is_err() {
            return (None, None);
        }
        let account = token_account(token);
        let sid = token_sid(token);
        let _ = CloseHandle(token);
        (account, sid)
    }
}

/// Snapshot of running processes. When `verify_signatures` is true, PE images
/// are checked with Authenticode (cached per path, size and mtime).
pub fn list_processes(verify_signatures: bool) -> Vec<ProcessInfo> {
    let mut result = Vec::new();
    let me = current_user_sid();
    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) => h,
            Err(_) => return result,
        };
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let name = OsString::from_wide(
                    &entry.szExeFile[..entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len())],
                )
                .to_string_lossy()
                .to_string();

                let mut path = None;
                let mut user = None;
                let mut memory = 0u64;
                let mut started = None;
                let mut owner = false;

                if pid != 0 {
                    if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        path = query_path(handle);
                        memory = query_memory(handle);
                        started = query_start_time(handle);
                        let (account, sid) = query_user(handle);
                        user = account;
                        owner = !me.is_empty() && sid.as_deref() == Some(me.as_str());
                        let _ = CloseHandle(handle);
                    }
                }

                let signature = if verify_signatures {
                    path.as_ref().map(|p| authenticode::verify(Path::new(p)))
                } else {
                    None
                };

                result.push(ProcessInfo {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    name,
                    path,
                    user,
                    memory_bytes: memory,
                    started_at: started,
                    owned_by_current_user: owner,
                    signature,
                });

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    result.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.pid.cmp(&b.pid))
    });
    result
}

/// Terminate a process. Without elevation this succeeds only for processes the
/// caller is allowed to terminate; the UI never calls this automatically.
pub fn terminate_process(pid: u32) -> Result<(), String> {
    if pid <= 4 {
        return Err("системный процесс защищён".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
            .map_err(|_| "Недостаточно прав для завершения процесса".to_string())?;
        let result = TerminateProcess(handle, 1)
            .map_err(|_| "Не удалось завершить процесс".to_string());
        let _ = CloseHandle(handle);
        result
    }
}

/// Open the containing folder in Explorer and select the file if present.
pub fn reveal_in_explorer(path: &Path) {
    let arg = format!("/select,\"{}\"", path.display());
    let _ = std::process::Command::new("explorer.exe").arg(arg).spawn();
}
