//! Small Windows helpers: paths, SIDs, idle/battery state, user profiles.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};

use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, LookupAccountSidW, TokenElevation,
    TokenUser, WinBuiltinAdministratorsSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDriveStringsW};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Current user's SID as an SDDL string (`S-1-5-21-...`).
pub fn current_user_sid() -> String {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return String::new();
        }
        let sid = token_user_sid(token);
        let _ = CloseHandle(token);
        sid.map(|s| s.0).unwrap_or_default()
    }
}

fn sid_to_string(sid: PSID) -> Option<String> {
    unsafe {
        let mut ptr = PWSTR::null();
        if ConvertSidToStringSidW(sid, &mut ptr).is_err() {
            return None;
        }
        let s = ptr.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(ptr.0 as *mut c_void)));
        s
    }
}

fn token_user_sid(token: HANDLE) -> Option<(String, String)> {
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
        .ok()?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = sid_to_string(user.User.Sid)?;
        let mut name_buf = vec![0u16; 256];
        let mut domain_buf = vec![0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut domain_len = domain_buf.len() as u32;
        let mut sid_type = Default::default();
        let mut account = String::new();
        if LookupAccountSidW(
            None,
            user.User.Sid,
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain_buf.as_mut_ptr())),
            &mut domain_len,
            &mut sid_type,
        )
        .is_ok()
        {
            let n = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let d = String::from_utf16_lossy(&domain_buf[..domain_len as usize]);
            account = if d.is_empty() { n } else { format!("{d}\\{n}") };
        }
        Some((sid, account))
    }
}

/// SID of the user owning a token.
pub fn token_sid(token: HANDLE) -> Option<String> {
    token_user_sid(token).map(|(sid, _)| sid)
}

/// Display name (`DOMAIN\User`) of the user owning a token.
pub fn token_account(token: HANDLE) -> Option<String> {
    token_user_sid(token).map(|(_, name)| name)
}

/// True if the token is a member of the local Administrators group.
pub fn token_is_admin(token: HANDLE) -> bool {
    unsafe {
        let mut admin_sid = [0u8; 68];
        let mut size = admin_sid.len() as u32;
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            None,
            Some(PSID(admin_sid.as_mut_ptr() as *mut c_void)),
            &mut size,
        )
        .is_err()
        {
            return false;
        }
        let mut is_member = BOOL(0);
        CheckTokenMembership(Some(token), PSID(admin_sid.as_mut_ptr() as *mut c_void), &mut is_member)
            .is_ok()
            && is_member.as_bool()
    }
}

/// True if the current (possibly filtered) token has Administrator rights.
pub fn is_admin() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let result = token_is_admin(token);
        let _ = CloseHandle(token);
        result
    }
}

/// True if the current token is elevated (UAC prompt accepted).
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Account name of the current process user.
pub fn current_account() -> String {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return String::new();
        }
        let name = token_account(token).unwrap_or_default();
        let _ = CloseHandle(token);
        name
    }
}

/// Owner SID of a file or directory.
pub fn file_owner_sid(path: &Path) -> Option<String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut owner = PSID::default();
        let mut sd = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
        let err = GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        );
        if err.0 != 0 || owner.0.is_null() {
            return None;
        }
        let sid = sid_to_string(owner);
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        sid
    }
}

use std::os::windows::ffi::OsStrExt;

pub fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

pub fn profile_dir() -> PathBuf {
    env_path("USERPROFILE").unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"))
}

pub fn local_app_data() -> PathBuf {
    env_path("LOCALAPPDATA").unwrap_or_else(|| profile_dir().join(r"AppData\Local"))
}

pub fn roaming_app_data() -> PathBuf {
    env_path("APPDATA").unwrap_or_else(|| profile_dir().join(r"AppData\Roaming"))
}

pub fn program_data() -> PathBuf {
    env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub fn program_files() -> PathBuf {
    env_path("ProgramFiles").unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

pub fn temp_dir() -> PathBuf {
    env_path("TEMP").unwrap_or_else(std::env::temp_dir)
}

/// Default production data directory.
pub fn default_data_dir() -> PathBuf {
    program_data().join("TrustAV")
}

/// Default user-scoped directory for UI preferences.
pub fn ui_data_dir() -> PathBuf {
    local_app_data().join("TrustAV")
}

/// Candidate directories for the real-time watcher: user hot folders plus
/// Startup folders. The TrustAV service composes the final list.
pub fn watcher_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let users_root = profile_dir()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users"));

    let mut profiles = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&users_root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                profiles.push(p);
            }
        }
    }
    let current = profile_dir();
    if !profiles.iter().any(|p| p == &current) {
        profiles.push(current.clone());
    }

    for profile in profiles {
        // Skip service/system profiles.
        let name = profile
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if name == "public" || name == "default" || name == "default user" || name == "all users" {
            continue;
        }
        for rel in [
            "Downloads",
            r"Desktop",
            r"Documents",
            r"AppData\Local\Temp",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        ] {
            let dir = profile.join(rel);
            if dir.is_dir() {
                roots.push(dir);
            }
        }
    }
    let common_startup = program_data().join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    if common_startup.is_dir() {
        roots.push(common_startup);
    }
    let windows_temp = env_path("SystemRoot")
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Temp");
    if windows_temp.is_dir() {
        roots.push(windows_temp);
    }
    roots.sort();
    roots.dedup();
    roots
}

/// Seconds since the last keyboard/mouse input in the current session.
pub fn idle_seconds() -> u64 {
    unsafe {
        let mut info = LASTINPUTINFO {
            cbSize: size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut info).as_bool() {
            let now = GetTickCount64() as u32;
            now.wrapping_sub(info.dwTime) as u64 / 1000
        } else {
            0
        }
    }
}

/// True when the machine is running on battery (and not on AC power).
pub fn on_battery() -> bool {
    unsafe {
        let mut status = SYSTEM_POWER_STATUS::default();
        if GetSystemPowerStatus(&mut status).is_ok() {
            // 0 = offline (battery), 1 = online (AC), 255 = unknown.
            status.ACLineStatus == 0
        } else {
            false
        }
    }
}

/// Local fixed disks (drive type DRIVE_FIXED = 3). Removable and network
/// drives are not part of a full scan unless explicitly selected.
pub fn fixed_drives() -> Vec<PathBuf> {
    unsafe {
        let mut buf = [0u16; 512];
        let n = GetLogicalDriveStringsW(Some(&mut buf));
        if n == 0 {
            return Vec::new();
        }
        let mut drives = Vec::new();
        let mut start = 0usize;
        let n = (n as usize).min(buf.len());
        let mut i = 0usize;
        while i < n {
            if buf[i] == 0 {
                if i > start {
                    let root = PCWSTR(buf[start..].as_ptr());
                    if GetDriveTypeW(root) == 3 {
                        drives.push(PathBuf::from(String::from_utf16_lossy(&buf[start..i])));
                    }
                }
                start = i + 1;
            }
            i += 1;
        }
        drives
    }
}

/// Human-readable Windows build string for diagnostics.
pub fn windows_version() -> String {
    let mut os = windows::Win32::System::SystemInformation::OSVERSIONINFOW::default();
    os.dwOSVersionInfoSize = size_of::<windows::Win32::System::SystemInformation::OSVERSIONINFOW>() as u32;
    format!("Windows {}.{} build {}", os.dwMajorVersion, os.dwMinorVersion, os.dwBuildNumber)
}

