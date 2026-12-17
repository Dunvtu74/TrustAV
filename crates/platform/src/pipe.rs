//! Framed local named-pipe transport with client-side timeouts on Windows.
//! Frames are `[u32 little-endian length][payload]`.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_NONE, OPEN_EXISTING,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, WaitNamedPipeW, NAMED_PIPE_MODE,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenThreadToken, WaitForSingleObject,
};

use crate::sys::{token_account, token_is_admin, token_sid};

pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const PIPE_BUFFER: u32 = 64 * 1024;
const PIPE_INSTANCES: u32 = 24;
const FILE_FLAG_FIRST_PIPE_INSTANCE_RAW: u32 = 0x0008_0000;
// PIPE_ACCESS_DUPLEX (3). PIPE_REJECT_REMOTE_CLIENTS (8) belongs to the pipe
// mode parameter together with byte type/read mode and wait mode (all zero).
const SERVER_OPEN_MODE: u32 = 0x0000_0003;
const SERVER_PIPE_MODE: u32 = 0x0000_0008;

#[derive(Debug, Clone, Default)]
pub struct ClientIdentity {
    pub sid: Option<String>,
    pub account: Option<String>,
    pub is_admin: bool,
}

impl ClientIdentity {
    pub fn sid_or_empty(&self) -> String {
        self.sid.clone().unwrap_or_default()
    }
}

#[derive(Debug)]
pub enum PipeError {
    Io(io::Error),
    Timeout,
    FrameTooLarge,
    Closed,
}

impl std::fmt::Display for PipeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipeError::Io(e) => write!(f, "{e}"),
            PipeError::Timeout => write!(f, "превышено время ожидания ответа службы"),
            PipeError::FrameTooLarge => write!(f, "слишком большое сообщение IPC"),
            PipeError::Closed => write!(f, "соединение со службой закрыто"),
        }
    }
}
impl std::error::Error for PipeError {}
impl From<io::Error> for PipeError {
    fn from(e: io::Error) -> Self {
        PipeError::Io(e)
    }
}

fn normalize_pipe_name(name: &str) -> Vec<u16> {
    let full = if name.starts_with(r"\\.\pipe\") {
        name.to_string()
    } else {
        format!(r"\\.\pipe\{name}")
    };
    std::ffi::OsStr::new(&full)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn last_error() -> WIN32_ERROR {
    unsafe { GetLastError() }
}

fn make_event() -> io::Result<HANDLE> {
    unsafe {
        CreateEventW(None, true, false, PCWSTR::null())
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

/// One accepted server-side connection. Blocking I/O.
pub struct PipeConn {
    handle: HANDLE,
}

impl PipeConn {
    pub fn raw_handle(&self) -> HANDLE {
        self.handle
    }

    pub fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<(), PipeError> {
        while !buf.is_empty() {
            let mut read = 0u32;
            let result = unsafe { ReadFile(self.handle, Some(buf), Some(&mut read), None) };
            match result {
                Ok(()) => {
                    if read == 0 {
                        return Err(PipeError::Closed);
                    }
                    buf = &mut buf[read as usize..];
                }
                Err(e) => return Err(PipeError::Io(io::Error::new(io::ErrorKind::Other, e.to_string()))),
            }
        }
        Ok(())
    }

    pub fn write_all(&mut self, mut buf: &[u8]) -> Result<(), PipeError> {
        while !buf.is_empty() {
            let mut written = 0u32;
            let result = unsafe { WriteFile(self.handle, Some(buf), Some(&mut written), None) };
            match result {
                Ok(()) => {
                    if written == 0 {
                        return Err(PipeError::Closed);
                    }
                    buf = &buf[written as usize..];
                }
                Err(e) => return Err(PipeError::Io(io::Error::new(io::ErrorKind::Other, e.to_string()))),
            }
        }
        Ok(())
    }

    pub fn read_frame(&mut self) -> Result<Vec<u8>, PipeError> {
        let mut len_buf = [0u8; 4];
        self.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_FRAME_LEN {
            return Err(PipeError::FrameTooLarge);
        }
        let mut data = vec![0u8; len];
        self.read_exact(&mut data)?;
        Ok(data)
    }

    pub fn write_frame(&mut self, data: &[u8]) -> Result<(), PipeError> {
        if data.len() > MAX_FRAME_LEN {
            return Err(PipeError::FrameTooLarge);
        }
        self.write_all(&(data.len() as u32).to_le_bytes())?;
        self.write_all(data)
    }

    /// Read and discard until EOF; waits for the client to close its side.
    pub fn wait_closed(&mut self) {
        let mut buf = [0u8; 256];
        loop {
            let mut read = 0u32;
            let ok = unsafe { ReadFile(self.handle, Some(&mut buf), Some(&mut read), None) };
            if ok.is_err() || read == 0 {
                break;
            }
        }
    }
}

impl Drop for PipeConn {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Run the named-pipe server forever. Each accepted connection runs in its own
/// thread with a fresh captured client identity. The first instance uses
/// FILE_FLAG_FIRST_PIPE_INSTANCE, so only one server can own a pipe name.
pub fn serve_pipe<F>(name: &str, handler: F) -> io::Result<()>
where
    F: Fn(PipeConn, ClientIdentity) + Send + Sync + 'static,
{
    let wide_name = normalize_pipe_name(name);
    let handler = Arc::new(handler);
    let mut first = true;

    let sddl: Vec<u16> = std::ffi::OsStr::new("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = windows::Win32::Security::PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    }
    let sa = windows::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    loop {
        let mut open_mode: u32 = SERVER_OPEN_MODE;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE_RAW;
        }
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(open_mode),
                NAMED_PIPE_MODE(SERVER_PIPE_MODE),
                PIPE_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                Some(&sa),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            let err = last_error();
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("не удалось создать именованный канал (код {})", err.0),
            ));
        }
        first = false;

        let connected = unsafe { ConnectNamedPipe(handle, None) };
        match connected {
            Ok(()) => {}
            Err(e) => {
                let code = e.code();
                if code == ERROR_PIPE_CONNECTED.to_hresult() {
                    // Client connected between CreateNamedPipe and ConnectNamedPipe.
                } else if code == ERROR_NO_DATA.to_hresult() {
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    continue;
                } else {
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    continue;
                }
            }
        }

        let identity = capture_identity(handle);
        let h = Arc::clone(&handler);
        // HANDLE wraps a raw pointer and is not Send; pass it as usize.
        let raw_handle = handle.0 as usize;
        let _ = thread::Builder::new()
            .name("trustav-pipe-conn".into())
            .spawn(move || {
                let conn = PipeConn {
                    handle: HANDLE(raw_handle as *mut c_void),
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    h(conn, identity);
                }));
                if result.is_err() {
                    tracing::error!("pipe handler panicked");
                }
            });
    }
}

fn capture_identity(handle: HANDLE) -> ClientIdentity {
    unsafe {
        let mut identity = ClientIdentity::default();
        if let Err(e) = ImpersonateNamedPipeClient(handle) {
            tracing::debug!("pipe impersonation failed: {e}");
            return identity;
        }
        let mut token = HANDLE::default();
        if let Err(e) = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) {
            tracing::debug!("OpenThreadToken after impersonation failed: {e}");
        } else {
            identity.sid = token_sid(token);
            identity.account = token_account(token);
            identity.is_admin = token_is_admin(token);
            let _ = CloseHandle(token);
        }
        let _ = RevertToSelf();
        tracing::debug!("pipe client sid={:?} admin={}", identity.sid, identity.is_admin);
        identity
    }
}

/// Client-side named-pipe connection with per-operation timeouts.
pub struct PipeClient {
    handle: HANDLE,
    event: HANDLE,
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_invalid() {
                let _ = CloseHandle(self.handle);
            }
            if !self.event.is_invalid() {
                let _ = CloseHandle(self.event);
            }
        }
    }
}

impl PipeClient {
    pub fn connect(name: &str, timeout: Duration) -> Result<Self, PipeError> {
        let wide = normalize_pipe_name(name);
        let deadline = Instant::now() + timeout;
        loop {
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    // SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION_LEVEL: let the
                    // service identify the caller via ImpersonateNamedPipeClient.
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_FLAG_OVERLAPPED.0 | 0x0010_0000 | 0x0002_0000,
                    ),
                    None,
                )
            };
            match handle {
                Ok(h) if !h.is_invalid() => {
                    let event = make_event()?;
                    return Ok(Self { handle: h, event });
                }
                Ok(_) => {}
                Err(e) => {
                    // Win32 errors arrive as HRESULT_FROM_WIN32; the low 16 bits
                    // carry the original code (231 = ERROR_PIPE_BUSY, 2 = not found).
                    let raw = e.code().0 as u32 & 0xFFFF;
                    let busy = raw == 231;
                    let missing = raw == 2;
                    if busy {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(PipeError::Timeout);
                        }
                        let wait_ms = remaining.as_millis().min(200) as u32;
                        unsafe {
                            let _ = WaitNamedPipeW(PCWSTR(wide.as_ptr()), wait_ms);
                        }
                        continue;
                    }
                    if missing {
                        if Instant::now() >= deadline {
                            return Err(PipeError::Io(io::Error::new(
                                io::ErrorKind::NotFound,
                                "служба TrustAV недоступна",
                            )));
                        }
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(PipeError::Io(io::Error::new(
                            io::ErrorKind::Other,
                            format!("не удалось подключиться к каналу: {e}"),
                        )));
                    }
                    thread::sleep(Duration::from_millis(30));
                }
            }
        }
    }

    fn operation_timeout(deadline: Instant) -> Result<Duration, PipeError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(PipeError::Timeout)
        } else {
            Ok(remaining)
        }
    }

    fn overlapped_io<F>(&self, deadline: Instant, mut start: F) -> Result<u32, PipeError>
    where
        F: FnMut(&OVERLAPPED) -> windows::core::Result<()>,
    {
        let remaining = Self::operation_timeout(deadline)?;
        unsafe {
            let _ = windows::Win32::System::Threading::ResetEvent(self.event);
            let mut ov = OVERLAPPED::default();
            ov.hEvent = self.event;
            match start(&ov) {
                Ok(()) => {
                    let mut n = 0u32;
                    if GetOverlappedResult(self.handle, &ov, &mut n, true).is_ok() {
                        return Ok(n);
                    }
                    let err = last_error();
                    if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                        return Err(PipeError::Closed);
                    }
                    return Err(PipeError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("ошибка ввода-вывода канала (код {})", err.0),
                    )));
                }
                Err(e) => {
                    let raw = e.code().0 as u32 & 0xFFFF;
                    if raw == 997 {
                        // ERROR_IO_PENDING
                        // pending
                    } else if raw == 109 || raw == 232 {
                        return Err(PipeError::Closed);
                    } else {
                        return Err(PipeError::Io(io::Error::new(
                            io::ErrorKind::Other,
                            format!("ошибка канала: {e}"),
                        )));
                    }
                }
            }
            let wait = WaitForSingleObject(self.event, remaining.as_millis().min(u32::MAX as u128) as u32);
            if wait == WAIT_TIMEOUT {
                let _ = CancelIoEx(self.handle, Some(&ov));
                return Err(PipeError::Timeout);
            }
            if wait != WAIT_OBJECT_0 {
                return Err(PipeError::Io(io::Error::new(
                    io::ErrorKind::Other,
                    "ожидание канала прервано",
                )));
            }
            let mut n = 0u32;
            if GetOverlappedResult(self.handle, &ov, &mut n, false).is_ok() {
                Ok(n)
            } else {
                let err = last_error();
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    Err(PipeError::Closed)
                } else {
                    Err(PipeError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("ошибка канала (код {})", err.0),
                    )))
                }
            }
        }
    }

    fn write_all_deadline(&mut self, mut data: &[u8], deadline: Instant) -> Result<(), PipeError> {
        while !data.is_empty() {
            let slice = data;
            let n = self.overlapped_io(deadline, |ov| unsafe {
                WriteFile(self.handle, Some(slice), None, Some(ov as *const OVERLAPPED as *mut OVERLAPPED))
            })?;
            if n == 0 {
                return Err(PipeError::Closed);
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    fn read_exact_deadline(&mut self, mut buf: &mut [u8], deadline: Instant) -> Result<(), PipeError> {
        while !buf.is_empty() {
            let n = {
                let slice: &mut [u8] = &mut *buf;
                self.overlapped_io(deadline, |ov| unsafe {
                    ReadFile(self.handle, Some(slice), None, Some(ov as *const OVERLAPPED as *mut OVERLAPPED))
                })?
            };
            if n == 0 {
                return Err(PipeError::Closed);
            }
            buf = &mut buf[n as usize..];
        }
        Ok(())
    }

    pub fn write_frame(&mut self, data: &[u8], timeout: Duration) -> Result<(), PipeError> {
        if data.len() > MAX_FRAME_LEN {
            return Err(PipeError::FrameTooLarge);
        }
        let deadline = Instant::now() + timeout;
        self.write_all_deadline(&(data.len() as u32).to_le_bytes(), deadline)?;
        self.write_all_deadline(data, deadline)
    }

    pub fn read_frame(&mut self, timeout: Duration) -> Result<Vec<u8>, PipeError> {
        let deadline = Instant::now() + timeout;
        let mut len_buf = [0u8; 4];
        self.read_exact_deadline(&mut len_buf, deadline)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > MAX_FRAME_LEN {
            return Err(PipeError::FrameTooLarge);
        }
        let mut data = vec![0u8; len];
        self.read_exact_deadline(&mut data, deadline)?;
        Ok(data)
    }

    /// Read raw bytes (used for quarantine restore streaming).
    pub fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, PipeError> {
        let deadline = Instant::now() + timeout;
        let n = self.overlapped_io(deadline, |ov| unsafe {
            ReadFile(self.handle, Some(buf), None, Some(ov as *const OVERLAPPED as *mut OVERLAPPED))
        })?;
        Ok(n as usize)
    }

    pub fn write_raw(&mut self, data: &[u8], timeout: Duration) -> Result<(), PipeError> {
        let deadline = Instant::now() + timeout;
        self.write_all_deadline(data, deadline)
    }
}

/// Helper for servers: write an error frame if the handler fails unexpectedly.
pub fn pipe_write_frame(conn: &mut PipeConn, data: &[u8]) -> Result<(), PipeError> {
    conn.write_frame(data)
}

#[allow(dead_code)]
fn _silence(_: fn() -> c_void) {}
