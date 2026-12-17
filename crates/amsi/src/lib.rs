//! TrustAV AMSI provider (in-process COM server, both x64 and x86 builds).
//!
//! The provider reads the scanned buffer from `IAmsiStream`, forwards it to
//! the TrustAV service over the local named pipe and blocks only high-confidence
//! detections. Any error or timeout fails open so host applications never hang.

use std::ffi::c_void;
use std::panic::AssertUnwindSafe;
use std::time::Duration;

use base64::Engine as _;
use trustav_ipc::{AmsiResult, Request, Response};
use windows::core::{GUID, HRESULT, Interface, Ref, PWSTR};
use windows::Win32::Foundation::{E_POINTER, S_FALSE, S_OK};
use windows::Win32::System::Antimalware::{
    IAmsiStream, IAntimalwareProvider, IAntimalwareProvider_Impl, AMSI_ATTRIBUTE_ALL_SIZE,
    AMSI_ATTRIBUTE_CONTENT_SIZE, AMSI_RESULT, AMSI_RESULT_DETECTED, AMSI_RESULT_NOT_DETECTED,
};
use windows::Win32::System::Com::{CoTaskMemAlloc, IClassFactory, IClassFactory_Impl};
use windows::core::IUnknown;

/// CLSID of the TrustAV AMSI provider class (must match ipc::AMSI_PROVIDER_CLSID).
pub const PROVIDER_CLSID: GUID = GUID::from_u128(0x6F1D7C2A_9B34_4E8A_A1C5_2D8E4F7B0A61);
const MAX_CONTENT: usize = 1024 * 1024;
const IPC_TIMEOUT: Duration = Duration::from_millis(450);

fn service_pipe() -> String {
    std::env::var("TRUSTAV_PIPE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| trustav_ipc::PIPE_SERVICE.to_string())
}

#[windows::core::implement(IAntimalwareProvider)]
struct TrustAvProvider;

impl IAntimalwareProvider_Impl for TrustAvProvider_Impl {
    fn Scan(&self, stream: Ref<'_, IAmsiStream>) -> windows::core::Result<AMSI_RESULT> {
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| -> Option<AMSI_RESULT> {
            let inner = stream.ok().ok()?;
            scan_stream(inner)
        }));
        Ok(match result {
            Ok(Some(AMSI_RESULT_DETECTED)) => AMSI_RESULT_DETECTED,
            _ => AMSI_RESULT_NOT_DETECTED,
        })
    }

    fn CloseSession(&self, _session: u64) {}

    fn DisplayName(&self) -> windows::core::Result<PWSTR> {
        allocate_wide("TrustAV")
    }
}

fn allocate_wide(text: &str) -> windows::core::Result<PWSTR> {
    let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = units.len() * 2;
    unsafe {
        let mem = CoTaskMemAlloc(bytes) as *mut u16;
        if mem.is_null() {
            return Err(windows::core::Error::from(windows::Win32::Foundation::E_OUTOFMEMORY));
        }
        std::ptr::copy_nonoverlapping(units.as_ptr(), mem, units.len());
        Ok(PWSTR(mem))
    }
}

fn read_attribute_u64(stream: &IAmsiStream, attr: windows::Win32::System::Antimalware::AMSI_ATTRIBUTE) -> Option<u64> {
    let mut buf = [0u8; 8];
    let mut ret = 0u32;
    unsafe {
        stream.GetAttribute(attr, &mut buf, &mut ret).ok()?;
    }
    if ret == 0 {
        return None;
    }
    Some(u64::from_ne_bytes(buf))
}

fn scan_stream(stream: &IAmsiStream) -> Option<AMSI_RESULT> {
    let size = read_attribute_u64(stream, AMSI_ATTRIBUTE_CONTENT_SIZE)
        .or_else(|| read_attribute_u64(stream, AMSI_ATTRIBUTE_ALL_SIZE))
        .unwrap_or(0);
    if size == 0 {
        return None;
    }
    let to_read = (size as usize).min(MAX_CONTENT);
    let mut data = Vec::with_capacity(to_read.min(64 * 1024));
    let mut position = 0u64;
    while data.len() < to_read {
        let want = (to_read - data.len()).min(64 * 1024) as u32;
        let mut chunk = vec![0u8; want as usize];
        let mut read = 0u32;
        let ok = unsafe { stream.Read(position, &mut chunk, &mut read) };
        if ok.is_err() || read == 0 {
            break;
        }
        let n = (read as usize).min(chunk.len());
        data.extend_from_slice(&chunk[..n]);
        position += n as u64;
    }
    if data.is_empty() {
        return None;
    }
    let content_b64 = base64::engine::general_purpose::STANDARD.encode(&data);
    let req = Request::AmsiScan {
        name: "Скрипт (AMSI)".to_string(),
        content_b64,
    };
    let resp = trustav_ipc::call_timeout(&service_pipe(), &req, IPC_TIMEOUT).ok()?;
    match resp {
        Response::AmsiResult(AmsiResult { detected: true, .. }) => Some(AMSI_RESULT_DETECTED),
        _ => None,
    }
}

// --- COM class factory -----------------------------------------------------

#[windows::core::implement(IClassFactory)]
struct ProviderFactory;

#[repr(C)]
struct IUnknownVtblRaw {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

unsafe fn query_raw(obj: &IUnknown, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    let raw = obj.as_raw();
    let vtbl_ptr = *(raw as *mut *const IUnknownVtblRaw);
    ((*vtbl_ptr).query_interface)(raw, riid, ppv)
}

impl IClassFactory_Impl for ProviderFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Ref<'_, IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        if !punkouter.is_null() {
            return Err(windows::Win32::Foundation::CLASS_E_NOAGGREGATION.into());
        }
        if riid.is_null() || ppvobject.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *ppvobject = std::ptr::null_mut();
        }
        let provider: IAntimalwareProvider = TrustAvProvider.into();
        let unknown: IUnknown = provider.cast()?;
        let hr = unsafe { query_raw(&unknown, riid, ppvobject) };
        if hr.is_ok() {
            Ok(())
        } else {
            Err(hr.into())
        }
    }

    fn LockServer(&self, _flock: windows::core::BOOL) -> windows::core::Result<()> {
        Ok(())
    }
}

#[no_mangle]
pub extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| -> HRESULT {
        if rclsid.is_null() || riid.is_null() || ppv.is_null() {
            return E_POINTER;
        }
        let clsid = unsafe { *rclsid };
        if clsid != PROVIDER_CLSID {
            return windows::Win32::Foundation::CLASS_E_CLASSNOTAVAILABLE;
        }
        unsafe {
            *ppv = std::ptr::null_mut();
        }
        let factory: IClassFactory = ProviderFactory.into();
        let unknown: IUnknown = match factory.cast() {
            Ok(u) => u,
            Err(e) => return e.code(),
        };
        unsafe { query_raw(&unknown, riid, ppv) }
    }));
    result.unwrap_or(windows::Win32::Foundation::E_FAIL)
}

/// Objects are not reference-counted here; keep the DLL loaded for the host
/// process lifetime so in-flight scans can never touch unmapped code.
#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}

#[no_mangle]
pub extern "system" fn DllMain(_instance: *mut c_void, _reason: u32, _reserved: *mut c_void) -> i32 {
    1
}

#[allow(dead_code)]
fn _keep(_: HRESULT, _: fn() -> HRESULT) {
    let _ = S_OK;
    let _ = S_FALSE;
}
