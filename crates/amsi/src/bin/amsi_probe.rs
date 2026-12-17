//! QA harness for the TrustAV AMSI provider. Loads the built DLL, obtains the
//! provider through its real COM class factory (DllGetClassObject ->
//! IClassFactory::CreateInstance) and scans in-memory text through a mock
//! IAmsiStream. No system registration is needed, so it also works without
//! administrator rights.
//!
//! Usage:
//!   set TRUSTAV_PIPE=TrustAV.Service.dev
//!   amsi-probe.exe <path-to-trustav_amsi.dll> "<text to scan>" | --file <path>
//! Exit code 10 means DETECTED, 0 means NOT_DETECTED, 1 means harness error.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;

use windows::core::{GUID, Interface};
use windows::Win32::Foundation::{E_INVALIDARG, FreeLibrary, HMODULE, S_OK};
use windows::Win32::System::Antimalware::{
    IAmsiStream, IAmsiStream_Impl, IAntimalwareProvider, AMSI_ATTRIBUTE, AMSI_ATTRIBUTE_ALL_SIZE,
    AMSI_ATTRIBUTE_CONTENT_SIZE, AMSI_RESULT_DETECTED,
};
use windows::Win32::System::Com::{CoTaskMemFree, IClassFactory};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

const PROVIDER_CLSID: GUID = GUID::from_u128(0x6F1D7C2A_9B34_4E8A_A1C5_2D8E4F7B0A61);

#[windows::core::implement(IAmsiStream)]
struct MockStream {
    data: Vec<u8>,
}

impl IAmsiStream_Impl for MockStream_Impl {
    fn GetAttribute(
        &self,
        attribute: AMSI_ATTRIBUTE,
        datasize: u32,
        data: *mut u8,
        retdata: *mut u32,
    ) -> windows::core::Result<()> {
        let value: u64 = if attribute == AMSI_ATTRIBUTE_CONTENT_SIZE || attribute == AMSI_ATTRIBUTE_ALL_SIZE {
            self.data.len() as u64
        } else {
            return Err(E_INVALIDARG.into());
        };
        if datasize < 8 || data.is_null() {
            return Err(E_INVALIDARG.into());
        }
        unsafe {
            *(data as *mut u64) = value;
            if !retdata.is_null() {
                *retdata = 8;
            }
        }
        Ok(())
    }

    fn Read(&self, position: u64, size: u32, buffer: *mut u8, readsize: *mut u32) -> windows::core::Result<()> {
        let start = position as usize;
        if start > self.data.len() {
            return Err(E_INVALIDARG.into());
        }
        let n = (self.data.len() - start).min(size as usize);
        if n > 0 && !buffer.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(self.data[start..].as_ptr(), buffer, n);
            }
        }
        if !readsize.is_null() {
            unsafe {
                *readsize = n as u32;
            }
        }
        Ok(())
    }
}

type DllGetClassObjectFn =
    unsafe extern "system" fn(*const GUID, *const GUID, *mut *mut c_void) -> windows::core::HRESULT;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: amsi-probe <trustav_amsi.dll> <text> | --file <path>");
        std::process::exit(2);
    }
    let dll_path = &args[1];
    let content: Vec<u8> = if args[2] == "--file" && args.len() >= 4 {
        match std::fs::read(&args[3]) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("cannot read {}: {e}", args[3]);
                std::process::exit(2);
            }
        }
    } else {
        args[2..].join(" ").into_bytes()
    };

    let wide: Vec<u16> = OsStr::new(dll_path).encode_wide().chain(std::iter::once(0)).collect();
    let module: HMODULE = unsafe {
        match LoadLibraryW(windows::core::PCWSTR(wide.as_ptr())) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("LoadLibraryW failed: {e}");
                std::process::exit(1);
            }
        }
    };

    let mut detected = false;
    let mut failed = false;
    {
        let Some(proc) = (unsafe { GetProcAddress(module, windows::core::s!("DllGetClassObject")) }) else {
            eprintln!("DllGetClassObject export not found");
            unsafe { let _ = FreeLibrary(module); }
            std::process::exit(1);
        };
        let get_class_object: DllGetClassObjectFn = unsafe { std::mem::transmute(proc) };
        let mut factory_raw: *mut c_void = std::ptr::null_mut();
        let hr = unsafe { get_class_object(&PROVIDER_CLSID, &IClassFactory::IID, &mut factory_raw) };
        if hr != S_OK || factory_raw.is_null() {
            eprintln!("DllGetClassObject failed: {hr:?}");
            failed = true;
        } else {
            let factory = unsafe { IClassFactory::from_raw(factory_raw) };
            match unsafe { factory.CreateInstance::<_, IAntimalwareProvider>(None) } {
                Ok(provider) => {
                    unsafe {
                        if let Ok(name_ptr) = provider.DisplayName() {
                            if !name_ptr.0.is_null() {
                                let mut len = 0usize;
                                while *name_ptr.0.add(len) != 0 {
                                    len += 1;
                                }
                                let name = String::from_utf16_lossy(std::slice::from_raw_parts(name_ptr.0, len));
                                println!("provider display name: {name}");
                                CoTaskMemFree(Some(name_ptr.0 as *const c_void));
                            }
                        }
                        let stream: IAmsiStream = MockStream { data: content }.into();
                        match provider.Scan(&stream) {
                            Ok(res) => {
                                detected = res == AMSI_RESULT_DETECTED;
                                println!("scan result: {} ({})", if detected { "DETECTED" } else { "NOT_DETECTED" }, res.0);
                            }
                            Err(e) => {
                                eprintln!("Scan failed: {e}");
                                failed = true;
                            }
                        }
                        // Release every COM object before unloading the DLL.
                        drop(stream);
                        drop(provider);
                    }
                }
                Err(e) => {
                    eprintln!("CreateInstance failed: {e}");
                    failed = true;
                }
            }
            drop(factory);
        }
    }
    unsafe {
        let _ = FreeLibrary(module);
    }
    if failed {
        std::process::exit(1);
    }
    if detected {
        std::process::exit(10);
    }
}
