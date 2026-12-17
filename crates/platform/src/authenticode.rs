//! Offline Authenticode verification through WinVerifyTrust plus embedded
//! signer extraction. Network retrieval is disabled.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext, CryptCATAdminCalcHashFromFileHandle, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
    CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertGetNameStringW, CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CMSG_SIGNER_INFO_PARAM,
    CERT_FIND_SUBJECT_CERT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_CONTENT_TYPE, CERT_QUERY_CONTENT_TYPE_FLAGS,
    CERT_QUERY_ENCODING_TYPE, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_FORMAT_TYPE,
    CERT_QUERY_FORMAT_TYPE_FLAGS, CERT_QUERY_OBJECT_FILE, CERT_SHA1_HASH_PROP_ID, CMSG_SIGNER_INFO,
    HCERTSTORE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO,
};

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    Valid,
    NotSigned,
    Invalid,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureInfo {
    pub state: SignatureState,
    pub publisher: Option<String>,
    pub thumbprint: Option<String>,
    pub catalog_signed: bool,
    pub error: Option<String>,
}

impl SignatureInfo {
    pub fn unsigned() -> Self {
        Self {
            state: SignatureState::NotSigned,
            publisher: None,
            thumbprint: None,
            catalog_signed: false,
            error: None,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.state == SignatureState::Valid
    }

    pub fn state_label_ru(&self) -> &'static str {
        match self.state {
            SignatureState::Valid => {
                if self.catalog_signed && self.publisher.is_none() {
                    "Подпись действительна (каталог Windows)"
                } else {
                    "Подпись действительна"
                }
            }
            SignatureState::NotSigned => "Без цифровой подписи",
            SignatureState::Invalid => "Подпись недействительна",
            SignatureState::Unknown => "Подпись не проверена",
        }
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn cache() -> &'static Mutex<HashMap<(String, u64, u128), SignatureInfo>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, u64, u128), SignatureInfo>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Verify the Authenticode signature of a file. Results are cached by path,
/// size and modification time because UI pages call this for every process.
pub fn verify(path: &Path) -> SignatureInfo {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return SignatureInfo {
                state: SignatureState::Unknown,
                publisher: None,
                thumbprint: None,
                catalog_signed: false,
                error: Some(format!("файл недоступен: {e}")),
            }
        }
    };
    if !meta.is_file() || meta.len() == 0 {
        return SignatureInfo::unknown("не является файлом");
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let key = (
        path.to_string_lossy().to_lowercase(),
        meta.len(),
        mtime,
    );
    if let Ok(cache) = cache().lock() {
        if let Some(hit) = cache.get(&key) {
            return hit.clone();
        }
    }
    let info = verify_uncached(path);
    if let Ok(mut cache) = cache().lock() {
        if cache.len() > 4096 {
            cache.clear();
        }
        cache.insert(key, info.clone());
    }
    info
}

impl SignatureInfo {
    fn unknown(message: &str) -> Self {
        Self {
            state: SignatureState::Unknown,
            publisher: None,
            thumbprint: None,
            catalog_signed: false,
            error: Some(message.to_string()),
        }
    }
}

/// Run WinVerifyTrust on a file path without network retrieval.
fn winverify_file(path: PCWSTR) -> i32 {
    let mut file_info = WINTRUST_FILE_INFO::default();
    file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = path;

    let mut data = WINTRUST_DATA::default();
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = windows::Win32::Security::WinTrust::WTD_UI_NONE;
    data.fdwRevocationChecks = windows::Win32::Security::WinTrust::WTD_REVOKE_NONE;
    data.dwUnionChoice = windows::Win32::Security::WinTrust::WTD_CHOICE_FILE;
    data.dwStateAction = windows::Win32::Security::WinTrust::WTD_STATEACTION_VERIFY;
    data.dwProvFlags = windows::Win32::Security::WinTrust::WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };

    let result = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &WINTRUST_ACTION_GENERIC_VERIFY_V2 as *const GUID as *mut GUID,
            &mut data as *mut WINTRUST_DATA as *mut c_void,
        )
    };
    // Release WinVerifyTrust state regardless of the result.
    data.dwStateAction = windows::Win32::Security::WinTrust::WTD_STATEACTION_CLOSE;
    let _ = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &WINTRUST_ACTION_GENERIC_VERIFY_V2 as *const GUID as *mut GUID,
            &mut data as *mut WINTRUST_DATA as *mut c_void,
        )
    };
    result
}

fn verify_uncached(path: &Path) -> SignatureInfo {
    let wide_path = wide(path.as_os_str());
    let pcwstr = PCWSTR(wide_path.as_ptr());
    let result = winverify_file(pcwstr);

    if result == 0 {
        let (publisher, thumbprint) = extract_signer(pcwstr, true);
        return SignatureInfo {
            state: SignatureState::Valid,
            publisher,
            thumbprint,
            catalog_signed: false,
            error: None,
        };
    }

    let no_signature = result == TRUST_E_NOSIGNATURE
        || result == TRUST_E_SUBJECT_FORM_UNKNOWN
        || result == TRUST_E_PROVIDER_UNKNOWN;
    if no_signature {
        // WinVerifyTrust with WTD_CHOICE_FILE only checks embedded signatures.
        // Windows system files are usually signed through a security catalog,
        // so look the file hash up in the catalog database and verify the
        // catalog file itself.
        if let Some(catalog_wide) = find_catalog(&wide_path) {
            let catalog_ptr = PCWSTR(catalog_wide.as_ptr());
            if winverify_file(catalog_ptr) == 0 {
                let (publisher, thumbprint) = extract_signer(catalog_ptr, false);
                return SignatureInfo {
                    state: SignatureState::Valid,
                    publisher,
                    thumbprint,
                    catalog_signed: true,
                    error: None,
                };
            }
        }
        return SignatureInfo {
            state: SignatureState::NotSigned,
            publisher: None,
            thumbprint: None,
            catalog_signed: false,
            error: Some(format!("WinVerifyTrust: 0x{:08X}", result as u32)),
        };
    }

    SignatureInfo {
        state: SignatureState::Invalid,
        publisher: None,
        thumbprint: None,
        catalog_signed: false,
        error: Some(format!("WinVerifyTrust: 0x{:08X}", result as u32)),
    }
}

/// Locate a security catalog containing the file hash. Returns the wide
/// null-terminated catalog path, or None if no catalog member matches.
fn find_catalog(wide_path: &[u16]) -> Option<Vec<u16>> {
    unsafe {
        let file = CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?;
        let mut admin: isize = 0;
        if CryptCATAdminAcquireContext(&mut admin, None, None).is_err() || admin == 0 {
            let _ = CloseHandle(file);
            return None;
        }
        let mut hash_len: u32 = 0;
        // First call returns ERROR_INSUFFICIENT_BUFFER together with the size.
        let _ = CryptCATAdminCalcHashFromFileHandle(file, &mut hash_len, None, None);
        if hash_len == 0 || hash_len > 256 {
            let _ = CryptCATAdminReleaseContext(admin, 0);
            let _ = CloseHandle(file);
            return None;
        }
        let mut hash = vec![0u8; hash_len as usize];
        let mut got = hash_len;
        if !CryptCATAdminCalcHashFromFileHandle(file, &mut got, Some(hash.as_mut_ptr()), None).as_bool() {
            let _ = CryptCATAdminReleaseContext(admin, 0);
            let _ = CloseHandle(file);
            return None;
        }
        hash.truncate(got as usize);
        let _ = CloseHandle(file);

        let cat_info = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
        if cat_info == 0 {
            let _ = CryptCATAdminReleaseContext(admin, 0);
            return None;
        }
        let mut info = CATALOG_INFO::default();
        info.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let ok = CryptCATCatalogInfoFromContext(cat_info, &mut info, 0);
        let _ = CryptCATAdminReleaseCatalogContext(admin, cat_info, 0);
        let _ = CryptCATAdminReleaseContext(admin, 0);
        if ok.is_err() {
            return None;
        }
        let end = info
            .wszCatalogFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.wszCatalogFile.len());
        let mut result: Vec<u16> = info.wszCatalogFile[..end].to_vec();
        result.push(0);
        Some(result)
    }
}

/// Extract the signer certificate from the Authenticode message. `embedded`
/// selects PKCS#7 with embedded content (PE files) versus a catalog file.
fn extract_signer(path: PCWSTR, embedded: bool) -> (Option<String>, Option<String>) {
    unsafe {
        let mut encoding = CERT_QUERY_ENCODING_TYPE::default();
        let mut content = CERT_QUERY_CONTENT_TYPE::default();
        let mut format = CERT_QUERY_FORMAT_TYPE::default();
        let mut store = HCERTSTORE::default();
        let mut msg: *mut c_void = std::ptr::null_mut();

        let content_flag = if embedded {
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
        } else {
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED
        };
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.0 as *const c_void,
            CERT_QUERY_CONTENT_TYPE_FLAGS(content_flag.0),
            CERT_QUERY_FORMAT_TYPE_FLAGS(CERT_QUERY_FORMAT_FLAG_BINARY.0),
            0,
            Some(&mut encoding),
            Some(&mut content),
            Some(&mut format),
            Some(&mut store),
            Some(&mut msg),
            None,
        );
        if ok.is_err() || store.is_invalid() || msg.is_null() {
            return (None, None);
        }

        let close_all = || {
            let _ = CertCloseStore(Some(store), 0);
            let _ = CryptMsgClose(Some(msg as *const c_void));
        };

        let mut signer_info_size: u32 = 0;
        let ok = CryptMsgGetParam(
            msg as *const c_void,
            CMSG_SIGNER_INFO_PARAM,
            0,
            None,
            &mut signer_info_size,
        );
        if ok.is_err() || signer_info_size < size_of::<CMSG_SIGNER_INFO>() as u32 {
            close_all();
            return (None, None);
        }
        let mut buffer = vec![0u8; signer_info_size as usize];
        let ok = CryptMsgGetParam(
            msg as *const c_void,
            CMSG_SIGNER_INFO_PARAM,
            0,
            Some(buffer.as_mut_ptr() as *mut c_void),
            &mut signer_info_size,
        );
        if ok.is_err() {
            close_all();
            return (None, None);
        }
        let signer_info = &*(buffer.as_ptr() as *const CMSG_SIGNER_INFO);
        let cert = CertFindCertificateInStore(
            store,
            encoding,
            0,
            CERT_FIND_SUBJECT_CERT,
            Some(signer_info as *const CMSG_SIGNER_INFO as *const c_void),
            None,
        );
        if cert.is_null() {
            close_all();
            return (None, None);
        }

        let mut name_buf = vec![0u16; 512];
        let len = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name_buf),
        );
        let publisher = if len > 1 {
            Some(String::from_utf16_lossy(&name_buf[..(len as usize - 1)]))
        } else {
            None
        };

        let mut hash_len: u32 = 0;
        let _ = CertGetCertificateContextProperty(
            cert,
            CERT_SHA1_HASH_PROP_ID,
            None,
            &mut hash_len,
        );
        let thumbprint = if hash_len > 0 && hash_len <= 128 {
            let mut hash = vec![0u8; hash_len as usize];
            let mut got = hash_len;
            let ok = CertGetCertificateContextProperty(
                cert,
                CERT_SHA1_HASH_PROP_ID,
                Some(hash.as_mut_ptr() as *mut c_void),
                &mut got,
            );
            if ok.is_ok() {
                hash.truncate(got as usize);
                Some(hex::encode(hash).to_uppercase())
            } else {
                None
            }
        } else {
            None
        };

        let _ = CertFreeCertificateContext(Some(cert));
        close_all();
        (publisher, thumbprint)
    }
}

/// True when a valid signer is found in the list of known publisher fragments.
pub fn is_trusted_publisher(info: &SignatureInfo, publishers: &[String]) -> bool {
    if !info.is_valid() {
        return false;
    }
    let Some(pub_name) = &info.publisher else {
        return false;
    };
    let lower = pub_name.to_lowercase();
    publishers
        .iter()
        .any(|p| !p.is_empty() && lower.contains(&p.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notepad_is_signed_or_unknown_without_crash() {
        let info = verify(Path::new(r"C:\Windows\System32\notepad.exe"));
        assert_ne!(info.state, SignatureState::Unknown);
    }

    #[test]
    fn catalog_signed_system_binary_is_valid() {
        let info = verify(Path::new(r"C:\Windows\System32\mstsc.exe"));
        assert_eq!(info.state, SignatureState::Valid, "error: {:?}", info.error);
        assert!(info.catalog_signed);
        // Signer extraction from a detached catalog is best-effort; a valid
        // catalog signature without publisher still gets the signed-file
        // reputation adjustment.
    }

    #[test]
    fn missing_file_is_unknown() {
        let info = verify(Path::new(r"C:\definitely-missing-trustav-test.exe"));
        assert_eq!(info.state, SignatureState::Unknown);
    }
}
