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
use windows::Win32::Foundation::HWND;
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertGetNameStringW, CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CMSG_SIGNER_INFO_PARAM,
    CERT_FIND_SUBJECT_CERT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_CONTENT_TYPE, CERT_QUERY_CONTENT_TYPE_FLAGS, CERT_QUERY_ENCODING_TYPE,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_FORMAT_TYPE, CERT_QUERY_FORMAT_TYPE_FLAGS,
    CERT_QUERY_OBJECT_FILE, CERT_SHA1_HASH_PROP_ID, CMSG_SIGNER_INFO, HCERTSTORE,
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

fn verify_uncached(path: &Path) -> SignatureInfo {
    let wide_path = wide(path.as_os_str());
    let pcwstr = PCWSTR(wide_path.as_ptr());

    let mut file_info = WINTRUST_FILE_INFO::default();
    file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = pcwstr;

    let mut data = WINTRUST_DATA::default();
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    // WTD_UI_NONE / WTD_REVOKE_NONE / WTD_CHOICE_FILE / WTD_STATEACTION_VERIFY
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

    let valid = result == 0;
    if !valid {
        let state = if result == TRUST_E_NOSIGNATURE
            || result == TRUST_E_SUBJECT_FORM_UNKNOWN
            || result == TRUST_E_PROVIDER_UNKNOWN
        {
            SignatureState::NotSigned
        } else {
            SignatureState::Invalid
        };
        return SignatureInfo {
            state,
            publisher: None,
            thumbprint: None,
            catalog_signed: false,
            error: Some(format!("WinVerifyTrust: 0x{:08X}", result as u32)),
        };
    }

    let (publisher, thumbprint, catalog_signed) = extract_signer(pcwstr);
    SignatureInfo {
        state: SignatureState::Valid,
        publisher,
        thumbprint,
        catalog_signed,
        error: None,
    }
}

/// Extract the embedded signer certificate. Catalog-signed files have no
/// embedded signer; for them `catalog_signed` is set to true.
fn extract_signer(path: PCWSTR) -> (Option<String>, Option<String>, bool) {
    unsafe {
        let mut encoding = CERT_QUERY_ENCODING_TYPE::default();
        let mut content = CERT_QUERY_CONTENT_TYPE::default();
        let mut format = CERT_QUERY_FORMAT_TYPE::default();
        let mut store = HCERTSTORE::default();
        let mut msg: *mut c_void = std::ptr::null_mut();

        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.0 as *const c_void,
            CERT_QUERY_CONTENT_TYPE_FLAGS(CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED.0),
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
            return (None, None, true);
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
            return (None, None, true);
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
            return (None, None, true);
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
            return (None, None, true);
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
        (publisher, thumbprint, false)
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
    fn missing_file_is_unknown() {
        let info = verify(Path::new(r"C:\definitely-missing-trustav-test.exe"));
        assert_eq!(info.state, SignatureState::Unknown);
    }
}
