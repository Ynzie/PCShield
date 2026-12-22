//! Who signed a program, and is the signature good? What Get-AuthenticodeSignature does, without PowerShell.
use super::real::{from_wide, Owned};
use std::collections::HashMap;
use std::os::windows::io::IntoRawHandle;
use windows::core::{w, GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Security::WinTrust::*;

/// Lowercase path -> (status, signer).
pub fn signatures(paths: &[String]) -> HashMap<String, (String, String)> {
    let mut paths = paths.to_vec();
    paths.sort_by_key(|p| p.to_lowercase());
    paths.dedup_by_key(|p| p.to_lowercase());
    let each = paths.len().div_ceil(4).max(1);
    std::thread::scope(|sc| {
        let parts: Vec<_> = paths
            .chunks(each)
            .map(|part| sc.spawn(move || part.iter().map(|p| (p.to_lowercase(), check(p))).collect::<Vec<_>>()))
            .collect();
        parts.into_iter().flat_map(|t| t.join().unwrap_or_default()).collect()
    })
}

fn check(path: &str) -> (String, String) {
    let Ok(file) = std::fs::File::open(path) else { return ("UnknownError".into(), String::new()) };
    let file = Owned(HANDLE(file.into_raw_handle()));
    // Windows' own files are listed in signed catalogs, which come first (as in PowerShell): a few, like curl.exe, also
    // carry another signature inside that says less about who made them.
    let windows = format!("{}\\", crate::paths::get().windows).to_lowercase();
    let ours = path.to_lowercase().starts_with(&windows);
    let path = HSTRING::from(path);
    let (code, signer) = unsafe {
        match ours.then(|| cataloged(&path, file.0)).flatten().filter(|c| c.0 == 0) {
            Some(found) => found,
            None => match embedded(&path, file.0) {
                (code, signer) if matches!(kind(code), Kind::Unsigned) => cataloged(&path, file.0).unwrap_or((code, signer)),
                found => found,
            },
        }
    };
    let status = match kind(code) {
        Kind::Good => "Valid",
        Kind::Unsigned => "NotSigned",
        Kind::Changed => "HashMismatch",
        Kind::Distrusted => "NotTrusted",
        Kind::Other => "UnknownError",
    };
    (status.into(), signer)
}

enum Kind {
    Good,
    Unsigned,
    Changed,
    Distrusted,
    Other,
}

fn kind(code: i32) -> Kind {
    match windows::core::HRESULT(code) {
        S_OK => Kind::Good,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Kind::Unsigned,
        TRUST_E_BAD_DIGEST => Kind::Changed,
        TRUST_E_EXPLICIT_DISTRUST | TRUST_E_SUBJECT_NOT_TRUSTED | CERT_E_REVOKED => Kind::Distrusted,
        _ => Kind::Other,
    }
}

unsafe fn embedded(path: &HSTRING, file: HANDLE) -> (i32, String) {
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        hFile: file,
        ..Default::default()
    };
    verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info })
}

unsafe fn verify(choice: WINTRUST_DATA_UNION_CHOICE, what: WINTRUST_DATA_0) -> (i32, String) {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: what,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let none = HWND(INVALID_HANDLE_VALUE.0); // never show anything
    let code = WinVerifyTrustEx(none, &mut action, &mut data);
    let who = signer(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrustEx(none, &mut action, &mut data);
    (code, who)
}

unsafe fn signer(state: HANDLE) -> String {
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return String::new();
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
    if sgnr.is_null() {
        return String::new();
    }
    let cert = WTHelperGetProvCertFromChain(sgnr, 0);
    if cert.is_null() || (*cert).pCert.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 512];
    CertGetNameStringW((*cert).pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
    from_wide(&buf)
}

/// Looks the file up in Windows' signed catalogs. `None` = it's in none of them.
unsafe fn cataloged(path: &HSTRING, file: HANDLE) -> Option<(i32, String)> {
    struct Admin(isize);
    impl Drop for Admin {
        fn drop(&mut self) {
            let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
        }
    }
    let mut best = None;
    for alg in [w!("SHA256"), w!("SHA1")] {
        let mut h = 0;
        if CryptCATAdminAcquireContext2(&mut h, None, alg, None, None).is_err() {
            continue;
        }
        let admin = Admin(h);
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        if CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut len, Some(hash.as_mut_ptr()), None).is_err() {
            continue;
        }
        let hash = &mut hash[..len as usize];
        let tag = HSTRING::from(base16ct::upper::encode_string(hash));
        let mut cat = 0isize;
        loop {
            // passing the previous one in frees it
            cat = CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, (cat != 0).then_some(&mut cat as *mut isize));
            if cat == 0 {
                break;
            }
            let mut ci = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
            if CryptCATCatalogInfoFromContext(cat, &mut ci, 0).is_err() {
                continue;
            }
            let mut info = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(ci.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(path.as_ptr()),
                hMemberFile: file,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                hCatAdmin: admin.0,
                ..Default::default()
            };
            let r = verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut info });
            if r.0 == 0 {
                let _ = CryptCATAdminReleaseCatalogContext(admin.0, cat, 0);
                return Some(r);
            }
            best.get_or_insert(r);
        }
    }
    best
}
