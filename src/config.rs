use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_SUCCESS, FILETIME};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ,
};

const CRED_TARGET_NAME: &str = "AutoLogNet/HCMUS-Portal";
const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE_NAME: &str = "AutoLogNet";
const MAX_PORTAL_CACHE_ENTRIES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub ssid_keywords: Vec<String>,
    pub auto_login: bool,
    pub terms_accepted: bool,
    pub show_notifications: bool,
    pub portal_cache: Vec<(String, String)>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ssid_keywords: vec!["HCMUS".to_string()],
            auto_login: true,
            terms_accepted: false,
            show_notifications: true,
            portal_cache: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn parse_ssid_keywords(raw: &str) -> Vec<String> {
        raw.split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    }

    pub fn ssid_keywords_string(&self) -> String {
        self.ssid_keywords.join(", ")
    }

    pub fn parse_ini(content: &str) -> Self {
        let mut cfg = Self::default();
        let mut section = String::new();

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if section.is_empty() || section == "general" {
                match key.to_ascii_lowercase().as_str() {
                    "ssid_keywords" => {
                        cfg.ssid_keywords = Self::parse_ssid_keywords(val);
                    }
                    "auto_login" => {
                        cfg.auto_login = parse_bool(val, true);
                    }
                    "terms_accepted" => {
                        cfg.terms_accepted = parse_bool(val, false);
                    }
                    "show_notifications" => {
                        cfg.show_notifications = parse_bool(val, true);
                    }
                    _ => {}
                }
            } else if section == "portal_cache" && !key.is_empty() && !val.is_empty() {
                cfg.set_cached_portal(key, val);
            }
        }

        cfg
    }

    pub fn to_ini(&self) -> String {
        let mut out = String::new();
        out.push_str("[general]\n");
        out.push_str(&format!("ssid_keywords={}\n", self.ssid_keywords_string()));
        out.push_str(&format!("auto_login={}\n", self.auto_login));
        out.push_str(&format!("terms_accepted={}\n", self.terms_accepted));
        out.push_str(&format!("show_notifications={}\n", self.show_notifications));
        if !self.portal_cache.is_empty() {
            out.push_str("\n[portal_cache]\n");
            for (ssid, url) in &self.portal_cache {
                let clean_ssid = ssid.replace(['\r', '\n', '='], "");
                let clean_url = url.replace(['\r', '\n'], "");
                if !clean_ssid.is_empty() && !clean_url.is_empty() {
                    out.push_str(&format!("{clean_ssid}={clean_url}\n"));
                }
            }
        }
        out
    }

    pub fn get_cached_portal(&self, ssid: &str) -> Option<&str> {
        self.portal_cache
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(ssid))
            .map(|(_, v)| v.as_str())
    }

    pub fn set_cached_portal(&mut self, ssid: &str, origin_url: &str) -> bool {
        let clean_ssid = ssid.trim();
        let clean_url = origin_url.trim();
        if clean_ssid.is_empty() || clean_url.is_empty() {
            return false;
        }
        if let Some((_, existing)) = self
            .portal_cache
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(clean_ssid))
        {
            if existing == clean_url {
                return false;
            }
            *existing = clean_url.to_string();
            return true;
        }
        if self.portal_cache.len() >= MAX_PORTAL_CACHE_ENTRIES {
            self.portal_cache.remove(0);
        }
        self.portal_cache
            .push((clean_ssid.to_string(), clean_url.to_string()));
        true
    }

    pub fn config_file_path() -> Option<PathBuf> {
        let appdata = env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join("AutoLogNet").join("config.ini"))
    }

    pub fn load_from_appdata() -> (Self, bool) {
        let Some(path) = Self::config_file_path() else {
            return (Self::default(), false);
        };
        match fs::read_to_string(&path) {
            Ok(content) => (Self::parse_ini(&content), true),
            Err(_) => (Self::default(), false),
        }
    }

    pub fn save_to_appdata(&self) -> Result<(), String> {
        let path = Self::config_file_path()
            .ok_or_else(|| "Không xác định được thư mục APPDATA".to_string())?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Không tạo được thư mục cấu hình: {e}"))?;
        }
        fs::write(&path, self.to_ini()).map_err(|e| format!("Không ghi được file cấu hình: {e}"))
    }
}

fn parse_bool(val: &str, default: bool) -> bool {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        _ => default,
    }
}

pub fn matches_ssid(ssid: &str, keywords: &[String]) -> bool {
    let trimmed = ssid.trim();
    if trimmed.is_empty() {
        return false;
    }
    let ssid_lower = trimmed.to_ascii_lowercase();
    keywords.iter().any(|kw| {
        let k = kw.trim();
        !k.is_empty() && ssid_lower.contains(&k.to_ascii_lowercase())
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

pub fn credentials_fingerprint(creds: &Credentials) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in creds.username.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= 0xff;
    hash = hash.wrapping_mul(0x100000001b3);
    for &b in creds.password.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

pub fn load_credentials() -> Credentials {
    let target = to_wide_null(CRED_TARGET_NAME);
    let mut pcred: *mut CREDENTIALW = ptr::null_mut();
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
    if ok == 0 || pcred.is_null() {
        return Credentials::default();
    }
    let creds = unsafe {
        let cred = &*pcred;
        let username = if cred.UserName.is_null() {
            String::new()
        } else {
            wide_ptr_to_string(cred.UserName)
        };
        let password = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            String::new()
        } else {
            let slice =
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            String::from_utf8_lossy(slice).into_owned()
        };
        CredFree(pcred as *const _);
        Credentials { username, password }
    };
    creds
}

pub fn save_credentials(creds: &Credentials) -> Result<(), String> {
    let mut target = to_wide_null(CRED_TARGET_NAME);
    if creds.username.trim().is_empty() && creds.password.is_empty() {
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if err != ERROR_NOT_FOUND {
                return Err(format!("Không xóa được thông tin đăng nhập (mã {err})"));
            }
        }
        return Ok(());
    }

    let mut username_w = to_wide_null(creds.username.trim());
    let mut pw_bytes = creds.password.as_bytes().to_vec();
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: pw_bytes.len() as u32,
        CredentialBlob: if pw_bytes.is_empty() {
            ptr::null_mut()
        } else {
            pw_bytes.as_mut_ptr()
        },
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: ptr::null_mut(),
        TargetAlias: ptr::null_mut(),
        UserName: username_w.as_mut_ptr(),
    };

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(format!(
            "Không lưu được vào Windows Credential Manager (mã {err})"
        ));
    }
    Ok(())
}

pub fn format_autorun_command(exe_path: &Path) -> String {
    format!("\"{}\"", exe_path.display())
}

pub fn is_autorun_enabled() -> bool {
    let subkey = to_wide_null(RUN_SUBKEY);
    let value_name = to_wide_null(RUN_VALUE_NAME);
    let mut hkey: HKEY = ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    let mut data_type: u32 = 0;
    let mut data_len: u32 = 0;
    let query = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            ptr::null(),
            &mut data_type,
            ptr::null_mut(),
            &mut data_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    query == ERROR_SUCCESS && data_type == REG_SZ && data_len > 2
}

pub fn set_autorun_enabled(enabled: bool) -> Result<(), String> {
    let subkey = to_wide_null(RUN_SUBKEY);
    let value_name = to_wide_null(RUN_VALUE_NAME);
    let mut hkey: HKEY = ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("Không mở được khóa Registry Run (mã {status})"));
    }

    let result = if enabled {
        let exe_path =
            env::current_exe().map_err(|e| format!("Không xác định được đường dẫn exe: {e}"))?;
        let cmd = format_autorun_command(&exe_path);
        let wide = to_wide_null(&cmd);
        let byte_len = (wide.len() * std::mem::size_of::<u16>()) as u32;
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                value_name.as_ptr(),
                0,
                REG_SZ,
                wide.as_ptr() as *const u8,
                byte_len,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!(
                "Không ghi được khóa khởi động cùng Windows (mã {rc})"
            ))
        }
    } else {
        let rc = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == 2 {
            Ok(())
        } else {
            Err(format!(
                "Không xóa được khóa khởi động cùng Windows (mã {rc})"
            ))
        }
    };

    unsafe { RegCloseKey(hkey) };
    result
}

pub fn uninstall_all_user_data() -> Result<(), String> {
    set_autorun_enabled(false)?;
    save_credentials(&Credentials::default())?;
    if let Some(cfg_path) = AppConfig::config_file_path() {
        if let Some(dir) = cfg_path.parent() {
            if dir.exists() {
                fs::remove_dir_all(dir)
                    .map_err(|e| format!("Không xóa được thư mục cấu hình: {e}"))?;
            }
        }
    }
    Ok(())
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ini_roundtrip_and_portal_cache() {
        let mut cfg = AppConfig {
            ssid_keywords: vec!["HCMUS".into(), "FIT@HCMUS".into()],
            auto_login: true,
            terms_accepted: true,
            show_notifications: false,
            portal_cache: Vec::new(),
        };
        assert!(cfg.set_cached_portal("HCMUS-TEACHER", "http://10.234.0.1:8002"));
        assert!(!cfg.set_cached_portal("hcmus-teacher", "http://10.234.0.1:8002"));
        assert!(cfg.set_cached_portal("HCMUS-STUDENT", "http://10.232.0.1:8000"));

        let serialized = cfg.to_ini();
        let parsed = AppConfig::parse_ini(&serialized);

        assert_eq!(parsed.ssid_keywords, vec!["HCMUS", "FIT@HCMUS"]);
        assert!(parsed.auto_login);
        assert!(parsed.terms_accepted);
        assert!(!parsed.show_notifications);
        assert_eq!(
            parsed.get_cached_portal("HCMUS-TEACHER"),
            Some("http://10.234.0.1:8002")
        );
        assert_eq!(
            parsed.get_cached_portal("hcmus-student"),
            Some("http://10.232.0.1:8000")
        );
    }

    #[test]
    fn test_matches_ssid_case_insensitive_and_variants() {
        let kw = vec!["HCMUS".to_string()];
        assert!(matches_ssid("HCMUS-TEACHER", &kw));
        assert!(matches_ssid("HCMUS-Teacher", &kw));
        assert!(matches_ssid("HCMUS-STUDENT", &kw));
        assert!(matches_ssid("FIT@HCMUS", &kw));
        assert!(matches_ssid("HCMUS-PUBLIC 2", &kw));
        assert!(matches_ssid("HCMUS-Phonghoc", &kw));
        assert!(matches_ssid("HCMUS-HoiTruong", &kw));
        assert!(!matches_ssid("LongGiang", &kw));
        assert!(!matches_ssid("", &kw));
        assert!(!matches_ssid("   ", &kw));
    }

    #[test]
    fn test_format_autorun_command_quotes_spaces() {
        let path = Path::new(r"C:\Program Files\AutoLogNet\AutoLogNet.exe");
        assert_eq!(
            format_autorun_command(path),
            r#""C:\Program Files\AutoLogNet\AutoLogNet.exe""#
        );
    }

    #[test]
    fn test_credentials_fingerprint_changes_on_edit() {
        let a = Credentials {
            username: "gv_demo".into(),
            password: "secret".into(),
        };
        let b = Credentials {
            username: "gv_demo".into(),
            password: "secret2".into(),
        };
        assert_ne!(credentials_fingerprint(&a), credentials_fingerprint(&b));
        assert_eq!(credentials_fingerprint(&a), credentials_fingerprint(&a));
    }
}
