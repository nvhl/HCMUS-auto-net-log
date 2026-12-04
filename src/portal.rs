use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption, WinHttpSetTimeouts, SECURITY_FLAG_IGNORE_CERT_CN_INVALID,
    SECURITY_FLAG_IGNORE_CERT_DATE_INVALID, SECURITY_FLAG_IGNORE_UNKNOWN_CA,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_SECURITY_FLAGS, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
};

use crate::config::to_wide_null;

const USER_AGENT: &str = "AutoLogNet/0.1";
const FALLBACK_PORTS: [u16; 5] = [8002, 8000, 8001, 8003, 8004];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthType {
    Anonymous,
    Password,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalStatus {
    Authorized { user_name: Option<String> },
    Unauthorized { auth_type: AuthType },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalOrigin {
    pub scheme_https: bool,
    pub host: String,
    pub port: u16,
}

impl PortalOrigin {
    pub fn from_url(url: &str) -> Option<Self> {
        let trimmed = url.trim();
        let (scheme_https, rest) =
            if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "https://") {
                (true, r)
            } else if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "http://") {
                (false, r)
            } else {
                return None;
            };

        let authority_end = rest
            .find(['/', '?', '#', '"', '\'', ' ', '\t', '\r', '\n', '<', '>'])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return None;
        }
        // Strip optional userinfo@
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        let default_port = if scheme_https { 443 } else { 80 };

        let (host, port) = if let Some((h, p_str)) = host_port.rsplit_once(':') {
            if let Ok(p) = p_str.parse::<u16>() {
                (h.trim(), p)
            } else {
                return None;
            }
        } else {
            (host_port.trim(), default_port)
        };

        if host.is_empty() || host.contains('/') {
            return None;
        }

        Some(Self {
            scheme_https,
            host: host.to_string(),
            port,
        })
    }

    pub fn base_url(&self) -> String {
        let scheme = if self.scheme_https { "https" } else { "http" };
        let default_port = if self.scheme_https { 443 } else { 80 };
        if self.port == default_port {
            format!("{scheme}://{}", self.host)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeResult {
    Online,
    CaptivePortal(PortalOrigin),
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalError {
    Network(String),
    Parse(String),
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

pub fn is_private_ip(host: &str) -> bool {
    let mut parts = host.split('.');
    let (Some(a), Some(b), Some(c), Some(d), None) = (
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next().and_then(|s| s.parse::<u8>().ok()),
        parts.next(),
    ) else {
        return false;
    };
    let _ = (c, d);
    a == 10 || a == 127 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn is_ignored_probe_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "msftconnecttest.com"
        || h.ends_with(".msftconnecttest.com")
        || h == "msn.com"
        || h.ends_with(".msn.com")
        || h == "microsoft.com"
        || h.ends_with(".microsoft.com")
}

pub fn extract_portal_origin_from_redirect(input: &str) -> Option<PortalOrigin> {
    if let Some(origin) = PortalOrigin::from_url(input) {
        if !is_ignored_probe_host(&origin.host) {
            return Some(origin);
        }
    }

    let bytes = input.as_bytes();
    let mut i = 0;
    while i + 7 < bytes.len() {
        let slice = &input[i..];
        if strip_prefix_ignore_ascii_case(slice, "http://").is_some()
            || strip_prefix_ignore_ascii_case(slice, "https://").is_some()
        {
            if let Some(origin) = PortalOrigin::from_url(slice) {
                if !is_ignored_probe_host(&origin.host) {
                    return Some(origin);
                }
            }
        }
        i += 1;
    }
    None
}

pub fn encode_form_body(user: &str, password: &str) -> String {
    format!(
        "user={}&password={}",
        percent_encode(user),
        percent_encode(password)
    )
}

fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Minimal RFC-8259 JSON top-level string field extractor.
pub fn extract_json_string_field(json: &str, target_key: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let (parsed_str, next_idx) = parse_json_string(json, i)?;
            i = next_idx;
            let mut j = skip_ws(bytes, i);
            if j < bytes.len() && bytes[j] == b':' {
                j = skip_ws(bytes, j + 1);
                if parsed_str == target_key {
                    if j < bytes.len() && bytes[j] == b'"' {
                        let (val, _) = parse_json_string(json, j)?;
                        return Some(val);
                    }
                    return None;
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_json_string(s: &str, start_quote: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start_quote).copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex = &s[i + 1..i + 5];
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
        } else {
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

pub fn parse_status_json(json: &str) -> Result<PortalStatus, PortalError> {
    let client_state = extract_json_string_field(json, "clientState").ok_or_else(|| {
        PortalError::Parse("Thiếu trường clientState trong phản hồi portal".into())
    })?;

    if client_state.eq_ignore_ascii_case("AUTHORIZED") {
        let user_name =
            extract_json_string_field(json, "userName").filter(|u| !u.trim().is_empty());
        return Ok(PortalStatus::Authorized { user_name });
    }

    let auth_type = match extract_json_string_field(json, "authType") {
        Some(ref t) if t.eq_ignore_ascii_case("none") => AuthType::Anonymous,
        _ => AuthType::Password,
    };

    Ok(PortalStatus::Unauthorized { auth_type })
}

struct WinHttpHandle(*mut c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct HttpResponse {
    status_code: u32,
    location: Option<String>,
    body: String,
}

fn winhttp_request(
    origin: &PortalOrigin,
    method: &str,
    path: &str,
    body: Option<&str>,
    disable_redirects: bool,
    connect_timeout_ms: i32,
) -> Result<HttpResponse, PortalError> {
    let agent_w = to_wide_null(USER_AGENT);
    let session = unsafe {
        WinHttpOpen(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(PortalError::Network("WinHttpOpen thất bại".into()));
    }
    let session = WinHttpHandle(session);

    let io_timeout = connect_timeout_ms.max(2000);
    unsafe {
        WinHttpSetTimeouts(
            session.0,
            connect_timeout_ms,
            connect_timeout_ms,
            io_timeout,
            io_timeout,
        );
    }

    let host_w = to_wide_null(&origin.host);
    let conn = unsafe { WinHttpConnect(session.0, host_w.as_ptr(), origin.port, 0) };
    if conn.is_null() {
        return Err(PortalError::Network(format!(
            "WinHttpConnect thất bại tới {}:{}",
            origin.host, origin.port
        )));
    }
    let conn = WinHttpHandle(conn);

    let method_w = to_wide_null(method);
    let path_w = to_wide_null(path);
    let flags = if origin.scheme_https {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    let req = unsafe {
        WinHttpOpenRequest(
            conn.0,
            method_w.as_ptr(),
            path_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        )
    };
    if req.is_null() {
        return Err(PortalError::Network("WinHttpOpenRequest thất bại".into()));
    }
    let req = WinHttpHandle(req);

    if disable_redirects {
        let opt = WINHTTP_DISABLE_REDIRECTS;
        unsafe {
            WinHttpSetOption(
                req.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                &opt as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }
    }

    if origin.scheme_https && is_private_ip(&origin.host) {
        let sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        unsafe {
            WinHttpSetOption(
                req.0,
                WINHTTP_OPTION_SECURITY_FLAGS,
                &sec_flags as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }
    }

    let headers_w = if body.is_some() {
        Some(to_wide_null(
            "Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n",
        ))
    } else {
        None
    };

    let (hdr_ptr, hdr_len) = match &headers_w {
        Some(h) => (h.as_ptr(), (h.len() - 1) as u32),
        None => (ptr::null(), 0),
    };

    let (body_ptr, body_len) = match body {
        Some(b) if !b.is_empty() => (b.as_ptr() as *const c_void, b.len() as u32),
        _ => (ptr::null(), 0),
    };

    let sent =
        unsafe { WinHttpSendRequest(req.0, hdr_ptr, hdr_len, body_ptr, body_len, body_len, 0) };
    if sent == 0 {
        return Err(PortalError::Network(format!(
            "WinHttpSendRequest thất bại ({})",
            unsafe { windows_sys::Win32::Foundation::GetLastError() }
        )));
    }

    let recv = unsafe { WinHttpReceiveResponse(req.0, ptr::null_mut()) };
    if recv == 0 {
        return Err(PortalError::Network(format!(
            "WinHttpReceiveResponse thất bại ({})",
            unsafe { windows_sys::Win32::Foundation::GetLastError() }
        )));
    }

    let mut status_code: u32 = 0;
    let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
    let ok_status = unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            &mut status_code as *mut u32 as *mut c_void,
            &mut status_size,
            ptr::null_mut(),
        )
    };
    if ok_status == 0 {
        return Err(PortalError::Network(
            "Không đọc được HTTP status code".into(),
        ));
    }

    let location = query_header_string(req.0, WINHTTP_QUERY_LOCATION);

    let mut response_bytes = Vec::new();
    const MAX_BODY_BYTES: usize = 64 * 1024;
    loop {
        let mut avail: u32 = 0;
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 || avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(MAX_BODY_BYTES.saturating_sub(response_bytes.len()));
        if to_read == 0 {
            break;
        }
        let mut buf = vec![0u8; to_read];
        let mut read: u32 = 0;
        if unsafe {
            WinHttpReadData(
                req.0,
                buf.as_mut_ptr() as *mut c_void,
                to_read as u32,
                &mut read,
            )
        } == 0
            || read == 0
        {
            break;
        }
        response_bytes.extend_from_slice(&buf[..read as usize]);
        if response_bytes.len() >= MAX_BODY_BYTES {
            break;
        }
    }

    Ok(HttpResponse {
        status_code,
        location,
        body: String::from_utf8_lossy(&response_bytes).into_owned(),
    })
}

fn query_header_string(req: *mut c_void, query_flag: u32) -> Option<String> {
    let mut byte_len: u32 = 0;
    unsafe {
        WinHttpQueryHeaders(
            req,
            query_flag,
            ptr::null(),
            ptr::null_mut(),
            &mut byte_len,
            ptr::null_mut(),
        );
    }
    if byte_len == 0 || byte_len > 8192 {
        return None;
    }
    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let ok = unsafe {
        WinHttpQueryHeaders(
            req,
            query_flag,
            ptr::null(),
            buf.as_mut_ptr() as *mut c_void,
            &mut byte_len,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let actual_u16 = (byte_len as usize) / 2;
    let slice = &buf[..actual_u16.min(buf.len())];
    let trimmed = match slice.iter().position(|&c| c == 0) {
        Some(pos) => &slice[..pos],
        None => slice,
    };
    Some(String::from_utf16_lossy(trimmed))
}

pub fn probe_connectivity() -> ProbeResult {
    let probe_origin = PortalOrigin {
        scheme_https: false,
        host: "www.msftconnecttest.com".to_string(),
        port: 80,
    };

    let Ok(resp) = winhttp_request(&probe_origin, "GET", "/connecttest.txt", None, true, 2000)
    else {
        return ProbeResult::Unreachable;
    };

    if resp.status_code == 200 && resp.body.trim() == "Microsoft Connect Test" {
        return ProbeResult::Online;
    }

    if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
        if let Some(loc) = resp.location.as_deref() {
            if let Some(origin) = extract_portal_origin_from_redirect(loc) {
                return ProbeResult::CaptivePortal(origin);
            }
        }
    }

    if let Some(origin) = extract_portal_origin_from_redirect(&resp.body) {
        return ProbeResult::CaptivePortal(origin);
    }

    ProbeResult::Unreachable
}

pub fn check_portal_status(
    origin: &PortalOrigin,
    timeout_ms: i32,
) -> Result<PortalStatus, PortalError> {
    let resp = winhttp_request(
        origin,
        "POST",
        "/api/captiveportal/access/status/",
        Some("user=&password="),
        true,
        timeout_ms,
    )?;
    if !(200..300).contains(&resp.status_code) {
        return Err(PortalError::Network(format!(
            "HTTP {} từ /status/",
            resp.status_code
        )));
    }
    parse_status_json(&resp.body)
}

pub fn submit_portal_logon(
    origin: &PortalOrigin,
    user: &str,
    password: &str,
) -> Result<PortalStatus, PortalError> {
    let body = encode_form_body(user, password);
    let resp = winhttp_request(
        origin,
        "POST",
        "/api/captiveportal/access/logon/",
        Some(&body),
        true,
        2500,
    )?;
    if !(200..300).contains(&resp.status_code) {
        return Err(PortalError::Network(format!(
            "HTTP {} từ /logon/",
            resp.status_code
        )));
    }
    parse_status_json(&resp.body)
}

pub fn discover_portal_fallback(
    cached_origin: Option<&PortalOrigin>,
    gateway_ip: Option<&str>,
) -> Option<(PortalOrigin, PortalStatus)> {
    let mut candidates: Vec<PortalOrigin> = Vec::new();
    if let Some(cached) = cached_origin {
        candidates.push(cached.clone());
    }
    if let Some(gw) = gateway_ip {
        let gw_trimmed = gw.trim();
        if !gw_trimmed.is_empty() {
            for &port in &FALLBACK_PORTS {
                let candidate = PortalOrigin {
                    scheme_https: false,
                    host: gw_trimmed.to_string(),
                    port,
                };
                if !candidates.contains(&candidate) {
                    candidates.push(candidate);
                }
            }
        }
    }

    for candidate in candidates {
        if let Ok(status) = check_portal_status(&candidate, 800) {
            return Some((candidate, status));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_parse_live_hcmus_authorized_json() {
        let live_json = r#"{
            "zoneid":  2,
            "sessionId":  "dGVzdF9zZXNzaW9uX2lk==",
            "authenticated_via":  "Free-dalo-radius",
            "userName":  "gv_demo",
            "startTime":  1796351576.507017,
            "ipAddress":  "10.234.0.100",
            "macAddress":  "02:00:00:12:34:56",
            "packets_in":  58026,
            "packets_out":  29713,
            "bytes_in":  73365976,
            "bytes_out":  8311785,
            "last_accessed":  1796351779,
            "acc_session_timeout":  null,
            "ipAddresses":  ["10.234.0.100"],
            "clientState":  "AUTHORIZED"
        }"#;

        let parsed = parse_status_json(live_json).unwrap();
        assert_eq!(
            parsed,
            PortalStatus::Authorized {
                user_name: Some("gv_demo".to_string())
            }
        );
    }

    #[test]
    fn test_parse_unauthorized_anonymous_and_password_json() {
        let student_json = r#"{"zoneid":1,"clientState":"NOT_AUTHORIZED","authType":"none"}"#;
        assert_eq!(
            parse_status_json(student_json).unwrap(),
            PortalStatus::Unauthorized {
                auth_type: AuthType::Anonymous
            }
        );

        let teacher_json = r#"{"zoneid":2,"clientState":"NOT_AUTHORIZED","authType":"normal"}"#;
        assert_eq!(
            parse_status_json(teacher_json).unwrap(),
            PortalStatus::Unauthorized {
                auth_type: AuthType::Password
            }
        );
    }

    #[test]
    fn test_extract_portal_origin_from_hcmus_redirect_url() {
        let loc =
            "http://10.234.0.1:8002/index.html?redirurl=www.msftconnecttest.com/redirect?refresh";
        let origin = extract_portal_origin_from_redirect(loc).unwrap();
        assert_eq!(
            origin,
            PortalOrigin {
                scheme_https: false,
                host: "10.234.0.1".to_string(),
                port: 8002
            }
        );
        assert_eq!(origin.base_url(), "http://10.234.0.1:8002");

        let html = r#"<html><head><meta http-equiv="refresh" content="0;url=https://10.232.0.1:8000/index.html"></head></html>"#;
        let origin2 = extract_portal_origin_from_redirect(html).unwrap();
        assert_eq!(origin2.base_url(), "https://10.232.0.1:8000");

        assert!(
            extract_portal_origin_from_redirect("http://www.msftconnecttest.com/redirect")
                .is_none()
        );
    }

    #[test]
    fn test_encode_form_body_special_chars() {
        assert_eq!(encode_form_body("", ""), "user=&password=");
        assert_eq!(
            encode_form_body("gv_demo", "p&ss+word=1%# !"),
            "user=gv_demo&password=p%26ss%2Bword%3D1%25%23%20%21"
        );
    }

    #[test]
    fn test_winhttp_student_and_teacher_logon_against_local_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            // Serve 4 sequential requests:
            // 1. status -> anonymous
            // 2. logon (empty) -> authorized
            // 3. status -> password
            // 4. logon (encoded password) -> authorized if exact match
            for step in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut tmp = [0u8; 2048];
                let header_end = loop {
                    let n = stream.read(&mut tmp).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let content_len: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + content_len {
                    let n = stream.read(&mut tmp).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&tmp[..n]);
                }
                let req = headers;
                let body = String::from_utf8_lossy(&raw[header_end..header_end + content_len])
                    .into_owned();

                let resp_json = match step {
                    0 => {
                        assert!(req.starts_with("POST /api/captiveportal/access/status/"));
                        r#"{"clientState":"NOT_AUTHORIZED","authType":"none"}"#
                    }
                    1 => {
                        assert!(req.starts_with("POST /api/captiveportal/access/logon/"));
                        assert_eq!(body, "user=&password=");
                        r#"{"clientState":"AUTHORIZED"}"#
                    }
                    2 => {
                        assert!(req.starts_with("POST /api/captiveportal/access/status/"));
                        r#"{"clientState":"NOT_AUTHORIZED","authType":"normal"}"#
                    }
                    3 => {
                        assert!(req.starts_with("POST /api/captiveportal/access/logon/"));
                        assert_eq!(body, "user=gv_demo&password=p%26ss%2Bword%3D1");
                        r#"{"clientState":"AUTHORIZED","userName":"gv_demo"}"#
                    }
                    _ => unreachable!(),
                };

                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                stream.write_all(http.as_bytes()).unwrap();
            }
        });

        let origin = PortalOrigin {
            scheme_https: false,
            host: "127.0.0.1".to_string(),
            port,
        };

        // Student flow
        let st1 = check_portal_status(&origin, 2000).unwrap();
        assert_eq!(
            st1,
            PortalStatus::Unauthorized {
                auth_type: AuthType::Anonymous
            }
        );
        let lo1 = submit_portal_logon(&origin, "", "").unwrap();
        assert_eq!(lo1, PortalStatus::Authorized { user_name: None });

        // Teacher flow with special characters
        let st2 = check_portal_status(&origin, 2000).unwrap();
        assert_eq!(
            st2,
            PortalStatus::Unauthorized {
                auth_type: AuthType::Password
            }
        );
        let lo2 = submit_portal_logon(&origin, "gv_demo", "p&ss+word=1").unwrap();
        assert_eq!(
            lo2,
            PortalStatus::Authorized {
                user_name: Some("gv_demo".to_string())
            }
        );

        server.join().unwrap();
    }

    #[test]
    #[ignore = "manual check when connected to campus Wi-Fi"]
    fn test_live_readonly_portal_if_reachable() {
        let origin = PortalOrigin {
            scheme_https: false,
            host: "10.234.0.1".to_string(),
            port: 8002,
        };
        if let Ok(status) = check_portal_status(&origin, 1000) {
            match status {
                PortalStatus::Authorized { .. } | PortalStatus::Unauthorized { .. } => {}
            }
        }
    }
}
