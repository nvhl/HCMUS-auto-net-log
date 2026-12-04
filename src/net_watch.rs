use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE, HWND};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetAdaptersAddresses, NotifyIpInterfaceChange,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
    GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::NetworkManagement::WiFi::{
    wlan_interface_state_connected, wlan_intf_opcode_current_connection,
    wlan_notification_acm_connection_complete, wlan_notification_acm_disconnected,
    wlan_notification_acm_interface_arrival, wlan_notification_acm_interface_removal,
    wlan_notification_msm_connected, wlan_notification_msm_disconnected,
    wlan_notification_msm_roaming_end, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
    WlanOpenHandle, WlanQueryInterface, WlanRegisterNotification, L2_NOTIFICATION_DATA,
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WLAN_NOTIFICATION_SOURCE_ACM,
    WLAN_NOTIFICATION_SOURCE_MSM, WLAN_NOTIFICATION_SOURCE_NONE,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

use crate::config::{credentials_fingerprint, matches_ssid, AppConfig, Credentials};
use crate::portal::{
    check_portal_status, discover_portal_fallback, probe_connectivity, submit_portal_logon,
    AuthType, PortalOrigin, PortalStatus, ProbeResult,
};
use crate::state::{LoginDecision, SessionTracker, TrayVisual, UiSnapshot};

pub const WM_APP_STATE_UPDATED: u32 = 0x8000 + 2;

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const POST_EVENT_DELAYS_MS: [u64; 3] = [400, 1500, 4000];
const IF_TYPE_IEEE80211: u32 = 71;

#[derive(Debug, Clone)]
pub struct WifiInfo {
    pub ssid: String,
    pub gateway_ipv4: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeReason {
    Idle,
    NetworkEvent,
    ManualCheck,
    ConfigUpdated,
    Shutdown,
}

#[derive(Debug, Clone)]
pub struct BalloonMessage {
    pub title: String,
    pub body: String,
    pub is_warning: bool,
}

pub struct SharedApp {
    pub config: Mutex<AppConfig>,
    pub creds: Mutex<Credentials>,
    pub config_persisted: Mutex<bool>,
    pub ui_snapshot: Mutex<UiSnapshot>,
    pub pending_balloon: Mutex<Option<BalloonMessage>>,
    pub wake_signal: Arc<(Mutex<WakeReason>, Condvar)>,
    pub notify_hwnd: AtomicIsize,
}

impl SharedApp {
    pub fn new(config: AppConfig, config_persisted: bool, creds: Credentials) -> Arc<Self> {
        Arc::new(Self {
            config: Mutex::new(config),
            creds: Mutex::new(creds),
            config_persisted: Mutex::new(config_persisted),
            ui_snapshot: Mutex::new(UiSnapshot::default()),
            pending_balloon: Mutex::new(None),
            wake_signal: Arc::new((Mutex::new(WakeReason::Idle), Condvar::new())),
            notify_hwnd: AtomicIsize::new(0),
        })
    }

    pub fn set_notify_hwnd(&self, hwnd: HWND) {
        self.notify_hwnd.store(hwnd as isize, Ordering::SeqCst);
    }

    pub fn post_ui_update(&self) {
        let raw = self.notify_hwnd.load(Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                PostMessageW(raw as HWND, WM_APP_STATE_UPDATED, 0, 0);
            }
        }
    }

    pub fn trigger_wake(&self, reason: WakeReason) {
        let (lock, cvar) = &*self.wake_signal;
        if let Ok(mut guard) = lock.lock() {
            // Never overwrite Shutdown with a lower-priority event
            if *guard != WakeReason::Shutdown {
                // Keep ManualCheck over NetworkEvent if already queued
                if !(*guard == WakeReason::ManualCheck && reason == WakeReason::NetworkEvent) {
                    *guard = reason;
                }
            }
            cvar.notify_one();
        }
    }

    pub fn update_snapshot(&self, snapshot: UiSnapshot) {
        let changed = if let Ok(mut guard) = self.ui_snapshot.lock() {
            if *guard != snapshot {
                *guard = snapshot;
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            self.post_ui_update();
        }
    }

    pub fn queue_balloon(
        &self,
        title: impl Into<String>,
        body: impl Into<String>,
        is_warning: bool,
    ) {
        let show = self
            .config
            .lock()
            .map(|c| c.show_notifications)
            .unwrap_or(true);
        if !show && !is_warning {
            return;
        }
        if let Ok(mut guard) = self.pending_balloon.lock() {
            *guard = Some(BalloonMessage {
                title: title.into(),
                body: body.into(),
                is_warning,
            });
        }
        self.post_ui_update();
    }
}

pub fn current_wifi_info() -> Option<WifiInfo> {
    let mut negotiated_version: u32 = 0;
    let mut client_handle: HANDLE = ptr::null_mut();
    let open_rc =
        unsafe { WlanOpenHandle(2, ptr::null(), &mut negotiated_version, &mut client_handle) };
    if open_rc != ERROR_SUCCESS || client_handle.is_null() {
        return None;
    }

    let mut iface_list_ptr: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
    let enum_rc = unsafe { WlanEnumInterfaces(client_handle, ptr::null(), &mut iface_list_ptr) };
    if enum_rc != ERROR_SUCCESS || iface_list_ptr.is_null() {
        unsafe { WlanCloseHandle(client_handle, ptr::null()) };
        return None;
    }

    let mut found: Option<(String, GUID)> = None;
    unsafe {
        let count = (*iface_list_ptr).dwNumberOfItems as usize;
        let first_ptr = (*iface_list_ptr).InterfaceInfo.as_ptr();
        for idx in 0..count {
            let info = &*first_ptr.add(idx);
            if info.isState == wlan_interface_state_connected {
                let mut data_size: u32 = 0;
                let mut data_ptr: *mut c_void = ptr::null_mut();
                let mut opcode_val_type = 0;
                let qrc = WlanQueryInterface(
                    client_handle,
                    &info.InterfaceGuid,
                    wlan_intf_opcode_current_connection,
                    ptr::null(),
                    &mut data_size,
                    &mut data_ptr,
                    &mut opcode_val_type,
                );
                if qrc == ERROR_SUCCESS && !data_ptr.is_null() {
                    let attrs = &*(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
                    let ssid_len = (attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
                        .min(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
                    let ssid = String::from_utf8_lossy(
                        &attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len],
                    )
                    .into_owned();
                    WlanFreeMemory(data_ptr);
                    if !ssid.trim().is_empty() {
                        found = Some((ssid, info.InterfaceGuid));
                        break;
                    }
                }
            }
        }
        WlanFreeMemory(iface_list_ptr as *const c_void);
        WlanCloseHandle(client_handle, ptr::null());
    }

    let (ssid, guid) = found?;
    let gateway_ipv4 = find_wifi_ipv4_gateway(&guid);
    Some(WifiInfo { ssid, gateway_ipv4 })
}

fn format_guid_braced(guid: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

fn find_wifi_ipv4_gateway(wlan_guid: &GUID) -> Option<String> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW {
        buf.resize(buf_len as usize, 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
    }
    if rc != ERROR_SUCCESS {
        return None;
    }

    let target_guid = format_guid_braced(wlan_guid);
    let mut fallback_wifi_gw: Option<String> = None;

    unsafe {
        let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !curr.is_null() {
            let adapter = &*curr;
            if adapter.OperStatus == IfOperStatusUp {
                let gw = extract_first_ipv4_gateway(adapter);
                if let Some(ref gw_ip) = gw {
                    let matches_guid = if !adapter.AdapterName.is_null() {
                        let cstr = std::ffi::CStr::from_ptr(adapter.AdapterName as *const i8);
                        cstr.to_string_lossy().eq_ignore_ascii_case(&target_guid)
                    } else {
                        false
                    };
                    if matches_guid {
                        return Some(gw_ip.clone());
                    }
                    if adapter.IfType == IF_TYPE_IEEE80211 && fallback_wifi_gw.is_none() {
                        fallback_wifi_gw = Some(gw_ip.clone());
                    }
                }
            }
            curr = adapter.Next;
        }
    }
    fallback_wifi_gw
}

unsafe fn extract_first_ipv4_gateway(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<String> {
    let mut gw = adapter.FirstGatewayAddress;
    while !gw.is_null() {
        let sa = (*gw).Address.lpSockaddr;
        if !sa.is_null() && (*sa).sa_family == AF_INET {
            let sin = &*(sa as *const SOCKADDR_IN);
            let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            if octets != [0, 0, 0, 0] {
                return Some(format!(
                    "{}.{}.{}.{}",
                    octets[0], octets[1], octets[2], octets[3]
                ));
            }
        }
        gw = (*gw).Next;
    }
    None
}

unsafe extern "system" fn wlan_notify_callback(
    data: *mut L2_NOTIFICATION_DATA,
    context: *mut c_void,
) {
    if data.is_null() || context.is_null() {
        return;
    }
    let notif = &*data;
    let relevant = match notif.NotificationSource {
        s if s == WLAN_NOTIFICATION_SOURCE_ACM => matches!(
            notif.NotificationCode as i32,
            c if c == wlan_notification_acm_connection_complete
                || c == wlan_notification_acm_disconnected
                || c == wlan_notification_acm_interface_arrival
                || c == wlan_notification_acm_interface_removal
        ),
        s if s == WLAN_NOTIFICATION_SOURCE_MSM => matches!(
            notif.NotificationCode as i32,
            c if c == wlan_notification_msm_connected
                || c == wlan_notification_msm_roaming_end
                || c == wlan_notification_msm_disconnected
        ),
        _ => false,
    };

    if relevant {
        let signal = &*(context as *const (Mutex<WakeReason>, Condvar));
        if let Ok(mut guard) = signal.0.lock() {
            if *guard != WakeReason::Shutdown && *guard != WakeReason::ManualCheck {
                *guard = WakeReason::NetworkEvent;
            }
            signal.1.notify_one();
        }
    }
}

unsafe extern "system" fn ip_interface_callback(
    caller_context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    let signal = &*(caller_context as *const (Mutex<WakeReason>, Condvar));
    if let Ok(mut guard) = signal.0.lock() {
        if *guard != WakeReason::Shutdown && *guard != WakeReason::ManualCheck {
            *guard = WakeReason::NetworkEvent;
        }
        signal.1.notify_one();
    }
}

pub fn spawn_network_worker(app: Arc<SharedApp>) -> JoinHandle<()> {
    thread::spawn(move || {
        // Register native WLAN & IPv4 interface change notifications
        let signal_clone = app.wake_signal.clone();
        let raw_ctx = Arc::into_raw(signal_clone);

        let mut wlan_handle: HANDLE = ptr::null_mut();
        let mut neg_ver: u32 = 0;
        let wlan_ok = unsafe {
            WlanOpenHandle(2, ptr::null(), &mut neg_ver, &mut wlan_handle) == ERROR_SUCCESS
                && !wlan_handle.is_null()
        };
        if wlan_ok {
            let mut prev_source: u32 = 0;
            unsafe {
                WlanRegisterNotification(
                    wlan_handle,
                    WLAN_NOTIFICATION_SOURCE_ACM | WLAN_NOTIFICATION_SOURCE_MSM,
                    1,
                    Some(wlan_notify_callback),
                    raw_ctx as *const c_void,
                    ptr::null(),
                    &mut prev_source,
                );
            }
        }

        let mut ip_notify_handle: HANDLE = ptr::null_mut();
        let ip_ok = unsafe {
            NotifyIpInterfaceChange(
                AF_INET,
                Some(ip_interface_callback),
                raw_ctx as *const c_void,
                0,
                &mut ip_notify_handle,
            ) == ERROR_SUCCESS
                && !ip_notify_handle.is_null()
        };

        let mut tracker = SessionTracker::default();
        let mut next_reason = WakeReason::NetworkEvent;
        let mut burst_index: Option<usize> = None;

        loop {
            match next_reason {
                WakeReason::Shutdown => break,
                WakeReason::ConfigUpdated => {
                    tracker.clear_halts();
                    burst_index = None;
                }
                WakeReason::ManualCheck => {
                    tracker.clear_halts();
                    burst_index = None;
                }
                WakeReason::NetworkEvent => {
                    // Brief debounce so Windows finishes DHCP/routing after association
                    if wait_interruptible(
                        &app.wake_signal,
                        Duration::from_millis(POST_EVENT_DELAYS_MS[0]),
                    ) == Some(WakeReason::Shutdown)
                    {
                        break;
                    }
                    burst_index = Some(1);
                }
                WakeReason::Idle => {}
            }

            let manual = next_reason == WakeReason::ManualCheck;
            let eval = evaluate_once(&app, &mut tracker, manual);

            let wait_duration: Option<Duration> = match eval {
                EvalOutcome::SleepIndefinitely => {
                    burst_index = None;
                    None
                }
                EvalOutcome::Keepalive => {
                    burst_index = None;
                    Some(KEEPALIVE_INTERVAL)
                }
                EvalOutcome::RetrySoon => {
                    if let Some(idx) = burst_index {
                        if idx < POST_EVENT_DELAYS_MS.len() {
                            let ms = POST_EVENT_DELAYS_MS[idx];
                            burst_index = Some(idx + 1);
                            Some(Duration::from_millis(ms))
                        } else {
                            burst_index = None;
                            Some(KEEPALIVE_INTERVAL)
                        }
                    } else {
                        Some(KEEPALIVE_INTERVAL)
                    }
                }
            };

            next_reason = wait_for_next_cycle(&app.wake_signal, wait_duration);
        }

        // Unregister callbacks before reclaiming raw_ctx Arc
        if wlan_ok {
            let mut prev_source: u32 = 0;
            unsafe {
                WlanRegisterNotification(
                    wlan_handle,
                    WLAN_NOTIFICATION_SOURCE_NONE,
                    1,
                    None,
                    ptr::null(),
                    ptr::null(),
                    &mut prev_source,
                );
                WlanCloseHandle(wlan_handle, ptr::null());
            }
        }
        if ip_ok {
            unsafe {
                CancelMibChangeNotify2(ip_notify_handle);
            }
        }
        unsafe {
            drop(Arc::from_raw(raw_ctx));
        }
    })
}

fn wait_interruptible(
    signal: &Arc<(Mutex<WakeReason>, Condvar)>,
    duration: Duration,
) -> Option<WakeReason> {
    let (lock, cvar) = &**signal;
    let Ok(mut guard) = lock.lock() else {
        return None;
    };
    if *guard == WakeReason::Shutdown {
        return Some(WakeReason::Shutdown);
    }
    *guard = WakeReason::Idle;
    let (mut g, _) = cvar.wait_timeout(guard, duration).ok()?;
    let r = *g;
    if r == WakeReason::Shutdown {
        return Some(WakeReason::Shutdown);
    }
    if r != WakeReason::Idle {
        *g = WakeReason::Idle;
        return Some(r);
    }
    None
}

fn wait_for_next_cycle(
    signal: &Arc<(Mutex<WakeReason>, Condvar)>,
    timeout: Option<Duration>,
) -> WakeReason {
    let (lock, cvar) = &**signal;
    let Ok(mut guard) = lock.lock() else {
        return WakeReason::Shutdown;
    };
    if *guard != WakeReason::Idle {
        let r = *guard;
        if r != WakeReason::Shutdown {
            *guard = WakeReason::Idle;
        }
        return r;
    }

    match timeout {
        None => {
            // Outside matching SSID or paused: 0% CPU indefinite sleep
            loop {
                let Ok(g) = cvar.wait(guard) else {
                    return WakeReason::Shutdown;
                };
                guard = g;
                if *guard != WakeReason::Idle {
                    let r = *guard;
                    if r != WakeReason::Shutdown {
                        *guard = WakeReason::Idle;
                    }
                    return r;
                }
            }
        }
        Some(dur) => {
            let Ok((mut g, _)) = cvar.wait_timeout(guard, dur) else {
                return WakeReason::Shutdown;
            };
            let r = *g;
            if r != WakeReason::Shutdown {
                *g = WakeReason::Idle;
            }
            r
        }
    }
}

enum EvalOutcome {
    SleepIndefinitely,
    Keepalive,
    RetrySoon,
}

fn evaluate_once(app: &Arc<SharedApp>, tracker: &mut SessionTracker, manual: bool) -> EvalOutcome {
    let cfg = app.config.lock().map(|c| c.clone()).unwrap_or_default();
    let creds = app.creds.lock().map(|c| c.clone()).unwrap_or_default();

    let Some(wifi) = current_wifi_info() else {
        app.update_snapshot(UiSnapshot {
            visual: TrayVisual::Gray,
            status_line: "○ Chưa kết nối Wi-Fi".to_string(),
            tooltip: "AutoLogNet - Chưa kết nối Wi-Fi".to_string(),
        });
        return EvalOutcome::SleepIndefinitely;
    };

    let ssid = wifi.ssid;
    let ssid_matched = matches_ssid(&ssid, &cfg.ssid_keywords);

    if !manual && !ssid_matched {
        app.update_snapshot(UiSnapshot {
            visual: TrayVisual::Gray,
            status_line: format!("○ Ngoài mạng trường ({ssid})"),
            tooltip: format!("AutoLogNet - Đang ngủ ({ssid})"),
        });
        return EvalOutcome::SleepIndefinitely;
    }

    if !manual && !cfg.auto_login {
        app.update_snapshot(UiSnapshot {
            visual: TrayVisual::Gray,
            status_line: format!("○ {ssid} (Tạm tắt tự động)"),
            tooltip: format!("AutoLogNet - Tạm tắt ({ssid})"),
        });
        return EvalOutcome::SleepIndefinitely;
    }

    // Fast path: check Windows NCSI connecttest.txt
    match probe_connectivity() {
        ProbeResult::Online => {
            tracker.record_authorized(&ssid);
            app.update_snapshot(UiSnapshot {
                visual: TrayVisual::Green,
                status_line: format!("● {ssid} (Đã kết nối)"),
                tooltip: format!("AutoLogNet - {ssid} đã kết nối"),
            });
            if manual && !ssid_matched {
                return EvalOutcome::SleepIndefinitely;
            }
            EvalOutcome::Keepalive
        }
        ProbeResult::CaptivePortal(origin) => handle_portal_origin(
            app,
            tracker,
            &cfg,
            &creds,
            &ssid,
            origin,
            None,
            manual,
            ssid_matched,
        ),
        ProbeResult::Unreachable => {
            let cached_origin = cfg
                .get_cached_portal(&ssid)
                .and_then(PortalOrigin::from_url);
            if let Some((origin, status)) =
                discover_portal_fallback(cached_origin.as_ref(), wifi.gateway_ipv4.as_deref())
            {
                return handle_portal_origin(
                    app,
                    tracker,
                    &cfg,
                    &creds,
                    &ssid,
                    origin,
                    Some(status),
                    manual,
                    ssid_matched,
                );
            }

            app.update_snapshot(UiSnapshot {
                visual: TrayVisual::Amber,
                status_line: format!("● {ssid} (Chờ kết nối portal...)"),
                tooltip: format!("AutoLogNet - Đang dò cổng mạng {ssid}"),
            });
            if manual && !ssid_matched {
                EvalOutcome::SleepIndefinitely
            } else {
                EvalOutcome::RetrySoon
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_portal_origin(
    app: &Arc<SharedApp>,
    tracker: &mut SessionTracker,
    cfg: &AppConfig,
    creds: &Credentials,
    ssid: &str,
    origin: PortalOrigin,
    pre_status: Option<PortalStatus>,
    manual: bool,
    ssid_matched: bool,
) -> EvalOutcome {
    let status = match pre_status {
        Some(s) => s,
        None => match check_portal_status(&origin, 2500) {
            Ok(s) => s,
            Err(_) => {
                app.update_snapshot(UiSnapshot {
                    visual: TrayVisual::Amber,
                    status_line: format!("● {ssid} (Portal tạm không phản hồi)"),
                    tooltip: format!("AutoLogNet - Không kết nối được portal {ssid}"),
                });
                return if manual && !ssid_matched {
                    EvalOutcome::SleepIndefinitely
                } else {
                    EvalOutcome::RetrySoon
                };
            }
        },
    };

    match status {
        PortalStatus::Authorized { user_name } => {
            cache_portal_origin(app, ssid, &origin);
            tracker.record_authorized(ssid);
            let label = match user_name {
                Some(u) => format!("● {ssid} (Đã kết nối: {u})"),
                None => format!("● {ssid} (Đã kết nối)"),
            };
            app.update_snapshot(UiSnapshot {
                visual: TrayVisual::Green,
                status_line: label,
                tooltip: format!("AutoLogNet - {ssid} đã kết nối"),
            });
            if manual && !ssid_matched {
                EvalOutcome::SleepIndefinitely
            } else {
                EvalOutcome::Keepalive
            }
        }
        PortalStatus::Unauthorized { auth_type } => {
            let decision = tracker.decide_action(Some(ssid), cfg, creds, auth_type, manual);
            match decision {
                LoginDecision::NeedTermsConsent => {
                    app.update_snapshot(UiSnapshot {
                        visual: TrayVisual::Amber,
                        status_line: format!("⚠ {ssid} (Chưa đồng ý điều khoản)"),
                        tooltip: "AutoLogNet - Mở Cài đặt để đồng ý điều khoản".to_string(),
                    });
                    EvalOutcome::Keepalive
                }
                LoginDecision::HaltedMissingCreds => {
                    app.update_snapshot(UiSnapshot {
                        visual: TrayVisual::Amber,
                        status_line: format!("⚠ {ssid} (Cần nhập tài khoản)"),
                        tooltip: format!("AutoLogNet - Chưa có tài khoản cho {ssid}"),
                    });
                    if manual || tracker.record_missing_creds_notified(ssid) {
                        app.queue_balloon(
                            "AutoLogNet - Cần cấu hình tài khoản",
                            format!("Mạng {ssid} yêu cầu tài khoản. Bấm đúp biểu tượng để nhập ID & mật khẩu."),
                            true,
                        );
                    }
                    EvalOutcome::Keepalive
                }
                LoginDecision::HaltedAuthFailed => {
                    app.update_snapshot(UiSnapshot {
                        visual: TrayVisual::Amber,
                        status_line: format!("⚠ {ssid} (Sai mật khẩu — đã tạm dừng)"),
                        tooltip: format!("AutoLogNet - Sai tài khoản/mật khẩu ({ssid})"),
                    });
                    EvalOutcome::Keepalive
                }
                LoginDecision::SkipInactive(msg) | LoginDecision::SkipDisabled(msg) => {
                    app.update_snapshot(UiSnapshot {
                        visual: TrayVisual::Gray,
                        status_line: format!("○ {msg}"),
                        tooltip: format!("AutoLogNet - {msg}"),
                    });
                    EvalOutcome::SleepIndefinitely
                }
                LoginDecision::ProceedAnonymous => {
                    app.update_snapshot(UiSnapshot {
                        visual: TrayVisual::Amber,
                        status_line: format!("● {ssid} (Đang kết nối...)"),
                        tooltip: format!("AutoLogNet - Đang đăng nhập {ssid}"),
                    });
                    perform_logon(
                        app,
                        tracker,
                        creds,
                        ssid,
                        &origin,
                        AuthType::Anonymous,
                        "",
                        "",
                        manual,
                        ssid_matched,
                    )
                }
                LoginDecision::ProceedPassword { user, pass } => {
                    app.update_snapshot(UiSnapshot {
                        visual: TrayVisual::Amber,
                        status_line: format!("● {ssid} (Đang đăng nhập...)"),
                        tooltip: format!("AutoLogNet - Đang đăng nhập {ssid}"),
                    });
                    perform_logon(
                        app,
                        tracker,
                        creds,
                        ssid,
                        &origin,
                        AuthType::Password,
                        &user,
                        &pass,
                        manual,
                        ssid_matched,
                    )
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn perform_logon(
    app: &Arc<SharedApp>,
    tracker: &mut SessionTracker,
    creds: &Credentials,
    ssid: &str,
    origin: &PortalOrigin,
    auth_type: AuthType,
    user: &str,
    pass: &str,
    manual: bool,
    ssid_matched: bool,
) -> EvalOutcome {
    match submit_portal_logon(origin, user, pass) {
        Ok(PortalStatus::Authorized { user_name }) => {
            cache_portal_origin(app, ssid, origin);
            tracker.record_authorized(ssid);
            let label = match user_name {
                Some(ref u) => format!("● {ssid} (Đã kết nối: {u})"),
                None if !user.is_empty() => format!("● {ssid} (Đã kết nối: {user})"),
                None => format!("● {ssid} (Đã kết nối)"),
            };
            app.update_snapshot(UiSnapshot {
                visual: TrayVisual::Green,
                status_line: label,
                tooltip: format!("AutoLogNet - {ssid} đã kết nối"),
            });
            app.queue_balloon(
                "AutoLogNet",
                format!("Đã tự động đăng nhập Wi-Fi {ssid}."),
                false,
            );
            if manual && !ssid_matched {
                EvalOutcome::SleepIndefinitely
            } else {
                EvalOutcome::Keepalive
            }
        }
        Ok(PortalStatus::Unauthorized { .. }) => {
            if auth_type == AuthType::Password {
                let fp = credentials_fingerprint(creds);
                let first_halt = tracker.record_password_failure(ssid, fp);
                app.update_snapshot(UiSnapshot {
                    visual: TrayVisual::Amber,
                    status_line: format!("⚠ {ssid} (Sai mật khẩu — đã tạm dừng)"),
                    tooltip: format!("AutoLogNet - Sai tài khoản/mật khẩu ({ssid})"),
                });
                if first_halt || manual {
                    app.queue_balloon(
                        "AutoLogNet - Sai tài khoản/mật khẩu",
                        format!("Đăng nhập mạng {ssid} thất bại. Đã tạm dừng tự thử lại để tránh khóa tài khoản."),
                        true,
                    );
                }
            } else {
                app.update_snapshot(UiSnapshot {
                    visual: TrayVisual::Amber,
                    status_line: format!("⚠ {ssid} (Xác thực thất bại)"),
                    tooltip: format!("AutoLogNet - Chưa thể xác thực {ssid}"),
                });
            }
            if manual && !ssid_matched {
                EvalOutcome::SleepIndefinitely
            } else {
                EvalOutcome::Keepalive
            }
        }
        Err(_) => {
            app.update_snapshot(UiSnapshot {
                visual: TrayVisual::Amber,
                status_line: format!("● {ssid} (Lỗi kết nối máy chủ xác thực)"),
                tooltip: format!("AutoLogNet - Lỗi kết nối portal {ssid}"),
            });
            if manual && !ssid_matched {
                EvalOutcome::SleepIndefinitely
            } else {
                EvalOutcome::RetrySoon
            }
        }
    }
}

fn cache_portal_origin(app: &Arc<SharedApp>, ssid: &str, origin: &PortalOrigin) {
    let persisted = app.config_persisted.lock().map(|p| *p).unwrap_or(false);
    if let Ok(mut cfg) = app.config.lock() {
        let changed = cfg.set_cached_portal(ssid, &origin.base_url());
        if changed && (persisted || cfg.terms_accepted) {
            let _ = cfg.save_to_appdata();
        }
    }
}
