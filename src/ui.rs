use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr;
use std::sync::{Arc, Once};

use windows_sys::Win32::Foundation::{
    COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, CreateFontIndirectW, DeleteObject, GetDC, GetDeviceCaps,
    GetSysColorBrush, ReleaseDC, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, COLOR_BTNFACE,
    DIB_RGB_COLORS, HFONT, LOGPIXELSX,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO,
    NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetWindowLongPtrW,
    GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW, IsWindowVisible, LoadCursorW,
    MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW,
    SendMessageW, SetForegroundWindow, SetMenuDefaultItem, SetWindowLongPtrW, SetWindowTextW,
    ShowWindow, SystemParametersInfoW, TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK,
    BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, ES_AUTOHSCROLL, ES_PASSWORD, GWLP_USERDATA,
    HICON, ICONINFO, IDCANCEL, IDC_ARROW, IDOK, MB_ICONWARNING, MB_OK, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, NONCLIENTMETRICSW, SPI_GETNONCLIENTMETRICS,
    SPI_GETWORKAREA, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP, WM_SETFONT, WNDCLASSEXW,
    WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

static COMMON_CONTROLS_INIT: Once = Once::new();

/// Asks Windows to trim cold initialization and closed-dialog pages from the process working set.
pub fn trim_working_set() {
    unsafe {
        SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

use crate::config::{
    is_autorun_enabled, load_credentials, save_credentials, set_autorun_enabled, to_wide_null,
    AppConfig, Credentials,
};
use crate::net_watch::{current_wifi_info, SharedApp, WakeReason, WM_APP_STATE_UPDATED};
use crate::state::TrayVisual;

pub const TRAY_HOST_CLASS: &str = "AutoLogNetTrayHostClass";
const SETTINGS_WINDOW_CLASS: &str = "AutoLogNetSettingsClass";

pub const WM_APP_TRAY_CALLBACK: u32 = WM_APP + 1;
pub const WM_APP_SHOW_SETTINGS: u32 = WM_APP + 3;
pub const WM_APP_QUIT: u32 = WM_APP + 4;

const TRAY_ICON_ID: u32 = 1;

const IDM_STATUS_HEADER: usize = 1000;
const IDM_CHECK_NOW: usize = 1001;
const IDM_TOGGLE_AUTO: usize = 1002;
const IDM_TOGGLE_AUTORUN: usize = 1003;
const IDM_SETTINGS: usize = 1004;
const IDM_EXIT: usize = 1005;
const IDM_OPEN_PORTAL: usize = 1006;

const IDC_EDIT_USER: isize = 2001;
const IDC_EDIT_PASS: isize = 2002;
const IDC_EDIT_SSID: isize = 2003;
const IDC_CHK_TERMS: isize = 2004;
const IDC_CHK_NOTIFY: isize = 2005;
const IDC_CHK_AUTORUN: isize = 2006;
const IDC_BTN_SAVE: isize = IDOK as isize;
const IDC_BTN_CLOSE: isize = IDCANCEL as isize;

const BST_CHECKED: usize = 1;
const BST_UNCHECKED: usize = 0;

struct TrayIcons {
    green: HICON,
    amber: HICON,
    gray: HICON,
}

impl TrayIcons {
    fn create() -> Self {
        Self {
            green: create_badge_icon(0x22, 0xC5, 0x5E),
            amber: create_badge_icon(0xF5, 0x9E, 0x0B),
            gray: create_badge_icon(0x6B, 0x72, 0x80),
        }
    }

    fn for_visual(&self, v: TrayVisual) -> HICON {
        match v {
            TrayVisual::Green => self.green,
            TrayVisual::Amber => self.amber,
            TrayVisual::Gray => self.gray,
        }
    }

    fn destroy(&self) {
        unsafe {
            if !self.green.is_null() {
                DestroyIcon(self.green);
            }
            if !self.amber.is_null() {
                DestroyIcon(self.amber);
            }
            if !self.gray.is_null() {
                DestroyIcon(self.gray);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct SettingsControls {
    hwnd: HWND,
    edit_user: HWND,
    edit_pass: HWND,
    edit_ssid: HWND,
    chk_terms: HWND,
    chk_notify: HWND,
    chk_autorun: HWND,
    font: HFONT,
}

struct UiContext {
    app: Arc<SharedApp>,
    hinstance: HINSTANCE,
    host_hwnd: HWND,
    settings: RefCell<Option<SettingsControls>>,
    icons: TrayIcons,
    msg_taskbar_created: u32,
}

pub fn run_ui_loop(app: Arc<SharedApp>, open_settings_on_start: bool) {
    unsafe {
        let hinstance = GetModuleHandleW(ptr::null());
        let taskbar_msg = RegisterWindowMessageW(to_wide_null("TaskbarCreated").as_ptr());

        register_window_class(hinstance, TRAY_HOST_CLASS, Some(tray_wnd_proc), false);
        register_window_class(
            hinstance,
            SETTINGS_WINDOW_CLASS,
            Some(settings_wnd_proc),
            true,
        );

        let host_class_w = to_wide_null(TRAY_HOST_CLASS);
        let host_title_w = to_wide_null("AutoLogNet");
        let host_hwnd = CreateWindowExW(
            0,
            host_class_w.as_ptr(),
            host_title_w.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        );
        if host_hwnd.is_null() {
            return;
        }

        let icons = TrayIcons::create();
        let ctx = Box::new(UiContext {
            app: app.clone(),
            hinstance,
            host_hwnd,
            settings: RefCell::new(None),
            icons,
            msg_taskbar_created: taskbar_msg,
        });
        let ctx_ptr = Box::into_raw(ctx);

        SetWindowLongPtrW(host_hwnd, GWLP_USERDATA, ctx_ptr as isize);

        app.set_notify_hwnd(host_hwnd);
        add_or_update_tray_icon(&*ctx_ptr, true);

        if open_settings_on_start {
            show_settings_dialog(&*ctx_ptr, ctx_ptr);
        } else {
            trim_working_set();
        }

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            let settings_hwnd = (*ctx_ptr)
                .settings
                .borrow()
                .map(|s| s.hwnd)
                .unwrap_or(ptr::null_mut());
            if !settings_hwnd.is_null()
                && IsWindowVisible(settings_hwnd) != 0
                && IsDialogMessageW(settings_hwnd, &msg) != 0
            {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // Cleanup
        remove_tray_icon(host_hwnd);
        app.set_notify_hwnd(ptr::null_mut());
        close_settings_dialog(&*ctx_ptr);
        (*ctx_ptr).icons.destroy();
        drop(Box::from_raw(ctx_ptr));
    }
}

unsafe fn register_window_class(
    hinstance: HINSTANCE,
    class_name: &str,
    wnd_proc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
    with_dialog_bg: bool,
) {
    let class_w = to_wide_null(class_name);
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfnWndProc: wnd_proc,
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: ptr::null_mut(),
        hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
        hbrBackground: if with_dialog_bg {
            GetSysColorBrush(COLOR_BTNFACE)
        } else {
            ptr::null_mut()
        },
        lpszMenuName: ptr::null(),
        lpszClassName: class_w.as_ptr(),
        hIconSm: ptr::null_mut(),
    };
    RegisterClassExW(&wc);
}

unsafe fn create_ui_font(dpi: i32) -> HFONT {
    let mut ncm: NONCLIENTMETRICSW = zeroed();
    ncm.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(
        SPI_GETNONCLIENTMETRICS,
        ncm.cbSize,
        &mut ncm as *mut _ as *mut c_void,
        0,
    ) != 0
    {
        return CreateFontIndirectW(&ncm.lfMessageFont);
    }
    let _ = dpi;
    ptr::null_mut()
}

unsafe fn create_settings_window(
    hinstance: HINSTANCE,
    owner: HWND,
    app_icon: HICON,
) -> SettingsControls {
    let hdc = GetDC(ptr::null_mut());
    let dpi = if !hdc.is_null() {
        let d = GetDeviceCaps(hdc, LOGPIXELSX as i32);
        ReleaseDC(ptr::null_mut(), hdc);
        if d > 0 {
            d
        } else {
            96
        }
    } else {
        96
    };
    let s = |px: i32| (px * dpi + 48) / 96;

    let win_w = s(446);
    let win_h = s(344);

    let mut work: RECT = zeroed();
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work as *mut _ as *mut c_void, 0);
    let pos_x = work.left + ((work.right - work.left) - win_w) / 2;
    let pos_y = work.top + ((work.bottom - work.top) - win_h) / 2;

    let class_w = to_wide_null(SETTINGS_WINDOW_CLASS);
    let title_w = to_wide_null("AutoLogNet v1.0.1 - Cấu hình Wi-Fi HCMUS");

    let hwnd = CreateWindowExW(
        0,
        class_w.as_ptr(),
        title_w.as_ptr(),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        pos_x,
        pos_y,
        win_w,
        win_h,
        owner,
        ptr::null_mut(),
        hinstance,
        ptr::null(),
    );

    if !app_icon.is_null() && !hwnd.is_null() {
        const WM_SETICON: u32 = 0x0080;
        SendMessageW(hwnd, WM_SETICON, 0, app_icon as isize);
        SendMessageW(hwnd, WM_SETICON, 1, app_icon as isize);
    }

    let font = create_ui_font(dpi);
    let static_cls = to_wide_null("STATIC");
    let edit_cls = to_wide_null("EDIT");
    let button_cls = to_wide_null("BUTTON");

    let apply_font = |ctrl: HWND| {
        if !font.is_null() && !ctrl.is_null() {
            SendMessageW(ctrl, WM_SETFONT, font as usize, 1);
        }
    };

    let make_label = |text: &str, x: i32, y: i32, w: i32, h: i32| {
        let txt = to_wide_null(text);
        let c = CreateWindowExW(
            0,
            static_cls.as_ptr(),
            txt.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            s(x),
            s(y),
            s(w),
            s(h),
            hwnd,
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        );
        apply_font(c);
    };

    make_label(
        "Tài khoản mạng cần mật khẩu (HCMUS-TEACHER...):",
        16,
        12,
        405,
        18,
    );
    make_label(
        "Sinh viên chỉ dùng HCMUS-STUDENT / PUBLIC cứ để trống 2 ô này.",
        16,
        30,
        405,
        18,
    );

    make_label("Tên đăng nhập:", 16, 58, 105, 22);
    let edit_user = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        edit_cls.as_ptr(),
        ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        s(126),
        s(55),
        s(288),
        s(24),
        hwnd,
        IDC_EDIT_USER as _,
        hinstance,
        ptr::null(),
    );
    apply_font(edit_user);

    make_label("Mật khẩu:", 16, 90, 105, 22);
    let edit_pass = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        edit_cls.as_ptr(),
        ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32 | ES_PASSWORD as u32,
        s(126),
        s(87),
        s(288),
        s(24),
        hwnd,
        IDC_EDIT_PASS as _,
        hinstance,
        ptr::null(),
    );
    apply_font(edit_pass);

    make_label(
        "Tự kích hoạt khi tên Wi-Fi chứa (cách nhau dấu phẩy):",
        16,
        124,
        405,
        18,
    );
    make_label("Từ khóa SSID:", 16, 150, 105, 22);
    let edit_ssid = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        edit_cls.as_ptr(),
        ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        s(126),
        s(147),
        s(288),
        s(24),
        hwnd,
        IDC_EDIT_SSID as _,
        hinstance,
        ptr::null(),
    );
    apply_font(edit_ssid);

    let chk_terms = CreateWindowExW(
        0,
        button_cls.as_ptr(),
        to_wide_null("Tôi đồng ý Điều khoản sử dụng Wi-Fi ĐH KHTN").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        s(16),
        s(184),
        s(405),
        s(22),
        hwnd,
        IDC_CHK_TERMS as _,
        hinstance,
        ptr::null(),
    );
    apply_font(chk_terms);

    let chk_notify = CreateWindowExW(
        0,
        button_cls.as_ptr(),
        to_wide_null("Hiện thông báo nhỏ khi tự động đăng nhập lại").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        s(16),
        s(210),
        s(405),
        s(22),
        hwnd,
        IDC_CHK_NOTIFY as _,
        hinstance,
        ptr::null(),
    );
    apply_font(chk_notify);

    let chk_autorun = CreateWindowExW(
        0,
        button_cls.as_ptr(),
        to_wide_null("Khởi động cùng Windows").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        s(16),
        s(236),
        s(405),
        s(22),
        hwnd,
        IDC_CHK_AUTORUN as _,
        hinstance,
        ptr::null(),
    );
    apply_font(chk_autorun);

    let btn_save = CreateWindowExW(
        0,
        button_cls.as_ptr(),
        to_wide_null("Lưu & Thử ngay").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        s(194),
        s(270),
        s(126),
        s(28),
        hwnd,
        IDC_BTN_SAVE as _,
        hinstance,
        ptr::null(),
    );
    apply_font(btn_save);

    let btn_close = CreateWindowExW(
        0,
        button_cls.as_ptr(),
        to_wide_null("Đóng").as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        s(330),
        s(270),
        s(84),
        s(28),
        hwnd,
        IDC_BTN_CLOSE as _,
        hinstance,
        ptr::null(),
    );
    apply_font(btn_close);

    SettingsControls {
        hwnd,
        edit_user,
        edit_pass,
        edit_ssid,
        chk_terms,
        chk_notify,
        chk_autorun,
        font,
    }
}

unsafe fn ensure_settings_window(
    ctx: &UiContext,
    ctx_ptr: *mut UiContext,
) -> Option<SettingsControls> {
    if let Some(existing) = *ctx.settings.borrow() {
        return Some(existing);
    }
    COMMON_CONTROLS_INIT.call_once(|| {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    });
    let created = create_settings_window(ctx.hinstance, ctx.host_hwnd, ctx.icons.green);
    if created.hwnd.is_null() {
        if !created.font.is_null() {
            DeleteObject(created.font);
        }
        return None;
    }
    SetWindowLongPtrW(created.hwnd, GWLP_USERDATA, ctx_ptr as isize);
    *ctx.settings.borrow_mut() = Some(created);
    Some(created)
}

unsafe fn close_settings_dialog(ctx: &UiContext) {
    let taken = ctx.settings.borrow_mut().take();
    if let Some(s) = taken {
        if !s.hwnd.is_null() {
            DestroyWindow(s.hwnd);
        }
        if !s.font.is_null() {
            DeleteObject(s.font);
        }
        trim_working_set();
    }
}

unsafe fn show_settings_dialog(ctx: &UiContext, ctx_ptr: *mut UiContext) {
    let Some(s) = ensure_settings_window(ctx, ctx_ptr) else {
        return;
    };

    let cfg = ctx.app.config.lock().map(|c| c.clone()).unwrap_or_default();
    let creds = load_credentials();
    let autorun = is_autorun_enabled();

    SetWindowTextW(s.edit_user, to_wide_null(&creds.username).as_ptr());
    SetWindowTextW(s.edit_pass, to_wide_null(&creds.password).as_ptr());
    SetWindowTextW(
        s.edit_ssid,
        to_wide_null(&cfg.ssid_keywords_string()).as_ptr(),
    );

    // On first-time launch, pre-check terms for convenient 1-click consent
    let persisted = ctx.app.config_persisted.lock().map(|p| *p).unwrap_or(false);
    let terms_checked = if !persisted && !cfg.terms_accepted {
        true
    } else {
        cfg.terms_accepted
    };
    SendMessageW(
        s.chk_terms,
        BM_SETCHECK,
        if terms_checked {
            BST_CHECKED
        } else {
            BST_UNCHECKED
        },
        0,
    );
    SendMessageW(
        s.chk_notify,
        BM_SETCHECK,
        if cfg.show_notifications {
            BST_CHECKED
        } else {
            BST_UNCHECKED
        },
        0,
    );
    SendMessageW(
        s.chk_autorun,
        BM_SETCHECK,
        if autorun { BST_CHECKED } else { BST_UNCHECKED },
        0,
    );

    ShowWindow(s.hwnd, SW_SHOW);
    SetForegroundWindow(s.hwnd);
}

unsafe fn read_window_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    String::from_utf16_lossy(&buf[..(copied as usize).min(buf.len())])
}

unsafe fn save_settings_from_dialog(ctx: &UiContext) {
    let Some(s) = *ctx.settings.borrow() else {
        return;
    };
    let terms_checked = SendMessageW(s.chk_terms, BM_GETCHECK, 0, 0) as usize == BST_CHECKED;
    if !terms_checked {
        MessageBoxW(
            s.hwnd,
            to_wide_null(
                "Bạn cần tích chọn đồng ý Điều khoản sử dụng Wi-Fi ĐH KHTN để công cụ có thể tự động đăng nhập.",
            )
            .as_ptr(),
            to_wide_null("AutoLogNet").as_ptr(),
            MB_OK | MB_ICONWARNING,
        );
        return;
    }

    let username = read_window_text(s.edit_user).trim().to_string();
    let password = read_window_text(s.edit_pass);
    let ssid_raw = read_window_text(s.edit_ssid);
    let show_notifications = SendMessageW(s.chk_notify, BM_GETCHECK, 0, 0) as usize == BST_CHECKED;
    let autorun = SendMessageW(s.chk_autorun, BM_GETCHECK, 0, 0) as usize == BST_CHECKED;

    let mut keywords = AppConfig::parse_ssid_keywords(&ssid_raw);
    if keywords.is_empty() {
        keywords.push("HCMUS".to_string());
    }

    let creds = Credentials { username, password };
    if let Err(err) = save_credentials(&creds) {
        MessageBoxW(
            s.hwnd,
            to_wide_null(&err).as_ptr(),
            to_wide_null("AutoLogNet - Lỗi lưu mật khẩu").as_ptr(),
            MB_OK | MB_ICONWARNING,
        );
        return;
    }

    let _ = set_autorun_enabled(autorun);

    if let Ok(mut cfg) = ctx.app.config.lock() {
        cfg.ssid_keywords = keywords;
        cfg.terms_accepted = true;
        cfg.show_notifications = show_notifications;
        if let Err(err) = cfg.save_to_appdata() {
            MessageBoxW(
                s.hwnd,
                to_wide_null(&err).as_ptr(),
                to_wide_null("AutoLogNet - Lỗi lưu cấu hình").as_ptr(),
                MB_OK | MB_ICONWARNING,
            );
            return;
        }
    }
    if let Ok(mut persisted) = ctx.app.config_persisted.lock() {
        *persisted = true;
    }
    if let Ok(mut stored_creds) = ctx.app.creds.lock() {
        *stored_creds = creds;
    }

    close_settings_dialog(ctx);
    ctx.app.trigger_wake(WakeReason::ManualCheck);
}

unsafe fn copy_str_to_utf16_buf(dest: &mut [u16], text: &str) {
    dest.fill(0);
    if dest.is_empty() {
        return;
    }
    let max_chars = dest.len() - 1;
    for (slot, ch) in dest.iter_mut().take(max_chars).zip(text.encode_utf16()) {
        *slot = ch;
    }
}

unsafe fn add_or_update_tray_icon(ctx: &UiContext, is_add: bool) {
    let snap = ctx
        .app
        .ui_snapshot
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();
    let balloon = if !is_add {
        ctx.app
            .pending_balloon
            .lock()
            .ok()
            .and_then(|mut b| b.take())
    } else {
        None
    };

    let mut nid: NOTIFYICONDATAW = zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = ctx.host_hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY_CALLBACK;
    nid.hIcon = ctx.icons.for_visual(snap.visual);
    copy_str_to_utf16_buf(&mut nid.szTip, &snap.tooltip);

    if let Some(b) = balloon {
        nid.uFlags |= NIF_INFO;
        copy_str_to_utf16_buf(&mut nid.szInfoTitle, &b.title);
        copy_str_to_utf16_buf(&mut nid.szInfo, &b.body);
        nid.dwInfoFlags = if b.is_warning {
            NIIF_WARNING
        } else {
            NIIF_INFO
        };
    }

    let msg = if is_add { NIM_ADD } else { NIM_MODIFY };
    Shell_NotifyIconW(msg, &nid);
}

unsafe fn remove_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

unsafe fn show_tray_context_menu(ctx: &UiContext) {
    let hmenu = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }

    let snap = ctx
        .app
        .ui_snapshot
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();
    let auto_login = ctx.app.config.lock().map(|c| c.auto_login).unwrap_or(true);
    let autorun = is_autorun_enabled();

    AppendMenuW(
        hmenu,
        MF_STRING | MF_GRAYED,
        IDM_STATUS_HEADER,
        to_wide_null(&snap.status_line).as_ptr(),
    );
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
    AppendMenuW(
        hmenu,
        MF_STRING,
        IDM_CHECK_NOW,
        to_wide_null("Kiểm tra && Đăng nhập ngay").as_ptr(),
    );
    AppendMenuW(
        hmenu,
        MF_STRING,
        IDM_OPEN_PORTAL,
        to_wide_null("Mở trang Portal trên trình duyệt").as_ptr(),
    );
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
    AppendMenuW(
        hmenu,
        MF_STRING | if auto_login { MF_CHECKED } else { MF_UNCHECKED },
        IDM_TOGGLE_AUTO,
        to_wide_null("Tự động đăng nhập").as_ptr(),
    );
    AppendMenuW(
        hmenu,
        MF_STRING | if autorun { MF_CHECKED } else { MF_UNCHECKED },
        IDM_TOGGLE_AUTORUN,
        to_wide_null("Khởi động cùng Windows").as_ptr(),
    );
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
    AppendMenuW(
        hmenu,
        MF_STRING,
        IDM_SETTINGS,
        to_wide_null("Cài đặt tài khoản && mạng...").as_ptr(),
    );
    AppendMenuW(hmenu, MF_STRING, IDM_EXIT, to_wide_null("Thoát").as_ptr());

    SetMenuDefaultItem(hmenu, IDM_SETTINGS as u32, 0);

    let mut pt: POINT = zeroed();
    GetCursorPos(&mut pt);
    // Win32 requirement so clicking outside properly closes the tray popup menu
    SetForegroundWindow(ctx.host_hwnd);
    TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        ctx.host_hwnd,
        ptr::null(),
    );
    PostMessageW(ctx.host_hwnd, WM_NULL, 0, 0);
    DestroyMenu(hmenu);
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut UiContext;
    if !ctx_ptr.is_null() {
        let ctx = &*ctx_ptr;
        if msg == ctx.msg_taskbar_created && ctx.msg_taskbar_created != 0 {
            add_or_update_tray_icon(ctx, true);
            return 0;
        }
        match msg {
            WM_APP_STATE_UPDATED => {
                add_or_update_tray_icon(ctx, false);
                return 0;
            }
            WM_APP_SHOW_SETTINGS => {
                show_settings_dialog(ctx, ctx_ptr);
                return 0;
            }
            WM_APP_QUIT => {
                ctx.app.trigger_wake(WakeReason::Shutdown);
                PostQuitMessage(0);
                return 0;
            }
            WM_APP_TRAY_CALLBACK => {
                let mouse_msg = (lparam as u32) & 0xFFFF;
                if mouse_msg == WM_RBUTTONUP {
                    show_tray_context_menu(ctx);
                } else if mouse_msg == WM_LBUTTONDBLCLK {
                    show_settings_dialog(ctx, ctx_ptr);
                }
                return 0;
            }
            WM_COMMAND => {
                let cmd = wparam & 0xFFFF;
                match cmd {
                    IDM_CHECK_NOW => {
                        ctx.app.trigger_wake(WakeReason::ManualCheck);
                    }
                    IDM_OPEN_PORTAL => {
                        open_portal_in_browser(ctx);
                    }
                    IDM_TOGGLE_AUTO => {
                        if let Ok(mut cfg) = ctx.app.config.lock() {
                            cfg.auto_login = !cfg.auto_login;
                            let _ = cfg.save_to_appdata();
                        }
                        if let Ok(mut persisted) = ctx.app.config_persisted.lock() {
                            *persisted = true;
                        }
                        ctx.app.trigger_wake(WakeReason::ConfigUpdated);
                    }
                    IDM_TOGGLE_AUTORUN => {
                        let next = !is_autorun_enabled();
                        let _ = set_autorun_enabled(next);
                    }
                    IDM_SETTINGS => {
                        show_settings_dialog(ctx, ctx_ptr);
                    }
                    IDM_EXIT => {
                        ctx.app.trigger_wake(WakeReason::Shutdown);
                        PostQuitMessage(0);
                    }
                    _ => {}
                }
                return 0;
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn open_portal_in_browser(ctx: &UiContext) {
    let url = current_wifi_info()
        .and_then(|wifi| {
            ctx.app.config.lock().ok().and_then(|cfg| {
                cfg.get_cached_portal(&wifi.ssid)
                    .map(|u| format!("{u}/index.html"))
            })
        })
        .unwrap_or_else(|| "http://www.msftconnecttest.com/redirect".to_string());

    let verb = to_wide_null("open");
    let target = to_wide_null(&url);
    ShellExecuteW(
        ptr::null_mut(),
        verb.as_ptr(),
        target.as_ptr(),
        ptr::null(),
        ptr::null(),
        SW_SHOW,
    );
}

unsafe extern "system" fn settings_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut UiContext;
    if !ctx_ptr.is_null() {
        let ctx = &*ctx_ptr;
        match msg {
            WM_COMMAND => {
                let cmd = (wparam & 0xFFFF) as isize;
                if cmd == IDC_BTN_SAVE {
                    save_settings_from_dialog(ctx);
                    return 0;
                } else if cmd == IDC_BTN_CLOSE {
                    close_settings_dialog(ctx);
                    return 0;
                }
            }
            WM_CLOSE => {
                // Destroy settings window to reclaim GDI/UI RAM without terminating tray app
                close_settings_dialog(ctx);
                return 0;
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Renders a crisp 32x32 32-bpp ARGB circular badge with a white Wi-Fi glyph.
fn create_badge_icon(r: u8, g: u8, b: u8) -> HICON {
    const SIZE: i32 = 32;
    let mut bmi: BITMAPINFO = unsafe { zeroed() };
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: SIZE,
        biHeight: -SIZE, // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        biSizeImage: 0,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };

    let mut bits_ptr: *mut c_void = ptr::null_mut();
    let hbm_color = unsafe {
        CreateDIBSection(
            ptr::null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            ptr::null_mut(),
            0,
        )
    };
    if hbm_color.is_null() || bits_ptr.is_null() {
        return ptr::null_mut();
    }

    let pixels =
        unsafe { std::slice::from_raw_parts_mut(bits_ptr as *mut u8, (SIZE * SIZE * 4) as usize) };

    let cx = 15.5_f32;
    let cy = 15.5_f32;
    let radius = 14.2_f32;

    // Wi-Fi arc origin near lower center
    let wx = 15.5_f32;
    let wy = 22.8_f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = x as f32;
            let fy = y as f32;
            let dx = fx - cx;
            let dy = fy - cy;
            let dist = (dx * dx + dy * dy).sqrt();

            // Smooth anti-aliased outer edge
            let alpha_f = (radius + 0.6 - dist).clamp(0.0, 1.0);
            if alpha_f <= 0.0 {
                continue;
            }

            // Subtle dark rim for readability on light taskbars
            let rim = if dist > radius - 1.3 { 0.82 } else { 1.0 };
            let mut pr = (r as f32 * rim).min(255.0);
            let mut pg = (g as f32 * rim).min(255.0);
            let mut pb = (b as f32 * rim).min(255.0);

            // White Wi-Fi dot + 2 upper arcs
            let wdx = fx - wx;
            let wdy = fy - wy;
            let wdist = (wdx * wdx + wdy * wdy).sqrt();
            let in_upper_cone = wdy < 0.0 && wdx.abs() <= (-wdy) * 1.05;

            let dot_cov = (2.3 - wdist).clamp(0.0, 1.0);
            let arc1_cov = if in_upper_cone {
                (1.35 - (wdist - 6.2).abs()).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let arc2_cov = if in_upper_cone {
                (1.35 - (wdist - 10.6).abs()).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let glyph = dot_cov.max(arc1_cov).max(arc2_cov);

            if glyph > 0.0 {
                pr = pr * (1.0 - glyph) + 255.0 * glyph;
                pg = pg * (1.0 - glyph) + 255.0 * glyph;
                pb = pb * (1.0 - glyph) + 255.0 * glyph;
            }

            let a = (alpha_f * 255.0).round() as u8;
            let idx = ((y * SIZE + x) * 4) as usize;
            // Premultiplied BGRA
            pixels[idx] = ((pb * alpha_f).round() as u8).min(a);
            pixels[idx + 1] = ((pg * alpha_f).round() as u8).min(a);
            pixels[idx + 2] = ((pr * alpha_f).round() as u8).min(a);
            pixels[idx + 3] = a;
        }
    }

    let hbm_mask = unsafe { CreateBitmap(SIZE, SIZE, 1, 1, ptr::null()) };
    let icon_info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: hbm_mask,
        hbmColor: hbm_color,
    };

    let hicon = unsafe { CreateIconIndirect(&icon_info) };
    unsafe {
        DeleteObject(hbm_color);
        if !hbm_mask.is_null() {
            DeleteObject(hbm_mask);
        }
    }
    let _ = COLORREF::default();
    hicon
}
