#![cfg_attr(not(test), windows_subsystem = "windows")]

mod config;
mod net_watch;
mod portal;
mod state;
mod ui;

use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK,
};

use crate::config::{load_credentials, to_wide_null, uninstall_all_user_data, AppConfig};
use crate::net_watch::{spawn_network_worker, SharedApp, WakeReason};
use crate::ui::{run_ui_loop, TRAY_HOST_CLASS, WM_APP_QUIT, WM_APP_SHOW_SETTINGS};

const SINGLE_INSTANCE_MUTEX: &str = "Local\\AutoLogNet_HCMUS_SingleInstance";

struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    let mutex_name = to_wide_null(SINGLE_INSTANCE_MUTEX);
    let handle = unsafe { CreateMutexW(ptr::null(), 1, mutex_name.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
            let cls = to_wide_null(TRAY_HOST_CLASS);
            let existing = FindWindowW(cls.as_ptr(), ptr::null());
            if !existing.is_null() {
                PostMessageW(existing, WM_APP_SHOW_SETTINGS, 0, 0);
            }
        }
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

fn run_uninstall() {
    unsafe {
        let cls = to_wide_null(TRAY_HOST_CLASS);
        let existing = FindWindowW(cls.as_ptr(), ptr::null());
        if !existing.is_null() {
            PostMessageW(existing, WM_APP_QUIT, 0, 0);
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    match uninstall_all_user_data() {
        Ok(()) => unsafe {
            MessageBoxW(
                ptr::null_mut(),
                to_wide_null(
                    "Đã gỡ bỏ toàn bộ cấu hình, mật khẩu đã lưu và mục khởi động cùng Windows của AutoLogNet.\nBạn có thể xóa file AutoLogNet.exe nếu không còn sử dụng.",
                )
                .as_ptr(),
                to_wide_null("AutoLogNet - Gỡ cài đặt hoàn tất").as_ptr(),
                MB_OK | MB_ICONINFORMATION,
            );
        },
        Err(err) => unsafe {
            MessageBoxW(
                ptr::null_mut(),
                to_wide_null(&format!("Có lỗi khi gỡ dữ liệu: {err}")).as_ptr(),
                to_wide_null("AutoLogNet - Gỡ cài đặt").as_ptr(),
                MB_OK | MB_ICONWARNING,
            );
        },
    }
}

fn main() {
    if std::env::args()
        .skip(1)
        .any(|arg| arg.eq_ignore_ascii_case("--uninstall"))
    {
        run_uninstall();
        return;
    }

    let Some(_instance_guard) = acquire_single_instance() else {
        return;
    };

    let (config, config_existed) = AppConfig::load_from_appdata();
    let open_settings_on_start = !config_existed || !config.terms_accepted;
    let creds = load_credentials();

    let app = SharedApp::new(config, config_existed, creds);
    let worker = spawn_network_worker(app.clone());

    run_ui_loop(app.clone(), open_settings_on_start);

    app.trigger_wake(WakeReason::Shutdown);
    let _ = worker.join();
}
