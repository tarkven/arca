//! OS session-lock and power-suspend auto-lock monitor.
//!
//! Locks the vault and zeroizes RAM immediately when the user locks the OS session
//! (e.g. `Win+L`) or when the system suspends.

use crate::state::AppState;
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;

/// Checks if the current session has exceeded its idle timeout; if so, locks and zeroizes RAM.
/// Returns `true` if an active session was locked by this call.
pub fn check_and_lock_if_expired(state: &AppState) -> bool {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(session) = guard.as_ref() {
        if session.is_expired() {
            *guard = None;
            return true;
        }
    }
    false
}

/// Starts a background idle-watchdog task polling every 5 seconds.
/// When `auto_lock_minutes` elapses, locks & zeroizes RAM and broadcasts `arca://vault-locked`
/// to all Tauri windows (`main` and `quick-search`).
pub fn start_idle_watchdog(app_handle: tauri::AppHandle, state: Arc<AppState>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(5));
        if check_and_lock_if_expired(&state) {
            let _ = app_handle.emit("arca://vault-locked", ());
        }
    });
}

/// Starts the background OS session-lock & suspend monitor.
pub fn start_session_lock_monitor(app_handle: tauri::AppHandle, state: Arc<AppState>) {
    #[cfg(windows)]
    {
        std::thread::spawn(move || {
            run_windows_session_monitor(app_handle, state);
        });
    }

    #[cfg(not(windows))]
    {
        let _ = (app_handle, state);
    }
}

#[cfg(windows)]
fn run_windows_session_monitor(app_handle: tauri::AppHandle, state: Arc<AppState>) {
    use std::cell::RefCell;
    use std::os::windows::ffi::OsStrExt;
    use tauri::Emitter;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, HWND_MESSAGE, MSG, PBT_APMSUSPEND, WM_POWERBROADCAST,
        WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
    };

    thread_local! {
        static MONITOR_CTX: RefCell<Option<(tauri::AppHandle, Arc<AppState>)>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let should_lock = match msg {
            WM_WTSSESSION_CHANGE => wparam as u32 == WTS_SESSION_LOCK,
            WM_POWERBROADCAST => wparam as u32 == PBT_APMSUSPEND,
            _ => false,
        };

        if should_lock {
            MONITOR_CTX.with(|ctx| {
                if let Some((handle, state)) = ctx.borrow().as_ref() {
                    state.lock();
                    let _ = handle.emit("arca://vault-locked", ());
                }
            });
        }

        // SAFETY: Forwards unhandled window messages to the default Win32 window procedure.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    MONITOR_CTX.with(|ctx| {
        *ctx.borrow_mut() = Some((app_handle, state));
    });

    let class_name: Vec<u16> = std::ffi::OsStr::new("ArcaSessionLockMonitorClass")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `GetModuleHandleW(null)` returns the current executable's `HMODULE`.
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };

    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };

    // SAFETY: `wc` is a fully initialized `WNDCLASSW` with a valid null-terminated class name.
    unsafe {
        RegisterClassW(&wc);
    }

    // SAFETY: Creates a message-only window (`HWND_MESSAGE`) owned by this thread.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        )
    };

    if hwnd.is_null() {
        return;
    }

    // SAFETY: `hwnd` is a valid message-only window handle owned by this thread.
    let registered = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) };

    // SAFETY: A zeroed `MSG` struct is valid before `GetMessageW` populates it.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    // SAFETY: `GetMessageW` pumps messages for the current thread's message queue.
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: Standard Win32 message dispatch for `msg`.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if registered != 0 {
        // SAFETY: `hwnd` was registered via `WTSRegisterSessionNotification`.
        unsafe {
            WTSUnRegisterSessionNotification(hwnd);
        }
    }
}
