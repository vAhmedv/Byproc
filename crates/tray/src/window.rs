//! Pure-Win32 native management window (`Byproc.exe`) + lazy optional tray.
//!
//! Zero-CPU when idle: blocks in `GetMessageW`; the background poll thread
//! posts `WM_APP_REFRESH` only when visible state changes. The tray icon
//! (and its 100ms menu-event timer) is created **only** when the user enables
//! "Sistem tepsisinde simge göster" (default: off — silent service mode).

use crate::state::{
    apply_preset_rule, make_exe_rule, quick_presets, DriverConflict, UiPrefs, UiState,
};
use crate::sys_ui::{
    copy_to_clipboard, open_folder, pick_exe_file, probe_byproc_service, probe_driver_conflict,
    probe_local_files, program_data_dir, run_engine_elevated, wide_nul,
};
use crate::TrayCommand;
use byproc_core::{AppConfig, RunningApp};
use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::{debug, info};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, COLOR_BTNFACE, DEFAULT_CHARSET, DEFAULT_PITCH, DEFAULT_QUALITY,
    FF_DONTCARE, FW_NORMAL, FW_SEMIBOLD, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{EM_SCROLLCARET, EM_SETSEL, PBM_SETPOS, PBM_SETRANGE32};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, FindWindowW, GetMessageW, GetSystemMetrics, GetWindowRect, KillTimer,
    LoadCursorW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW,
    SetForegroundWindow, SetTimer, SetWindowTextW, ShowWindow, TrackPopupMenu, TranslateMessage,
    BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, HMENU, IDC_ARROW, IDYES, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, LB_ADDSTRING, LB_ERR,
    LB_GETCURSEL, LB_RESETCONTENT, LB_SETCURSEL, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING,
    MB_OK, MB_YESNO, MF_CHECKED, MF_GRAYED, MF_STRING, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE,
    SW_RESTORE, SW_SHOW, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_TOPALIGN, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_DESTROY, WM_SETFONT, WM_TIMER, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD,
    WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const SS_LEFT_STYLE: u32 = 0;

pub const MAIN_WINDOW_CLASS: &str = "ByprocMainWindow";
const PICKER_WINDOW_CLASS: &str = "ByprocPickerWindow";

pub const WM_APP_REFRESH: u32 = WM_APP + 1;
pub const WM_APP_PICKER_READY: u32 = WM_APP + 2;
pub const WM_APP_ACTION_DONE: u32 = WM_APP + 3;

const TIMER_TRAY_EVENTS: usize = 1;

// Control IDs
const ID_BTN_INSTALL: i32 = 101;
const ID_BTN_UNINSTALL: i32 = 102;
const ID_BTN_TOGGLE_ENGINE: i32 = 103;
const ID_BTN_AUTOTUNE: i32 = 104;
const ID_LIST_RULES: i32 = 105;
const ID_BTN_RULE_TOGGLE: i32 = 106;
const ID_BTN_RULE_ADD_RUNNING: i32 = 107;
const ID_BTN_RULE_ADD_FILE: i32 = 108;
const ID_BTN_RULE_DELETE: i32 = 109;
const ID_CHK_TRAY: i32 = 110;
const ID_EDIT_LOG: i32 = 111;
const ID_BTN_COPY_LOG: i32 = 112;
const ID_BTN_OPEN_LOGS: i32 = 113;
const ID_BTN_REFRESH_LOG: i32 = 114;
const ID_BTN_CLEAN_CONFLICT: i32 = 115;
const ID_BTN_RULE_PRESETS: i32 = 116;
const ID_BTN_PICK_ADD: i32 = 201;
const ID_BTN_PICK_CANCEL: i32 = 202;
const ID_LIST_PICK: i32 = 203;

const LBN_DBLCLK_CODE: u16 = 2;
const BST_CHECKED_VAL: usize = 1;
const BST_UNCHECKED_VAL: usize = 0;

#[derive(Debug, Clone)]
enum TrayMenuAction {
    OpenWindow,
    ToggleEngine,
    RunAutoTune,
    ExitUi,
}

struct WindowHandles {
    hwnd: HWND,
    lbl_warning: HWND,
    btn_clean_conflict: HWND,
    lbl_status: HWND,
    lbl_metrics: HWND,
    btn_install: HWND,
    btn_uninstall: HWND,
    btn_toggle: HWND,
    btn_autotune: HWND,
    lbl_autotune: HWND,
    bar_autotune: HWND,
    list_rules: HWND,
    btn_rule_toggle: HWND,
    btn_rule_add_running: HWND,
    btn_rule_add_file: HWND,
    btn_rule_presets: HWND,
    btn_rule_delete: HWND,
    edit_log: HWND,
    btn_copy_log: HWND,
    btn_open_logs: HWND,
    btn_refresh_log: HWND,
    chk_tray: HWND,
    font_normal: HFONT,
    font_bold: HFONT,
    font_mono: HFONT,
    last_log_text: String,
    picker_hwnd: HWND,
    picker_list: HWND,
    picker_apps: Vec<RunningApp>,
    tray: Option<TrayIcon>,
    tray_actions: HashMap<MenuId, TrayMenuAction>,
    tray_timer_active: bool,
    rule_ids: Vec<String>,
    busy: bool,
}

impl Default for WindowHandles {
    fn default() -> Self {
        Self {
            hwnd: std::ptr::null_mut(),
            lbl_warning: std::ptr::null_mut(),
            btn_clean_conflict: std::ptr::null_mut(),
            lbl_status: std::ptr::null_mut(),
            lbl_metrics: std::ptr::null_mut(),
            btn_install: std::ptr::null_mut(),
            btn_uninstall: std::ptr::null_mut(),
            btn_toggle: std::ptr::null_mut(),
            btn_autotune: std::ptr::null_mut(),
            lbl_autotune: std::ptr::null_mut(),
            bar_autotune: std::ptr::null_mut(),
            list_rules: std::ptr::null_mut(),
            btn_rule_toggle: std::ptr::null_mut(),
            btn_rule_add_running: std::ptr::null_mut(),
            btn_rule_add_file: std::ptr::null_mut(),
            btn_rule_presets: std::ptr::null_mut(),
            btn_rule_delete: std::ptr::null_mut(),
            edit_log: std::ptr::null_mut(),
            btn_copy_log: std::ptr::null_mut(),
            btn_open_logs: std::ptr::null_mut(),
            btn_refresh_log: std::ptr::null_mut(),
            chk_tray: std::ptr::null_mut(),
            font_normal: std::ptr::null_mut(),
            font_bold: std::ptr::null_mut(),
            font_mono: std::ptr::null_mut(),
            last_log_text: String::new(),
            picker_hwnd: std::ptr::null_mut(),
            picker_list: std::ptr::null_mut(),
            picker_apps: Vec::new(),
            tray: None,
            tray_actions: HashMap::new(),
            tray_timer_active: false,
            rule_ids: Vec::new(),
            busy: false,
        }
    }
}

// SAFETY: WindowHandles is touched only on the main UI thread; the Mutex is
// strictly for OnceLock<'static> static access inside Win32 window procs.
unsafe impl Send for WindowHandles {}

struct AppContext {
    state: Arc<Mutex<UiState>>,
    cmd_tx: Sender<TrayCommand>,
    prefs_path: std::path::PathBuf,
    visible_flag: Arc<std::sync::atomic::AtomicBool>,
    ui: Mutex<WindowHandles>,
    action_result: Mutex<Option<Result<String, String>>>,
}

static APP_CTX: OnceLock<AppContext> = OnceLock::new();

fn ctx() -> Option<&'static AppContext> {
    APP_CTX.get()
}

pub fn lock_state(state: &Arc<Mutex<UiState>>) -> std::sync::MutexGuard<'_, UiState> {
    match state.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

fn lock_ui(ctx: &AppContext) -> std::sync::MutexGuard<'_, WindowHandles> {
    match ctx.ui.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// If another `Byproc.exe` instance is already open (even hidden in tray),
/// bring it to the foreground and return `true`.
pub fn focus_existing_window() -> bool {
    let class = wide_nul(MAIN_WINDOW_CLASS);
    // SAFETY: class is NUL-terminated; null title matches any title for that class.
    let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: hwnd returned by FindWindowW above.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
    }
    // SAFETY: hwnd returned by FindWindowW above.
    unsafe {
        ShowWindow(hwnd, SW_RESTORE);
    }
    // SAFETY: hwnd returned by FindWindowW above.
    unsafe {
        SetForegroundWindow(hwnd);
    }
    true
}

/// Post a thread-safe refresh notification to the main window (if alive).
pub fn notify_refresh(hwnd_addr: usize) {
    if hwnd_addr == 0 {
        return;
    }
    let hwnd: HWND = std::ptr::with_exposed_provenance_mut(hwnd_addr);
    // SAFETY: PostMessageW is thread-safe and ignores invalid HWNDs gracefully.
    unsafe {
        let _ = PostMessageW(hwnd, WM_APP_REFRESH, 0, 0);
    }
}

pub fn notify_picker_ready(hwnd_addr: usize) {
    if hwnd_addr == 0 {
        return;
    }
    let hwnd: HWND = std::ptr::with_exposed_provenance_mut(hwnd_addr);
    // SAFETY: PostMessageW is thread-safe.
    unsafe {
        let _ = PostMessageW(hwnd, WM_APP_PICKER_READY, 0, 0);
    }
}

fn set_text(hwnd: HWND, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let w = wide_nul(text);
    // SAFETY: hwnd is a valid child control; w is NUL-terminated.
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

#[derive(Clone, Copy)]
enum ControlState {
    Enabled,
    Disabled,
}

fn set_control_state(hwnd: HWND, state: ControlState) {
    if hwnd.is_null() {
        return;
    }
    let flag = i32::from(matches!(state, ControlState::Enabled));
    // SAFETY: hwnd is a valid child control.
    unsafe {
        EnableWindow(hwnd, flag);
    }
}

fn make_font_face(face_name: &str, height: i32, weight: i32) -> HFONT {
    let face = wide_nul(face_name);
    // SAFETY: static POD parameters, NUL-terminated font face name.
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            u32::from(OUT_DEFAULT_PRECIS),
            0,
            u32::from(DEFAULT_QUALITY),
            u32::from(DEFAULT_PITCH | FF_DONTCARE),
            face.as_ptr(),
        )
    }
}

fn make_font(height: i32, weight: i32) -> HFONT {
    make_font_face("Segoe UI", height, weight)
}

fn apply_font(hwnd: HWND, font: HFONT) {
    if hwnd.is_null() || font.is_null() {
        return;
    }
    // SAFETY: standard WM_SETFONT message with live HFONT.
    unsafe {
        SendMessageW(hwnd, WM_SETFONT, font.expose_provenance(), 1);
    }
}

#[derive(Clone, Copy)]
struct ChildSpec<'a> {
    class: &'a str,
    text: &'a str,
    style: u32,
    rect: (i32, i32, i32, i32),
    id: i32,
    font: HFONT,
}

fn add_child(parent: HWND, inst: HINSTANCE, spec: ChildSpec<'_>) -> HWND {
    let (pos_x, pos_y, width, height) = spec.rect;
    let class_wide = wide_nul(spec.class);
    let text_wide = wide_nul(spec.text);
    let menu_id: *mut core::ffi::c_void =
        std::ptr::with_exposed_provenance_mut(usize::try_from(spec.id).unwrap_or(0));
    // SAFETY: parent/inst are live; wide strings are NUL-terminated.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_wide.as_ptr(),
            text_wide.as_ptr(),
            WS_CHILD | WS_VISIBLE | spec.style,
            pos_x,
            pos_y,
            width,
            height,
            parent,
            menu_id,
            inst,
            std::ptr::null(),
        )
    };
    apply_font(hwnd, spec.font);
    hwnd
}

fn add_label(
    parent: HWND,
    inst: HINSTANCE,
    text: &str,
    rect: (i32, i32, i32, i32),
    font: HFONT,
) -> HWND {
    add_child(
        parent,
        inst,
        ChildSpec {
            class: "STATIC",
            text,
            style: SS_LEFT_STYLE,
            rect,
            id: 0,
            font,
        },
    )
}

fn add_button(
    parent: HWND,
    inst: HINSTANCE,
    text: &str,
    rect: (i32, i32, i32, i32),
    id: i32,
    font: HFONT,
) -> HWND {
    add_child(
        parent,
        inst,
        ChildSpec {
            class: "BUTTON",
            text,
            style: BS_PUSHBUTTON.cast_unsigned() | WS_TABSTOP,
            rect,
            id,
            font,
        },
    )
}

fn lb_add_string(hwnd: HWND, text: &str) {
    let wide = wide_nul(text);
    let lparam = isize::try_from(wide.as_ptr().expose_provenance()).unwrap_or(0);
    // SAFETY: valid listbox HWND and live NUL-terminated UTF-16 string.
    unsafe {
        SendMessageW(hwnd, LB_ADDSTRING, 0, lparam);
    }
}

fn make_icon_rgba(size: u32, color: [u8; 4]) -> Vec<u8> {
    let dim = usize::try_from(size).unwrap_or(0);
    let mut rgba = Vec::with_capacity(dim * dim * 4);
    for _ in 0..size * size {
        rgba.extend_from_slice(&color);
    }
    rgba
}

fn build_tray_menu(state: &UiState) -> (Menu, HashMap<MenuId, TrayMenuAction>) {
    let mut actions = HashMap::new();
    let menu = Menu::new();
    let _ = menu.append(&MenuItem::new(state.status_text(), false, None));
    let _ = menu.append(&PredefinedMenuItem::separator());

    let open = MenuItem::new("Pencereyi Aç", true, None);
    actions.insert(open.id().clone(), TrayMenuAction::OpenWindow);
    let _ = menu.append(&open);

    let toggle = MenuItem::new(
        if state.paused {
            "Etkinleştir"
        } else {
            "Duraklat"
        },
        state.connected,
        None,
    );
    actions.insert(toggle.id().clone(), TrayMenuAction::ToggleEngine);
    let _ = menu.append(&toggle);

    let tune = MenuItem::new("Auto-Tune Tara", state.connected, None);
    actions.insert(tune.id().clone(), TrayMenuAction::RunAutoTune);
    let _ = menu.append(&tune);

    let _ = menu.append(&PredefinedMenuItem::separator());
    let exit = MenuItem::new("Arayüzden Çık (Hizmet Çalışmaya Devam Eder)", true, None);
    actions.insert(exit.id().clone(), TrayMenuAction::ExitUi);
    let _ = menu.append(&exit);
    (menu, actions)
}

fn sync_tray(ui: &mut WindowHandles, state: &UiState) {
    if state.show_tray_icon {
        let (menu, actions) = build_tray_menu(state);
        if let Some(tray) = ui.tray.as_ref() {
            tray.set_menu(Some(Box::new(menu)));
            let _ = tray.set_tooltip(Some(state.status_text()));
        } else if let Ok(icon) = Icon::from_rgba(make_icon_rgba(32, [64, 128, 255, 255]), 32, 32) {
            if let Ok(tray) = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(state.status_text())
                .with_icon(icon)
                .with_menu_on_left_click(true)
                .build()
            {
                ui.tray = Some(tray);
            }
        }
        ui.tray_actions = actions;
        if ui.tray.is_some() && !ui.tray_timer_active {
            // SAFETY: hwnd is live; lightweight 100ms timer only while tray is enabled.
            unsafe {
                SetTimer(ui.hwnd, TIMER_TRAY_EVENTS, 100, None);
            }
            ui.tray_timer_active = true;
        }
    } else {
        ui.tray = None;
        ui.tray_actions.clear();
        if ui.tray_timer_active {
            // SAFETY: hwnd is live; stops timer so idle CPU is literally 0%.
            unsafe {
                KillTimer(ui.hwnd, TIMER_TRAY_EVENTS);
            }
            ui.tray_timer_active = false;
        }
    }
}

fn render_progress_and_logs(ui: &mut WindowHandles, snapshot: &UiState) {
    // Live Auto-Tune progress text + native progress bar.
    set_text(ui.lbl_autotune, &snapshot.autotune_status_line());
    let total_i = isize::try_from(snapshot.autotune_total.max(1)).unwrap_or(14);
    let pos_u = if snapshot.autotune_running {
        snapshot.autotune_step.min(snapshot.autotune_total.max(1))
    } else if snapshot.active_profile_name.is_empty() {
        0
    } else {
        snapshot.autotune_total.max(1)
    };
    // SAFETY: valid progress bar HWND.
    unsafe {
        SendMessageW(ui.bar_autotune, PBM_SETRANGE32, 0, total_i);
    }
    // SAFETY: valid progress bar HWND.
    unsafe {
        SendMessageW(ui.bar_autotune, PBM_SETPOS, pos_u, 0);
    }

    // Update log box only when log contents actually changed (keeps scroll smooth).
    let log_text = if snapshot.log_lines.is_empty() {
        "(Henüz günlük kaydı yok — hizmet bağlandığında adımlar burada görünecek.)".to_string()
    } else {
        snapshot.log_lines.join("\r\n")
    };
    if log_text != ui.last_log_text {
        set_text(ui.edit_log, &log_text);
        let end = log_text.encode_utf16().count();
        let end_isize = isize::try_from(end).unwrap_or(isize::MAX);
        // SAFETY: scroll read-only EDIT control to bottom on new lines.
        unsafe {
            SendMessageW(ui.edit_log, EM_SETSEL, end, end_isize);
        }
        // SAFETY: scroll caret into view.
        unsafe {
            SendMessageW(ui.edit_log, EM_SCROLLCARET, 0, 0);
        }
        ui.last_log_text = log_text;
    }
}

fn render_conflict_button(ui: &WindowHandles, snapshot: &UiState) {
    let has_conflict = matches!(
        snapshot.driver_conflict,
        DriverConflict::ForeignDriver { .. }
    );
    if ui.btn_clean_conflict.is_null() {
        return;
    }
    // SAFETY: valid child button HWND.
    unsafe {
        ShowWindow(
            ui.btn_clean_conflict,
            if has_conflict { SW_SHOW } else { SW_HIDE },
        );
    }
    set_control_state(
        ui.btn_clean_conflict,
        if !ui.busy && has_conflict {
            ControlState::Enabled
        } else {
            ControlState::Disabled
        },
    );
}

fn render(ctx: &AppContext) {
    let snapshot = lock_state(&ctx.state).clone();
    let mut ui = lock_ui(ctx);
    let busy = ui.busy;

    let warning = snapshot.warning_text();
    set_text(ui.lbl_warning, &warning);
    render_conflict_button(&ui, &snapshot);
    set_text(ui.lbl_status, &format!("Durum: {}", snapshot.status_text()));
    let metrics = format!(
        "Değiştirilen: {} paket   |   Engellenen QUIC: {}   |   Gönderim Hatası: {}",
        snapshot.total_modified, snapshot.total_quic_dropped, snapshot.total_send_failures
    );
    set_text(ui.lbl_metrics, &metrics);

    let installed = snapshot.service.is_installed();
    let running = snapshot.service.is_running();
    let install_label = if snapshot.update_available() {
        "Hizmeti Güncelle"
    } else if !installed || snapshot.service_path_mismatch() {
        "Hizmet Olarak Kur"
    } else if !running {
        "Hizmeti Başlat"
    } else {
        "Hizmeti Yeniden Kur"
    };
    let install_on = if !busy && snapshot.local_files.is_ready() {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    let uninstall_on = if !busy && installed {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    let connected_on = if !busy && snapshot.connected {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    set_text(ui.btn_install, install_label);
    set_control_state(ui.btn_install, install_on);
    set_control_state(ui.btn_uninstall, uninstall_on);

    set_text(
        ui.btn_toggle,
        if snapshot.paused {
            "Etkinleştir"
        } else {
            "Duraklat"
        },
    );
    set_control_state(ui.btn_toggle, connected_on);
    let tune_on = if !busy && snapshot.connected && !snapshot.autotune_running {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    set_text(
        ui.btn_autotune,
        if snapshot.autotune_running {
            "Taranıyor..."
        } else {
            "Auto-Tune Tara"
        },
    );
    set_control_state(ui.btn_autotune, tune_on);
    render_progress_and_logs(&mut ui, &snapshot);

    set_control_state(ui.btn_rule_toggle, connected_on);
    set_control_state(ui.btn_rule_add_running, connected_on);
    set_control_state(ui.btn_rule_add_file, connected_on);
    set_control_state(ui.btn_rule_presets, connected_on);
    set_control_state(ui.btn_rule_delete, connected_on);

    // Preserve current selection while rebuilding listbox.
    // SAFETY: valid listbox HWND.
    let prev_sel = unsafe { SendMessageW(ui.list_rules, LB_GETCURSEL, 0, 0) };
    // SAFETY: valid listbox HWND.
    unsafe {
        SendMessageW(ui.list_rules, LB_RESETCONTENT, 0, 0);
    }
    ui.rule_ids.clear();
    for rule in &snapshot.config.rules {
        lb_add_string(ui.list_rules, &snapshot.format_rule_line(rule));
        ui.rule_ids.push(rule.id.clone());
    }
    if prev_sel >= 0 && usize::try_from(prev_sel).is_ok_and(|i| i < ui.rule_ids.len()) {
        // SAFETY: index validated in range above.
        unsafe {
            SendMessageW(
                ui.list_rules,
                LB_SETCURSEL,
                usize::try_from(prev_sel).unwrap_or(0),
                0,
            );
        }
    }

    // Sync checkbox without triggering infinite loop.
    let check_val = if snapshot.show_tray_icon {
        BST_CHECKED_VAL
    } else {
        BST_UNCHECKED_VAL
    };
    // SAFETY: valid checkbox HWND.
    unsafe {
        SendMessageW(ui.chk_tray, BM_SETCHECK, check_val, 0);
    }

    sync_tray(&mut ui, &snapshot);
}

fn spawn_service_op(ctx: &'static AppContext, arg: &'static str, ok_msg: &'static str) {
    let hwnd_addr = {
        let mut ui = lock_ui(ctx);
        ui.busy = true;
        ui.hwnd.expose_provenance()
    };
    let is_install = arg == "--install-service";
    let local_engine = lock_state(&ctx.state).local_files.engine_exe.clone();
    {
        let mut s = lock_state(&ctx.state);
        s.status_message = "İşlem sürüyor (UAC onayı gerekebilir)...".to_string();
    }
    render(ctx);

    let _ = std::thread::Builder::new()
        .name("byproc-ui-svc-op".to_string())
        .spawn(move || {
            let hwnd: HWND = std::ptr::with_exposed_provenance_mut(hwnd_addr);
            let res = if crate::bundle::IS_STANDALONE && is_install {
                match crate::bundle::extract_to_temp() {
                    Ok(extracted) => {
                        let args = std::env::current_exe().ok().map_or_else(
                            || "--install-bundle".to_string(),
                            |me| format!("--install-bundle --ui-source \"{}\"", me.display()),
                        );
                        let outcome = run_engine_elevated(&extracted.engine_exe, &args, hwnd)
                            .map(|()| ok_msg.to_string());
                        drop(extracted); // removes temp folder immediately
                        outcome
                    }
                    Err(e) => Err(e),
                }
            } else if crate::bundle::IS_STANDALONE && arg == "--clean-driver-conflict" {
                match crate::bundle::extract_to_temp() {
                    Ok(extracted) => {
                        let outcome = run_engine_elevated(&extracted.engine_exe, arg, hwnd)
                            .map(|()| ok_msg.to_string());
                        drop(extracted); // removes temp folder immediately
                        outcome
                    }
                    Err(e) => Err(e),
                }
            } else if crate::bundle::IS_STANDALONE && arg == "--uninstall-service" {
                let pf_engine = crate::sys_ui::program_files_dir().join("byproc-engine.exe");
                if pf_engine.exists() {
                    run_engine_elevated(&pf_engine, arg, hwnd).map(|()| ok_msg.to_string())
                } else {
                    match crate::bundle::extract_to_temp() {
                        Ok(extracted) => {
                            let outcome = run_engine_elevated(&extracted.engine_exe, arg, hwnd)
                                .map(|()| ok_msg.to_string());
                            drop(extracted);
                            outcome
                        }
                        Err(e) => Err(e),
                    }
                }
            } else if let Some(engine_exe) = local_engine {
                run_engine_elevated(&engine_exe, arg, hwnd).map(|()| ok_msg.to_string())
            } else {
                Err(
                    "byproc-engine.exe bulunamadı. Byproc.exe ile aynı klasörde olmalı."
                        .to_string(),
                )
            };
            if is_install && res.is_ok() && crate::bundle::IS_STANDALONE {
                lock_state(&ctx.state).install_done_notice = true;
            }
            let mut slot = match ctx.action_result.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *slot = Some(res);
            // SAFETY: PostMessageW is thread-safe.
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_ACTION_DONE, 0, 0);
            }
        });
}

fn show_msg(ctx: &AppContext, text: &str) {
    let hwnd = lock_ui(ctx).hwnd;
    let body = wide_nul(text);
    let title = wide_nul(&format!("Byproc v{}", env!("CARGO_PKG_VERSION")));
    let flags = MB_OK | MB_ICONERROR;
    // SAFETY: valid modal dialog with NUL-terminated strings.
    unsafe {
        MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), flags);
    }
}

fn show_info(ctx: &AppContext, text: &str) {
    let hwnd = lock_ui(ctx).hwnd;
    let body = wide_nul(text);
    let title = wide_nul(&format!("Byproc v{}", env!("CARGO_PKG_VERSION")));
    let flags = MB_OK | MB_ICONINFORMATION;
    // SAFETY: valid modal dialog with NUL-terminated strings.
    unsafe {
        MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), flags);
    }
}

fn selected_rule_id(ctx: &AppContext) -> Option<String> {
    let ui = lock_ui(ctx);
    // SAFETY: valid listbox HWND.
    let sel = unsafe { SendMessageW(ui.list_rules, LB_GETCURSEL, 0, 0) };
    if sel == isize::try_from(LB_ERR).unwrap_or(-1) || sel < 0 {
        return None;
    }
    let idx = usize::try_from(sel).ok()?;
    ui.rule_ids.get(idx).cloned()
}

fn toggle_selected_rule(ctx: &AppContext) {
    let Some(rule_id) = selected_rule_id(ctx) else {
        return;
    };
    let mut config: AppConfig = lock_state(&ctx.state).config.clone();
    if let Some(rule) = config.rules.iter_mut().find(|r| r.id == rule_id) {
        rule.enabled = !rule.enabled;
        let _ = ctx.cmd_tx.send(TrayCommand::SetRules(config));
    }
}

fn delete_selected_rule(ctx: &AppContext) {
    let Some(rule_id) = selected_rule_id(ctx) else {
        return;
    };
    let mut config: AppConfig = lock_state(&ctx.state).config.clone();
    config.rules.retain(|r| r.id != rule_id);
    let _ = ctx.cmd_tx.send(TrayCommand::SetRules(config));
}

fn add_rule_for_exe(ctx: &AppContext, exe_name: String) {
    let mut config = lock_state(&ctx.state).config.clone();
    let rule = make_exe_rule(exe_name, &config.rules);
    config.rules.push(rule);
    let _ = ctx.cmd_tx.send(TrayCommand::SetRules(config));
}

fn open_running_apps_picker(ctx: &'static AppContext) {
    // Request fresh app list on demand (keeps idle polling lightweight!).
    let _ = ctx.cmd_tx.send(TrayCommand::RefreshApps);

    let (parent, inst, font) = {
        let ui = lock_ui(ctx);
        if !ui.picker_hwnd.is_null() {
            // SAFETY: focus existing picker window.
            unsafe {
                SetForegroundWindow(ui.picker_hwnd);
            }
            return;
        }
        // SAFETY: current executable module handle.
        let inst = unsafe { GetModuleHandleW(std::ptr::null()) };
        (ui.hwnd, inst, ui.font_normal)
    };

    let class = wide_nul(PICKER_WINDOW_CLASS);
    let title = wide_nul("Çalışan Uygulamadan Ekle");
    // SAFETY: query screen width.
    let sx = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    // SAFETY: query screen height.
    let sy = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    // SAFETY: registered window class, NUL-terminated strings.
    let picker = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            (sx - 380) / 2,
            (sy - 340) / 2,
            380,
            340,
            parent,
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        )
    };
    if picker.is_null() {
        return;
    }
    let list = add_child(
        picker,
        inst,
        ChildSpec {
            class: "LISTBOX",
            text: "",
            style: LBS_NOTIFY.cast_unsigned()
                | LBS_NOINTEGRALHEIGHT.cast_unsigned()
                | WS_VSCROLL
                | WS_BORDER
                | WS_TABSTOP,
            rect: (14, 14, 336, 232),
            id: ID_LIST_PICK,
            font,
        },
    );
    let _ = add_button(
        picker,
        inst,
        "Ekle",
        (170, 258, 86, 30),
        ID_BTN_PICK_ADD,
        font,
    );
    let _ = add_button(
        picker,
        inst,
        "İptal",
        (264, 258, 86, 30),
        ID_BTN_PICK_CANCEL,
        font,
    );

    {
        let mut ui = lock_ui(ctx);
        ui.picker_hwnd = picker;
        ui.picker_list = list;
    }
    populate_picker(ctx);
}

fn populate_picker(ctx: &AppContext) {
    let apps: Vec<RunningApp> = lock_state(&ctx.state)
        .apps
        .iter()
        .filter(|a| !a.has_rule)
        .cloned()
        .collect();
    let mut ui = lock_ui(ctx);
    if ui.picker_list.is_null() {
        return;
    }
    // SAFETY: valid listbox HWND.
    unsafe {
        SendMessageW(ui.picker_list, LB_RESETCONTENT, 0, 0);
    }
    ui.picker_apps = apps;
    if ui.picker_apps.is_empty() {
        lb_add_string(
            ui.picker_list,
            "(Yükleniyor veya eklenecek uygulama yok...)",
        );
        return;
    }
    for app in &ui.picker_apps {
        let label = if app.pids.len() > 1 {
            format!("{} ({} süreç)", app.exe_name, app.pids.len())
        } else {
            app.exe_name.clone()
        };
        lb_add_string(ui.picker_list, &label);
    }
}

fn copy_support_report(ctx: &AppContext) {
    let (hwnd, report) = {
        let hwnd = lock_ui(ctx).hwnd;
        let report = lock_state(&ctx.state).build_support_report();
        (hwnd, report)
    };
    match copy_to_clipboard(hwnd, &report) {
        Ok(()) => show_info(
            ctx,
            "Destek raporu ve motor günlüğü panoya kopyalandı.\n\nSorun yaşarsanız doğrudan yapıştırıp gönderebilirsiniz.",
        ),
        Err(e) => show_msg(ctx, &e),
    }
}

fn handle_install_click(ctx: &'static AppContext) {
    let (installed, running, mismatch, updating) = {
        let s = lock_state(&ctx.state);
        (
            s.service.is_installed(),
            s.service.is_running(),
            s.service_path_mismatch(),
            s.update_available(),
        )
    };
    if installed && !running && !mismatch && !updating {
        spawn_service_op(ctx, "--start-service", "Hizmet başlatıldı.");
    } else if updating {
        spawn_service_op(
            ctx,
            "--install-service",
            "ByprocService yeni sürüme güncellendi ve başlatıldı.",
        );
    } else {
        spawn_service_op(
            ctx,
            "--install-service",
            "ByprocService kuruldu ve sessizce çalışmaya başladı.",
        );
    }
}

struct MenuGuard(HMENU);

impl Drop for MenuGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: menu handle owned exclusively by this guard.
            unsafe {
                DestroyMenu(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

fn open_presets_menu(ctx: &'static AppContext) {
    let presets = quick_presets();
    let (hwnd, btn_hwnd, existing_ids) = {
        let ui = lock_ui(ctx);
        let s = lock_state(&ctx.state);
        let ids: Vec<String> = s.config.rules.iter().map(|r| r.id.clone()).collect();
        (ui.hwnd, ui.btn_rule_presets, ids)
    };
    // SAFETY: creates a new popup menu owned by MenuGuard.
    let raw = unsafe { CreatePopupMenu() };
    if raw.is_null() {
        return;
    }
    let menu = MenuGuard(raw);
    for (idx, preset) in presets.iter().enumerate() {
        let already = existing_ids.iter().any(|id| id == preset.id);
        let text = if already {
            wide_nul(&format!("{} (ekli)", preset.label))
        } else {
            wide_nul(preset.label)
        };
        let flags = if already {
            MF_STRING | MF_CHECKED | MF_GRAYED
        } else {
            MF_STRING
        };
        let item_id = idx + 1;
        // SAFETY: menu is valid; text is NUL-terminated.
        unsafe {
            AppendMenuW(menu.0, flags, item_id, text.as_ptr());
        }
    }
    // SAFETY: RECT is POD.
    let mut rect: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: valid button HWND and live local rect.
    unsafe {
        GetWindowRect(btn_hwnd, &raw mut rect);
    }
    // SAFETY: modal popup anchored to button bottom-left; returns chosen id.
    let chosen = unsafe {
        TrackPopupMenu(
            menu.0,
            TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
            rect.left,
            rect.bottom,
            0,
            hwnd,
            std::ptr::null(),
        )
    };
    if chosen > 0 {
        if let Ok(idx) = usize::try_from(chosen - 1) {
            if let Some(preset) = presets.get(idx) {
                let mut config = lock_state(&ctx.state).config.clone();
                if apply_preset_rule(&mut config, preset) {
                    let _ = ctx.cmd_tx.send(TrayCommand::SetRules(config));
                }
            }
        }
    }
}

fn handle_clean_conflict_click(ctx: &'static AppContext) {
    let hwnd = lock_ui(ctx).hwnd;
    let body = wide_nul(
        "Farklı imzalı WinDivert sürücüsü / çakışan DPI hizmeti (GoodbyeDPI / SplitWire) durdurulup temizlensin mi?\n\nSistem DNS veya proxy ayarlarınıza dokunulmaz.",
    );
    let title = wide_nul("Sürücü Çakışmasını Çöz");
    // SAFETY: modal confirmation dialog.
    let ans = unsafe {
        MessageBoxW(
            hwnd,
            body.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING,
        )
    };
    if ans == IDYES {
        spawn_service_op(
            ctx,
            "--clean-driver-conflict",
            "Çakışan sürücü temizlendi. Şimdi Hizmeti Kur / Başlat düğmesine tıklayabilirsiniz.",
        );
    }
}

fn handle_command(ctx: &'static AppContext, id: i32, notify_code: u16) {
    match id {
        ID_BTN_CLEAN_CONFLICT => handle_clean_conflict_click(ctx),
        ID_BTN_INSTALL => handle_install_click(ctx),
        ID_BTN_UNINSTALL => {
            let hwnd = lock_ui(ctx).hwnd;
            let body = wide_nul(
                "Byproc hizmeti ve WinDivert sürücüsü kaldırılsın mı?\n\nKurallarınız %ProgramData%\\Byproc\\config.toml içinde korunur.",
            );
            let title = wide_nul("Hizmeti Kaldır");
            // SAFETY: modal confirmation dialog.
            let ans = unsafe {
                MessageBoxW(
                    hwnd,
                    body.as_ptr(),
                    title.as_ptr(),
                    MB_YESNO | MB_ICONWARNING,
                )
            };
            if ans == IDYES {
                spawn_service_op(
                    ctx,
                    "--uninstall-service",
                    "Hizmet kaldırıldı (sıfır ayak izi).",
                );
            }
        }
        ID_BTN_TOGGLE_ENGINE => {
            let s = lock_state(&ctx.state).clone();
            if s.connected {
                let _ = ctx.cmd_tx.send(TrayCommand::ToggleEngine(s.paused));
            }
        }
        ID_BTN_AUTOTUNE => {
            {
                let mut s = lock_state(&ctx.state);
                s.autotune_running = true;
                s.autotune_step = 0;
                s.autotune_total = s.autotune_total.max(1);
                s.autotune_current = "Başlatılıyor...".to_string();
                s.autotune_elapsed_ms = 0;
            }
            render(ctx);
            let _ = ctx.cmd_tx.send(TrayCommand::RunAutoTune);
        }
        ID_BTN_COPY_LOG => copy_support_report(ctx),
        ID_BTN_OPEN_LOGS => {
            open_folder(&program_data_dir());
        }
        ID_BTN_REFRESH_LOG => {
            let _ = ctx.cmd_tx.send(TrayCommand::RefreshLogs);
        }
        ID_LIST_RULES if notify_code == LBN_DBLCLK_CODE => toggle_selected_rule(ctx),
        ID_BTN_RULE_TOGGLE => toggle_selected_rule(ctx),
        ID_BTN_RULE_DELETE => delete_selected_rule(ctx),
        ID_BTN_RULE_ADD_RUNNING => open_running_apps_picker(ctx),
        ID_BTN_RULE_ADD_FILE => {
            let hwnd = lock_ui(ctx).hwnd;
            if let Some(exe_name) = pick_exe_file(hwnd) {
                add_rule_for_exe(ctx, exe_name);
            }
        }
        ID_BTN_RULE_PRESETS => open_presets_menu(ctx),
        ID_CHK_TRAY => {
            let checked = {
                let ui = lock_ui(ctx);
                // SAFETY: valid checkbox HWND.
                unsafe {
                    SendMessageW(ui.chk_tray, BM_GETCHECK, 0, 0).cast_unsigned() == BST_CHECKED_VAL
                }
            };
            {
                let mut s = lock_state(&ctx.state);
                s.show_tray_icon = checked;
            }
            UiPrefs {
                show_tray_icon: checked,
            }
            .save(&ctx.prefs_path);
            render(ctx);
        }
        _ => {}
    }
}

fn handle_tray_events(ctx: &'static AppContext) {
    let actions = { lock_ui(ctx).tray_actions.clone() };
    while let Ok(ev) = MenuEvent::receiver().try_recv() {
        let Some(action) = actions.get(&ev.id) else {
            continue;
        };
        match action {
            TrayMenuAction::OpenWindow => {
                let hwnd = lock_ui(ctx).hwnd;
                ctx.visible_flag
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                // SAFETY: hwnd is live.
                unsafe {
                    ShowWindow(hwnd, SW_SHOW);
                }
                // SAFETY: hwnd is live.
                unsafe {
                    ShowWindow(hwnd, SW_RESTORE);
                }
                // SAFETY: hwnd is live.
                unsafe {
                    SetForegroundWindow(hwnd);
                }
                render(ctx);
            }
            TrayMenuAction::ToggleEngine => {
                let s = lock_state(&ctx.state).clone();
                if s.connected {
                    let _ = ctx.cmd_tx.send(TrayCommand::ToggleEngine(s.paused));
                }
            }
            TrayMenuAction::RunAutoTune => {
                let _ = ctx.cmd_tx.send(TrayCommand::RunAutoTune);
            }
            TrayMenuAction::ExitUi => {
                let hwnd = lock_ui(ctx).hwnd;
                // SAFETY: hwnd is live; exits UI only, service keeps running.
                unsafe {
                    DestroyWindow(hwnd);
                }
            }
        }
    }
    let _ = TrayIconEvent::receiver().try_recv();
}

fn handle_wm_destroy(hwnd: HWND) {
    if let Some(c) = ctx() {
        let mut ui = lock_ui(c);
        ui.tray = None;
        if ui.tray_timer_active {
            // SAFETY: hwnd is being destroyed; clean up timer.
            unsafe {
                KillTimer(hwnd, TIMER_TRAY_EVENTS);
            }
            ui.tray_timer_active = false;
        }
        if !ui.font_normal.is_null() {
            let obj: HGDIOBJ = ui.font_normal.cast();
            // SAFETY: HFONT created in build_main_controls.
            unsafe {
                DeleteObject(obj);
            }
            ui.font_normal = std::ptr::null_mut();
        }
        if !ui.font_bold.is_null() {
            let obj: HGDIOBJ = ui.font_bold.cast();
            // SAFETY: HFONT created in build_main_controls.
            unsafe {
                DeleteObject(obj);
            }
            ui.font_bold = std::ptr::null_mut();
        }
        if !ui.font_mono.is_null() {
            let obj: HGDIOBJ = ui.font_mono.cast();
            // SAFETY: HFONT created in build_main_controls.
            unsafe {
                DeleteObject(obj);
            }
            ui.font_mono = std::ptr::null_mut();
        }
    }
    info!("Byproc UI exiting (ByprocService untouched)");
    // SAFETY: ends the GetMessageW loop cleanly.
    unsafe {
        PostQuitMessage(0);
    }
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => 0,
        WM_APP_REFRESH => {
            if let Some(c) = ctx() {
                render(c);
            }
            0
        }
        WM_APP_PICKER_READY => {
            if let Some(c) = ctx() {
                populate_picker(c);
            }
            0
        }
        WM_APP_ACTION_DONE => {
            if let Some(c) = ctx() {
                let res = match c.action_result.lock() {
                    Ok(mut g) => g.take(),
                    Err(p) => p.into_inner().take(),
                };
                {
                    let mut ui = lock_ui(c);
                    ui.busy = false;
                }
                let local = probe_local_files();
                let conflict = probe_driver_conflict(&local);
                let svc = probe_byproc_service();
                {
                    let mut s = lock_state(&c.state);
                    s.local_files = local;
                    s.driver_conflict = conflict;
                    s.service = svc;
                    s.status_message.clear();
                }
                render(c);
                if let Some(Err(err)) = res {
                    show_msg(c, &err);
                }
            }
            0
        }
        WM_COMMAND => {
            if let Some(c) = ctx() {
                let id = i32::from(u16::try_from(wparam & 0xFFFF).unwrap_or(0));
                let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
                handle_command(c, id, code);
            }
            0
        }
        WM_TIMER => {
            if wparam == TIMER_TRAY_EVENTS {
                if let Some(c) = ctx() {
                    handle_tray_events(c);
                }
            }
            0
        }
        WM_CLOSE => {
            if let Some(c) = ctx() {
                let keep_in_tray = lock_state(&c.state).show_tray_icon;
                if keep_in_tray {
                    c.visible_flag
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    // SAFETY: hide to tray instead of exiting.
                    unsafe {
                        ShowWindow(hwnd, SW_HIDE);
                    }
                    return 0;
                }
            }
            // SAFETY: default close destroys the window and quits the UI process.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            handle_wm_destroy(hwnd);
            0
        }
        // SAFETY: forward unhandled messages to the default window procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe extern "system" fn picker_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_COMMAND => {
            let id = i32::from(u16::try_from(wparam & 0xFFFF).unwrap_or(0));
            let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
            if let Some(c) = ctx() {
                if id == ID_BTN_PICK_CANCEL {
                    // SAFETY: close picker.
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                } else if id == ID_BTN_PICK_ADD || (id == ID_LIST_PICK && code == LBN_DBLCLK_CODE) {
                    let chosen = {
                        let ui = lock_ui(c);
                        // SAFETY: valid listbox HWND.
                        let sel = unsafe { SendMessageW(ui.picker_list, LB_GETCURSEL, 0, 0) };
                        if sel >= 0 {
                            usize::try_from(sel)
                                .ok()
                                .and_then(|i| ui.picker_apps.get(i))
                                .map(|a| a.exe_name.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(exe) = chosen {
                        add_rule_for_exe(c, exe);
                        // SAFETY: close picker after adding.
                        unsafe {
                            DestroyWindow(hwnd);
                        }
                    }
                }
            }
            0
        }
        WM_DESTROY => {
            if let Some(c) = ctx() {
                let mut ui = lock_ui(c);
                ui.picker_hwnd = std::ptr::null_mut();
                ui.picker_list = std::ptr::null_mut();
                ui.picker_apps.clear();
            }
            0
        }
        // SAFETY: default procedure handles remaining picker messages.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn build_main_rules_section(hwnd: HWND, inst: HINSTANCE, font: HFONT, ui: &mut WindowHandles) {
    let _ = add_label(
        hwnd,
        inst,
        "Korumalı Uygulamalar (listede olmayan oyun/uygulamalara dokunulmaz):",
        (16, 178, 532, 18),
        font,
    );
    ui.list_rules = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "LISTBOX",
            text: "",
            style: LBS_NOTIFY.cast_unsigned()
                | LBS_NOINTEGRALHEIGHT.cast_unsigned()
                | WS_VSCROLL
                | WS_BORDER
                | WS_TABSTOP,
            rect: (16, 198, 532, 118),
            id: ID_LIST_RULES,
            font,
        },
    );
    ui.btn_rule_toggle = add_button(
        hwnd,
        inst,
        "Aç / Kapat",
        (16, 322, 86, 28),
        ID_BTN_RULE_TOGGLE,
        font,
    );
    ui.btn_rule_add_running = add_button(
        hwnd,
        inst,
        "+ Çalışan",
        (108, 322, 102, 28),
        ID_BTN_RULE_ADD_RUNNING,
        font,
    );
    ui.btn_rule_add_file = add_button(
        hwnd,
        inst,
        ".exe Seç...",
        (216, 322, 92, 28),
        ID_BTN_RULE_ADD_FILE,
        font,
    );
    ui.btn_rule_presets = add_button(
        hwnd,
        inst,
        "Hızlı Ekle ▾",
        (314, 322, 106, 28),
        ID_BTN_RULE_PRESETS,
        font,
    );
    ui.btn_rule_delete = add_button(
        hwnd,
        inst,
        "Sil",
        (426, 322, 62, 28),
        ID_BTN_RULE_DELETE,
        font,
    );
}

fn build_log_section(
    hwnd: HWND,
    inst: HINSTANCE,
    font: HFONT,
    font_mono: HFONT,
    ui: &mut WindowHandles,
) {
    let _ = add_label(
        hwnd,
        inst,
        "Canlı Günlük / Tanılama (sorun olursa kopyalayıp paylaşın):",
        (16, 362, 532, 18),
        font,
    );
    ui.edit_log = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "EDIT",
            text: "",
            style: ES_MULTILINE.cast_unsigned()
                | ES_READONLY.cast_unsigned()
                | ES_AUTOVSCROLL.cast_unsigned()
                | WS_VSCROLL
                | WS_BORDER,
            rect: (16, 382, 532, 134),
            id: ID_EDIT_LOG,
            font: font_mono,
        },
    );
    ui.btn_copy_log = add_button(
        hwnd,
        inst,
        "Günlüğü Kopyala",
        (16, 522, 144, 28),
        ID_BTN_COPY_LOG,
        font,
    );
    ui.btn_open_logs = add_button(
        hwnd,
        inst,
        "Log Klasörünü Aç",
        (168, 522, 144, 28),
        ID_BTN_OPEN_LOGS,
        font,
    );
    ui.btn_refresh_log = add_button(
        hwnd,
        inst,
        "Yenile",
        (320, 522, 82, 28),
        ID_BTN_REFRESH_LOG,
        font,
    );
}

fn build_top_bar(
    hwnd: HWND,
    inst: HINSTANCE,
    font_normal: HFONT,
    font_bold: HFONT,
    ui: &mut WindowHandles,
) {
    ui.lbl_warning = add_label(hwnd, inst, "", (16, 8, 412, 24), font_normal);
    ui.btn_clean_conflict = add_button(
        hwnd,
        inst,
        "Çakışmayı Çöz",
        (434, 5, 114, 24),
        ID_BTN_CLEAN_CONFLICT,
        font_normal,
    );
    // Hidden until a foreign WinDivert driver conflict is detected.
    // SAFETY: valid child button HWND created above.
    unsafe {
        ShowWindow(ui.btn_clean_conflict, SW_HIDE);
    }
    ui.lbl_status = add_label(
        hwnd,
        inst,
        "Durum: Kontrol ediliyor...",
        (16, 34, 532, 22),
        font_bold,
    );
}

fn build_main_controls(hwnd: HWND, inst: HINSTANCE, ui: &mut WindowHandles) {
    let font_normal = make_font(-13, FW_NORMAL.cast_signed());
    let font_bold = make_font(-14, FW_SEMIBOLD.cast_signed());
    let font_mono = make_font_face("Consolas", -12, FW_NORMAL.cast_signed());

    build_top_bar(hwnd, inst, font_normal, font_bold, ui);
    ui.lbl_metrics = add_label(
        hwnd,
        inst,
        "Değiştirilen: 0 paket   |   Engellenen QUIC: 0   |   Gönderim Hatası: 0",
        (16, 57, 532, 18),
        font_normal,
    );
    ui.btn_install = add_button(
        hwnd,
        inst,
        "Hizmet Olarak Kur",
        (16, 82, 152, 30),
        ID_BTN_INSTALL,
        font_normal,
    );
    ui.btn_uninstall = add_button(
        hwnd,
        inst,
        "Kaldır",
        (176, 82, 82, 30),
        ID_BTN_UNINSTALL,
        font_normal,
    );
    ui.btn_toggle = add_button(
        hwnd,
        inst,
        "Duraklat",
        (266, 82, 122, 30),
        ID_BTN_TOGGLE_ENGINE,
        font_normal,
    );
    ui.btn_autotune = add_button(
        hwnd,
        inst,
        "Auto-Tune Tara",
        (396, 82, 152, 30),
        ID_BTN_AUTOTUNE,
        font_normal,
    );
    ui.lbl_autotune = add_label(
        hwnd,
        inst,
        "Auto-Tune: Hazır",
        (16, 122, 532, 18),
        font_normal,
    );
    ui.bar_autotune = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "msctls_progress32",
            text: "",
            style: 0,
            rect: (16, 144, 532, 18),
            id: 0,
            font: font_normal,
        },
    );
    build_main_rules_section(hwnd, inst, font_normal, ui);
    build_log_section(hwnd, inst, font_normal, font_mono, ui);
    ui.chk_tray = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "BUTTON",
            text: "Sistem tepsisinde simge göster (kapalıysa pencere kapanınca tamamen çıkar)",
            style: BS_AUTOCHECKBOX.cast_unsigned() | WS_TABSTOP,
            rect: (16, 560, 532, 22),
            id: ID_CHK_TRAY,
            font: font_normal,
        },
    );
    let _ = add_label(
        hwnd,
        inst,
        "Not: Kurulum bitince indirdiğiniz Byproc.exe dosyasını silebilirsiniz; hizmet arka planda çalışır.",
        (16, 584, 532, 18),
        font_normal,
    );
    ui.hwnd = hwnd;
    ui.font_normal = font_normal;
    ui.font_bold = font_bold;
    ui.font_mono = font_mono;
}

/// Register classes, create the native management window, and run the
/// blocking `GetMessageW` loop (0% CPU while idle). Returns the window handle
/// address via `on_hwnd` before entering the loop.
pub fn run_window(
    state: Arc<Mutex<UiState>>,
    cmd_tx: Sender<TrayCommand>,
    prefs_path: std::path::PathBuf,
    visible_flag: Arc<std::sync::atomic::AtomicBool>,
    on_hwnd: impl FnOnce(usize),
) -> Result<(), String> {
    // SAFETY: current executable HINSTANCE.
    let inst = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: standard arrow cursor resource.
    let cursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) };

    let main_cls = wide_nul(MAIN_WINDOW_CLASS);
    let pick_cls = wide_nul(PICKER_WINDOW_CLASS);
    let bg_color = usize::try_from(COLOR_BTNFACE + 1).unwrap_or(16);
    let bg_brush = std::ptr::with_exposed_provenance_mut(bg_color);

    // SAFETY: WNDCLASSEXW is POD; zeroed is valid before setting fields.
    let mut wc: WNDCLASSEXW = unsafe { std::mem::zeroed() };
    wc.cbSize = u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0);
    wc.lpfnWndProc = Some(main_wnd_proc);
    wc.hInstance = inst;
    wc.hCursor = cursor;
    wc.hbrBackground = bg_brush;
    wc.lpszClassName = main_cls.as_ptr();
    // SAFETY: class struct initialized with live pointers.
    if unsafe { RegisterClassExW(&raw const wc) } == 0 {
        return Err("ana pencere sınıfı kaydedilemedi".to_string());
    }
    wc.lpfnWndProc = Some(picker_wnd_proc);
    wc.lpszClassName = pick_cls.as_ptr();
    // SAFETY: picker class struct initialized cleanly.
    let _ = unsafe { RegisterClassExW(&raw const wc) };

    let _ = APP_CTX.set(AppContext {
        state,
        cmd_tx,
        prefs_path,
        visible_flag,
        ui: Mutex::new(WindowHandles::default()),
        action_result: Mutex::new(None),
    });
    let Some(c) = ctx() else {
        return Err("uygulama bağlamı başlatılamadı".to_string());
    };
    // SAFETY: query screen width.
    let sx = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    // SAFETY: query screen height.
    let sy = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let (win_w, win_h) = (580, 650);
    let title = wide_nul(&format!("Byproc v{}", env!("CARGO_PKG_VERSION")));
    // SAFETY: registered class, valid instance, NUL-terminated strings.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            main_cls.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE,
            (sx - win_w) / 2,
            (sy - win_h) / 2,
            win_w,
            win_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err("ana pencere oluşturulamadı".to_string());
    }
    {
        let mut ui = lock_ui(c);
        build_main_controls(hwnd, inst, &mut ui);
    }
    on_hwnd(hwnd.expose_provenance());
    render(c);

    // Blocking GetMessageW loop: literally 0% CPU when idle.
    // SAFETY: MSG is plain POD; zeroed is valid.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: msg is live; null hwnd reads this thread's message queue.
        let ret = unsafe { GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) };
        if ret <= 0 {
            break;
        }
        // SAFETY: msg filled by GetMessageW.
        unsafe {
            TranslateMessage(&raw const msg);
        }
        // SAFETY: msg filled by GetMessageW.
        unsafe {
            DispatchMessageW(&raw const msg);
        }
    }
    debug!("GetMessageW loop exited");
    Ok(())
}
