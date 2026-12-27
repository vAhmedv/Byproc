//! Pure-Win32 modern native management window (`Byproc.exe`) + optional tray.
//!
//! Zero-CPU when idle: blocks in `GetMessageW`; the background poll thread
//! posts `WM_APP_REFRESH` only when visible state changes. Uses cohesive
//! double-buffered GDI painting, Per-Monitor V2 DPI scaling, resizable layout,
//! owner-drawn rounded buttons with hover tracking, owner-drawn rule cards,
//! and a deep-navy monospace diagnostic console — with zero extra dependencies.

use crate::state::{
    apply_preset_rule, make_exe_rule_with_profile, quick_presets, toggle_rule_children, BannerTone,
    DriverConflict, RuleRowSummary, UiPrefs, UiState,
};
use crate::sys_ui::{
    copy_to_clipboard, format_conflict_prompt, open_folder, pick_exe_file, pick_save_report_file,
    probe_byproc_service, probe_conflicting_services, probe_driver_conflict, probe_local_files,
    program_data_dir, run_engine_elevated, wide_nul,
};
use crate::theme::{
    self, banner_colors, build_app_icon_rgba, create_hicon_from_rgba, destroy_hicon,
    draw_brand_icon, draw_button_item, draw_card, draw_dot, draw_metric_card, draw_progress_bar,
    draw_round_rect, draw_rule_item, draw_text_line, fill_solid, load_exe_icon, scale,
    ButtonDrawCtx, ButtonKind, IconOwnership, MetricCardSpec, RuleDrawCtx, COL_AMBER, COL_BG,
    COL_CARD, COL_CONSOLE_BG, COL_CONSOLE_FG, COL_DANGER, COL_INK, COL_INK_MUTED, COL_PRIMARY,
    COL_PRIMARY_BORDER, COL_PRIMARY_SOFT, COL_SUCCESS, COL_SUCCESS_BORDER, COL_SUCCESS_DARK,
    COL_SUCCESS_SOFT,
};
use crate::TrayCommand;
use byproc_core::{AppConfig, RunningApp};
use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::{debug, info};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, EndPaint, InvalidateRect, SelectObject, SetBkColor, SetTextColor,
    DEFAULT_CHARSET, DEFAULT_PITCH, DEFAULT_QUALITY, DT_CENTER, DT_LEFT, DT_RIGHT, FF_DONTCARE,
    FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    SRCCOPY,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, EM_SCROLLCARET, EM_SETMARGINS, EM_SETSEL, MEASUREITEMSTRUCT, ODS_SELECTED,
    WM_MOUSELEAVE,
};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DestroyWindow, DispatchMessageW, FindWindowW, GetClientRect, GetMessageW, GetSystemMetrics,
    GetWindowRect, IsDialogMessageW, KillTimer, LoadCursorW, MessageBoxW, MoveWindow, PostMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TrackPopupMenu, TranslateMessage,
    BM_SETCHECK, BN_CLICKED, BS_CHECKBOX, BS_OWNERDRAW, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY,
    GWLP_WNDPROC, HICON, HMENU, ICON_BIG, ICON_SMALL, IDCANCEL, IDC_ARROW, IDNO, IDYES, LBN_DBLCLK,
    LBN_SELCHANGE, LBS_HASSTRINGS, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, LBS_OWNERDRAWFIXED,
    LB_ADDSTRING, LB_ERR, LB_GETCURSEL, LB_GETTOPINDEX, LB_RESETCONTENT, LB_SETCURSEL,
    LB_SETITEMHEIGHT, LB_SETTOPINDEX, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK,
    MB_YESNO, MB_YESNOCANCEL, MF_CHECKED, MF_GRAYED, MF_STRING, MINMAXINFO, MSG, SM_CXICON,
    SM_CXSCREEN, SM_CXSMICON, SM_CYSCREEN, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_RESTORE,
    SW_SHOW, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_TOPALIGN, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE,
    WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_MEASUREITEM, WM_MOUSEMOVE, WM_PAINT,
    WM_SETFONT, WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSEXW, WNDPROC, WS_BORDER, WS_CAPTION,
    WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_OVERLAPPED, WS_OVERLAPPEDWINDOW, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

pub const MAIN_WINDOW_CLASS: &str = "ByprocMainWindow";
const PICKER_WINDOW_CLASS: &str = "ByprocPickerWindow";

pub const WM_APP_REFRESH: u32 = WM_APP + 1;
pub const WM_APP_PICKER_READY: u32 = WM_APP + 2;
pub const WM_APP_ACTION_DONE: u32 = WM_APP + 3;

const TIMER_TRAY_EVENTS: usize = 1;
const EC_LEFTMARGIN_FLAG: usize = 0x0001;
const EC_RIGHTMARGIN_FLAG: usize = 0x0002;

// Logical (96-DPI) client dimensions.
const LOGICAL_WIN_W: i32 = 720;
const LOGICAL_WIN_H: i32 = 700;
const LOGICAL_MIN_W: i32 = 640;
const LOGICAL_MIN_H: i32 = 600;
const LOGICAL_PICKER_W: i32 = 430;
const LOGICAL_PICKER_H: i32 = 380;
const RULE_ROW_HEIGHT: i32 = 46;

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
const ID_BTN_RULE_CHILDREN: i32 = 117;
const ID_BTN_RULE_TUNE: i32 = 118;
const ID_CHK_AUTOSCROLL: i32 = 119;
const ID_BTN_SAVE_LOG: i32 = 120;
const ID_CHK_DIAG_LOG: i32 = 121;
const ID_BTN_PICK_ADD: i32 = 201;
const ID_BTN_PICK_CANCEL: i32 = 202;
const ID_LIST_PICK: i32 = 203;
const ID_BTN_PICK_REFRESH: i32 = 204;
const DIALOG_ID_OK: i32 = 1;
const DIALOG_ID_CANCEL: i32 = 2;

const BST_CHECKED_VAL: usize = 1;
const BST_UNCHECKED_VAL: usize = 0;

#[derive(Debug, Clone)]
enum TrayMenuAction {
    OpenWindow,
    ToggleEngine,
    RunAutoTune,
    ExitUi,
}

#[derive(Default, Clone, Copy)]
struct Layout {
    client_w: i32,
    client_h: i32,
    header_rect: RECT,
    banner_rect: RECT,
    show_banner: bool,
    metric_rects: [RECT; 3],
    tune_card: RECT,
    tune_bar: RECT,
    rules_card: RECT,
    logs_card: RECT,
}

struct FontSet {
    normal: HFONT,
    small: HFONT,
    bold: HFONT,
    title: HFONT,
    kpi: HFONT,
    mono: HFONT,
}

impl Default for FontSet {
    fn default() -> Self {
        Self {
            normal: std::ptr::null_mut(),
            small: std::ptr::null_mut(),
            bold: std::ptr::null_mut(),
            title: std::ptr::null_mut(),
            kpi: std::ptr::null_mut(),
            mono: std::ptr::null_mut(),
        }
    }
}

impl FontSet {
    fn create(dpi: u32) -> Self {
        Self {
            normal: make_font(-scale(13, dpi), FW_NORMAL.cast_signed()),
            small: make_font(-scale(11, dpi), FW_NORMAL.cast_signed()),
            bold: make_font(-scale(13, dpi), FW_SEMIBOLD.cast_signed()),
            title: make_font(-scale(20, dpi), FW_BOLD.cast_signed()),
            kpi: make_font(-scale(19, dpi), FW_BOLD.cast_signed()),
            mono: make_font_face("Consolas", -scale(12, dpi), FW_NORMAL.cast_signed()),
        }
    }

    fn destroy(&mut self) {
        for f in [
            &mut self.normal,
            &mut self.small,
            &mut self.bold,
            &mut self.title,
            &mut self.kpi,
            &mut self.mono,
        ] {
            if !f.is_null() {
                let obj: HGDIOBJ = (*f).cast();
                // SAFETY: font created by `CreateFontW` and no longer selected.
                unsafe {
                    DeleteObject(obj);
                }
                *f = std::ptr::null_mut();
            }
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum TrayIconTone {
    #[default]
    Idle,
    Running,
    Paused,
}

struct WindowHandles {
    hwnd: HWND,
    dpi: u32,
    layout: Layout,
    fonts: FontSet,
    brush_bg: HBRUSH,
    brush_card: HBRUSH,
    brush_console: HBRUSH,
    icon_big: HICON,
    icon_small: HICON,
    icon_badge: HICON,
    // Child controls
    btn_clean_conflict: HWND,
    btn_install: HWND,
    btn_uninstall: HWND,
    btn_toggle: HWND,
    btn_autotune: HWND,
    list_rules: HWND,
    btn_rule_toggle: HWND,
    btn_rule_children: HWND,
    btn_rule_tune: HWND,
    btn_rule_add_running: HWND,
    btn_rule_add_file: HWND,
    btn_rule_presets: HWND,
    btn_rule_delete: HWND,
    edit_log: HWND,
    btn_copy_log: HWND,
    btn_save_log: HWND,
    btn_open_logs: HWND,
    btn_refresh_log: HWND,
    chk_autoscroll: HWND,
    chk_tray: HWND,
    chk_diag_log: HWND,
    // Picker window controls
    picker_hwnd: HWND,
    picker_list: HWND,
    picker_btn_add: HWND,
    picker_btn_refresh: HWND,
    picker_btn_cancel: HWND,
    picker_apps: Vec<RunningApp>,
    // Owner-draw button subclass + hover tracking
    orig_btn_procs: HashMap<usize, WNDPROC>,
    button_texts: HashMap<i32, String>,
    button_kinds: HashMap<i32, ButtonKind>,
    hovered_btn: usize,
    // Diff caches to avoid flicker
    cached_rows: Vec<RuleRowSummary>,
    last_log_text: String,
    // Optional tray
    tray: Option<TrayIcon>,
    tray_tone: TrayIconTone,
    tray_actions: HashMap<MenuId, TrayMenuAction>,
    tray_timer_active: bool,
    busy: bool,
}

impl Default for WindowHandles {
    fn default() -> Self {
        Self {
            hwnd: std::ptr::null_mut(),
            dpi: 96,
            layout: Layout::default(),
            fonts: FontSet::default(),
            brush_bg: std::ptr::null_mut(),
            brush_card: std::ptr::null_mut(),
            brush_console: std::ptr::null_mut(),
            icon_big: std::ptr::null_mut(),
            icon_small: std::ptr::null_mut(),
            icon_badge: std::ptr::null_mut(),
            btn_clean_conflict: std::ptr::null_mut(),
            btn_install: std::ptr::null_mut(),
            btn_uninstall: std::ptr::null_mut(),
            btn_toggle: std::ptr::null_mut(),
            btn_autotune: std::ptr::null_mut(),
            list_rules: std::ptr::null_mut(),
            btn_rule_toggle: std::ptr::null_mut(),
            btn_rule_children: std::ptr::null_mut(),
            btn_rule_tune: std::ptr::null_mut(),
            btn_rule_add_running: std::ptr::null_mut(),
            btn_rule_add_file: std::ptr::null_mut(),
            btn_rule_presets: std::ptr::null_mut(),
            btn_rule_delete: std::ptr::null_mut(),
            edit_log: std::ptr::null_mut(),
            btn_copy_log: std::ptr::null_mut(),
            btn_save_log: std::ptr::null_mut(),
            btn_open_logs: std::ptr::null_mut(),
            btn_refresh_log: std::ptr::null_mut(),
            chk_autoscroll: std::ptr::null_mut(),
            chk_tray: std::ptr::null_mut(),
            chk_diag_log: std::ptr::null_mut(),
            picker_hwnd: std::ptr::null_mut(),
            picker_list: std::ptr::null_mut(),
            picker_btn_add: std::ptr::null_mut(),
            picker_btn_refresh: std::ptr::null_mut(),
            picker_btn_cancel: std::ptr::null_mut(),
            picker_apps: Vec::new(),
            orig_btn_procs: HashMap::new(),
            button_texts: HashMap::new(),
            button_kinds: HashMap::new(),
            hovered_btn: 0,
            cached_rows: Vec::new(),
            last_log_text: String::new(),
            tray: None,
            tray_tone: TrayIconTone::Idle,
            tray_actions: HashMap::new(),
            tray_timer_active: false,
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
    current_dpi: std::sync::atomic::AtomicU32,
    // Lock-free handles for WM_CTLCOLOR* so synchronous repaints never miss a brush.
    edit_log_hwnd: std::sync::atomic::AtomicUsize,
    chk_autoscroll_hwnd: std::sync::atomic::AtomicUsize,
    brush_bg_addr: std::sync::atomic::AtomicUsize,
    brush_card_addr: std::sync::atomic::AtomicUsize,
    brush_console_addr: std::sync::atomic::AtomicUsize,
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

fn query_dpi(hwnd: HWND) -> u32 {
    // SAFETY: GetDpiForWindow returns 96 on fallback or current monitor DPI.
    let d = unsafe { GetDpiForWindow(hwnd) };
    if d == 0 {
        96
    } else {
        d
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

fn set_btn(ui: &mut WindowHandles, id: i32, hwnd: HWND, text: &str, kind: ButtonKind) {
    let changed_text = ui.button_texts.get(&id).is_none_or(|cur| cur != text);
    let changed_kind = ui.button_kinds.get(&id).is_none_or(|cur| *cur != kind);
    if changed_text {
        ui.button_texts.insert(id, text.to_string());
        let w = wide_nul(text);
        // SAFETY: hwnd is a valid child button; w is NUL-terminated.
        unsafe {
            SetWindowTextW(hwnd, w.as_ptr());
        }
    }
    if changed_kind {
        ui.button_kinds.insert(id, kind);
    }
    if (changed_text || changed_kind) && !hwnd.is_null() {
        // SAFETY: request repaint for owner-drawn button.
        unsafe {
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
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

fn move_ctl(hwnd: HWND, x: i32, y: i32, w: i32, h: i32) {
    if !hwnd.is_null() {
        // Defer repainting until after `ui` mutex is released so synchronous
        // WM_DRAWITEM calls never hit `try_lock() -> Err` and leave buttons sliced.
        // SAFETY: valid child control HWND; repositions inside parent client area.
        unsafe {
            MoveWindow(hwnd, x, y, w.max(0), h.max(0), 0);
        }
    }
}

fn repaint_children(ctls: &[HWND]) {
    for &ctl in ctls {
        if !ctl.is_null() {
            // SAFETY: valid child control HWND; queued repaint outside `ui` mutex.
            unsafe {
                InvalidateRect(ctl, std::ptr::null(), 1);
            }
        }
    }
}

fn collect_layout_children(ui: &WindowHandles) -> [HWND; 20] {
    [
        ui.btn_clean_conflict,
        ui.btn_install,
        ui.btn_uninstall,
        ui.btn_toggle,
        ui.btn_autotune,
        ui.list_rules,
        ui.btn_rule_toggle,
        ui.btn_rule_children,
        ui.btn_rule_tune,
        ui.btn_rule_add_running,
        ui.btn_rule_add_file,
        ui.btn_rule_presets,
        ui.btn_rule_delete,
        ui.edit_log,
        ui.chk_autoscroll,
        ui.btn_copy_log,
        ui.btn_save_log,
        ui.btn_open_logs,
        ui.btn_refresh_log,
        ui.chk_diag_log,
    ]
}

fn invalidate_all(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: marks client area dirty for double-buffered WM_PAINT.
        unsafe {
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
    }
}

fn delete_brush(brush: &mut HBRUSH) {
    if !brush.is_null() {
        let obj: HGDIOBJ = (*brush).cast();
        // SAFETY: brush allocated by `CreateSolidBrush`.
        unsafe {
            DeleteObject(obj);
        }
        *brush = std::ptr::null_mut();
    }
}

#[derive(Clone, Copy)]
struct ChildSpec<'a> {
    class: &'a str,
    text: &'a str,
    style: u32,
    id: i32,
    font: HFONT,
}

fn add_child(parent: HWND, inst: HINSTANCE, spec: ChildSpec<'_>) -> HWND {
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
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | spec.style,
            0,
            0,
            10,
            10,
            parent,
            menu_id,
            inst,
            std::ptr::null(),
        )
    };
    apply_font(hwnd, spec.font);
    hwnd
}

/// Subclass procedure for owner-drawn buttons to give smooth hover feedback.
unsafe extern "system" fn hover_btn_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let orig = ctx().and_then(|c| {
        let key = hwnd.expose_provenance();
        let Ok(mut ui) = c.ui.try_lock() else {
            return None;
        };
        match msg {
            WM_MOUSEMOVE if ui.hovered_btn != key => {
                ui.hovered_btn = key;
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: u32::try_from(std::mem::size_of::<TRACKMOUSEEVENT>()).unwrap_or(0),
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                // SAFETY: valid live child HWND and initialized TRACKMOUSEEVENT.
                unsafe {
                    TrackMouseEvent(&raw mut tme);
                }
                // SAFETY: repaint hovered button.
                unsafe {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            WM_MOUSELEAVE if ui.hovered_btn == key => {
                ui.hovered_btn = 0;
                // SAFETY: repaint unhovered button.
                unsafe {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            _ => {}
        }
        ui.orig_btn_procs.get(&key).copied()
    });
    if let Some(proc_fn) = orig {
        // SAFETY: forwarding to original BUTTON window procedure.
        return unsafe { CallWindowProcW(proc_fn, hwnd, msg, wparam, lparam) };
    }
    // SAFETY: fallback default window procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn add_owner_btn(
    parent: HWND,
    inst: HINSTANCE,
    ui: &mut WindowHandles,
    id: i32,
    text: &str,
    kind: ButtonKind,
    font: HFONT,
) -> HWND {
    let hwnd = add_child(
        parent,
        inst,
        ChildSpec {
            class: "BUTTON",
            text,
            style: BS_OWNERDRAW.cast_unsigned() | WS_TABSTOP,
            id,
            font,
        },
    );
    ui.button_texts.insert(id, text.to_string());
    ui.button_kinds.insert(id, kind);
    if !hwnd.is_null() {
        let new_proc: WNDPROC = Some(hover_btn_proc);
        #[expect(
            clippy::as_conversions,
            reason = "Win32 GWLP_WNDPROC requires passing a function pointer as integer"
        )]
        let new_ptr = new_proc.map_or(0, |f| f as usize);
        let new_isize = isize::try_from(new_ptr).unwrap_or(0);
        // SAFETY: subclassing our own child BUTTON HWND.
        let prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, new_isize) };
        let prev_proc: WNDPROC = if prev == 0 {
            None
        } else {
            let ptr = usize::try_from(prev).unwrap_or(0);
            // SAFETY: value returned by SetWindowLongPtrW(GWLP_WNDPROC) is a valid WNDPROC.
            Some(unsafe {
                std::mem::transmute::<
                    usize,
                    unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                >(ptr)
            })
        };
        ui.orig_btn_procs
            .insert(hwnd.expose_provenance(), prev_proc);
    }
    hwnd
}

fn lb_add_string(hwnd: HWND, text: &str) {
    let wide = wide_nul(text);
    let lparam = isize::try_from(wide.as_ptr().expose_provenance()).unwrap_or(0);
    // SAFETY: valid listbox HWND and live NUL-terminated UTF-16 string.
    unsafe {
        SendMessageW(hwnd, LB_ADDSTRING, 0, lparam);
    }
}

fn tray_status_dot(tone: TrayIconTone) -> Option<[u8; 4]> {
    match tone {
        TrayIconTone::Running => Some([16, 185, 129, 255]),
        TrayIconTone::Paused => Some([217, 119, 6, 255]),
        TrayIconTone::Idle => None,
    }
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

    let tune = MenuItem::new(
        "Auto-Tune Tara",
        state.connected && !state.autotune_running,
        None,
    );
    actions.insert(tune.id().clone(), TrayMenuAction::RunAutoTune);
    let _ = menu.append(&tune);

    let _ = menu.append(&PredefinedMenuItem::separator());
    let exit = MenuItem::new("Arayüzden Çık (Hizmet Çalışır)", true, None);
    actions.insert(exit.id().clone(), TrayMenuAction::ExitUi);
    let _ = menu.append(&exit);
    (menu, actions)
}

fn sync_tray(ui: &mut WindowHandles, state: &UiState) {
    if state.show_tray_icon {
        let tone = if !state.connected {
            TrayIconTone::Idle
        } else if state.paused {
            TrayIconTone::Paused
        } else {
            TrayIconTone::Running
        };
        let (menu, actions) = build_tray_menu(state);
        if let Some(tray) = ui.tray.as_ref() {
            tray.set_menu(Some(Box::new(menu)));
            let _ = tray.set_tooltip(Some(state.status_text()));
            if ui.tray_tone != tone {
                if let Ok(icon) =
                    Icon::from_rgba(build_app_icon_rgba(32, tray_status_dot(tone)), 32, 32)
                {
                    let _ = tray.set_icon(Some(icon));
                }
                ui.tray_tone = tone;
            }
        } else if let Ok(icon) =
            Icon::from_rgba(build_app_icon_rgba(32, tray_status_dot(tone)), 32, 32)
        {
            if let Ok(tray) = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(state.status_text())
                .with_icon(icon)
                .with_menu_on_left_click(true)
                .build()
            {
                ui.tray = Some(tray);
                ui.tray_tone = tone;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum BannerMode {
    Hidden,
    Shown,
}

fn layout_rules_and_logs(
    ui: &mut WindowHandles,
    pad: i32,
    inner_w: i32,
    top_y: i32,
    footer_y: i32,
    gap: i32,
) {
    let d = ui.dpi;
    let avail = (footer_y - scale(10, d) - top_y - gap).max(scale(260, d));
    let rules_h = (avail * 47 / 100).max(scale(165, d));
    let logs_h = (avail - rules_h).max(scale(130, d));
    ui.layout.rules_card = RECT {
        left: pad,
        top: top_y,
        right: pad + inner_w,
        bottom: top_y + rules_h,
    };
    let card_pad = scale(12, d);
    let list_y = top_y + scale(34, d);
    let rule_btn_h = scale(28, d);
    let rule_btn_y = ui.layout.rules_card.bottom - card_pad - rule_btn_h;
    let list_h = (rule_btn_y - scale(8, d) - list_y).max(scale(48, d));
    move_ctl(
        ui.list_rules,
        pad + card_pad,
        list_y,
        inner_w - card_pad * 2,
        list_h,
    );

    let tb_w = inner_w - card_pad * 2;
    let tb_gap = scale(6, d);
    let widths = [
        scale(78, d),
        scale(52, d),
        scale(56, d),
        scale(86, d),
        scale(78, d),
        scale(94, d),
        scale(48, d),
    ];
    let used: i32 = widths.iter().sum::<i32>() + tb_gap * 6;
    let extra = ((tb_w - used).max(0)) / 7;
    let mut rx = pad + card_pad;
    let rule_btns = [
        ui.btn_rule_toggle,
        ui.btn_rule_children,
        ui.btn_rule_tune,
        ui.btn_rule_add_running,
        ui.btn_rule_add_file,
        ui.btn_rule_presets,
        ui.btn_rule_delete,
    ];
    for (i, btn) in rule_btns.iter().enumerate() {
        let w = if i == rule_btns.len() - 1 {
            (pad + card_pad + tb_w - rx).max(widths[i])
        } else {
            widths[i] + extra
        };
        move_ctl(*btn, rx, rule_btn_y, w, rule_btn_h);
        rx += w + tb_gap;
    }

    let ly = ui.layout.rules_card.bottom + gap;
    ui.layout.logs_card = RECT {
        left: pad,
        top: ly,
        right: pad + inner_w,
        bottom: ly + logs_h,
    };
    let lh_y = ly + scale(7, d);
    let lbtn_h = scale(24, d);
    let lbtn_gap = scale(5, d);
    let mut lx = ui.layout.logs_card.right - card_pad;
    for (ctl, w) in [
        (ui.btn_refresh_log, scale(54, d)),
        (ui.btn_open_logs, scale(52, d)),
        (ui.btn_save_log, scale(84, d)),
        (ui.btn_copy_log, scale(66, d)),
    ] {
        lx -= w;
        move_ctl(ctl, lx, lh_y, w, lbtn_h);
        lx -= lbtn_gap;
    }
    let w_auto = scale(112, d);
    lx -= w_auto + scale(4, d);
    move_ctl(ui.chk_autoscroll, lx, lh_y, w_auto, lbtn_h);

    let edit_y = ly + scale(37, d);
    let edit_h = (ui.layout.logs_card.bottom - card_pad - edit_y).max(scale(50, d));
    move_ctl(
        ui.edit_log,
        pad + card_pad,
        edit_y,
        inner_w - card_pad * 2,
        edit_h,
    );
    let margin = usize::try_from(scale(8, d)).unwrap_or(8);
    let margins = (margin << 16) | margin;
    // SAFETY: valid EDIT HWND; sets left/right inner text padding.
    unsafe {
        SendMessageW(
            ui.edit_log,
            EM_SETMARGINS,
            EC_LEFTMARGIN_FLAG | EC_RIGHTMARGIN_FLAG,
            isize::try_from(margins).unwrap_or(0),
        );
    }
}

fn compute_layout(ui: &mut WindowHandles, client_w: i32, client_h: i32, banner: BannerMode) {
    let d = ui.dpi;
    let pad = scale(16, d);
    let gap = scale(10, d);
    let inner_w = (client_w - pad * 2).max(200);
    let mut y = scale(14, d);

    let header_h = scale(42, d);
    ui.layout.header_rect = RECT {
        left: pad,
        top: y,
        right: pad + inner_w,
        bottom: y + header_h,
    };
    y += header_h + scale(10, d);

    let show_banner = matches!(banner, BannerMode::Shown);
    ui.layout.show_banner = show_banner;
    if show_banner {
        let banner_h = scale(36, d);
        ui.layout.banner_rect = RECT {
            left: pad,
            top: y,
            right: pad + inner_w,
            bottom: y + banner_h,
        };
        let btn_w = scale(116, d);
        let btn_h = scale(26, d);
        move_ctl(
            ui.btn_clean_conflict,
            pad + inner_w - btn_w - scale(8, d),
            y + (banner_h - btn_h) / 2,
            btn_w,
            btn_h,
        );
        y += banner_h + gap;
    }

    let card_h = scale(68, d);
    let metric_w = (inner_w - gap * 2) / 3;
    for i in 0..3 {
        let x = pad + i32::try_from(i).unwrap_or(0) * (metric_w + gap);
        let right = if i == 2 { pad + inner_w } else { x + metric_w };
        ui.layout.metric_rects[i] = RECT {
            left: x,
            top: y,
            right,
            bottom: y + card_h,
        };
    }
    y += card_h + gap;

    let act_h = scale(34, d);
    let w_install = (inner_w * 30 / 100).max(scale(148, d));
    let w_uninstall = scale(86, d);
    let w_toggle = (inner_w * 20 / 100).max(scale(108, d));
    let w_tune = (inner_w - w_install - w_uninstall - w_toggle - gap * 3).max(scale(128, d));
    let mut bx = pad;
    for (ctl, w) in [
        (ui.btn_install, w_install),
        (ui.btn_uninstall, w_uninstall),
        (ui.btn_toggle, w_toggle),
        (ui.btn_autotune, w_tune),
    ] {
        move_ctl(ctl, bx, y, w, act_h);
        bx += w + gap;
    }
    y += act_h + gap;

    let tune_h = scale(50, d);
    ui.layout.tune_card = RECT {
        left: pad,
        top: y,
        right: pad + inner_w,
        bottom: y + tune_h,
    };
    ui.layout.tune_bar = RECT {
        left: pad + scale(12, d),
        top: y + scale(31, d),
        right: pad + inner_w - scale(12, d),
        bottom: y + scale(40, d),
    };
    y += tune_h + gap;

    let footer_h = scale(24, d);
    let hint_h = scale(16, d);
    let footer_y = (client_h - scale(8, d) - hint_h - footer_h).max(y + scale(180, d));
    move_ctl(ui.chk_tray, pad, footer_y, scale(206, d), footer_h);
    let diag_x = pad + scale(216, d);
    let diag_w = (pad + inner_w - diag_x).max(scale(220, d));
    move_ctl(ui.chk_diag_log, diag_x, footer_y, diag_w, footer_h);
    layout_rules_and_logs(ui, pad, inner_w, y, footer_y, gap);
    ui.layout.client_w = client_w;
    ui.layout.client_h = client_h;
}

fn paint_status_pill(hdc: HDC, ui: &WindowHandles, snapshot: &UiState, hr: &RECT) {
    let d = ui.dpi;
    let pill_text = snapshot.status_pill_text();
    let (pill_bg, pill_border, pill_dot, pill_text_col) = if !snapshot.connected {
        (
            COL_CARD,
            theme::COL_CARD_BORDER,
            COL_INK_MUTED,
            COL_INK_MUTED,
        )
    } else if snapshot.paused {
        (
            theme::COL_AMBER_SOFT,
            theme::COL_AMBER_BORDER,
            COL_AMBER,
            theme::rgb(146, 64, 14),
        )
    } else if snapshot.autotune_running {
        (
            COL_PRIMARY_SOFT,
            COL_PRIMARY_BORDER,
            COL_PRIMARY,
            COL_PRIMARY,
        )
    } else {
        (
            COL_SUCCESS_SOFT,
            COL_SUCCESS_BORDER,
            COL_SUCCESS,
            COL_SUCCESS_DARK,
        )
    };
    let pill_w = i32::try_from(pill_text.chars().count())
        .unwrap_or(10)
        .saturating_mul(scale(7, d))
        .saturating_add(scale(38, d))
        .clamp(scale(130, d), scale(260, d));
    let pill_h = scale(28, d);
    let pill_r = RECT {
        left: hr.right - pill_w,
        top: hr.top + (hr.bottom - hr.top - pill_h) / 2,
        right: hr.right,
        bottom: hr.top + (hr.bottom - hr.top - pill_h) / 2 + pill_h,
    };
    draw_round_rect(hdc, &pill_r, pill_h / 2, pill_bg, Some(pill_border));
    let dot_sz = scale(8, d);
    let dot_r = RECT {
        left: pill_r.left + scale(11, d),
        top: pill_r.top + (pill_h - dot_sz) / 2,
        right: pill_r.left + scale(11, d) + dot_sz,
        bottom: pill_r.top + i32::midpoint(pill_h, dot_sz),
    };
    draw_dot(hdc, &dot_r, pill_dot);
    let pt_r = RECT {
        left: dot_r.right + scale(6, d),
        top: pill_r.top,
        right: pill_r.right - scale(10, d),
        bottom: pill_r.bottom,
    };
    draw_text_line(
        hdc,
        &pt_r,
        &pill_text,
        pill_text_col,
        ui.fonts.bold,
        DT_LEFT,
    );
}

fn paint_header(hdc: HDC, ui: &WindowHandles, snapshot: &UiState) {
    let d = ui.dpi;
    let hr = ui.layout.header_rect;
    let badge_sz = scale(36, d);
    let badge_r = RECT {
        left: hr.left,
        top: hr.top + (hr.bottom - hr.top - badge_sz) / 2,
        right: hr.left + badge_sz,
        bottom: hr.top + (hr.bottom - hr.top - badge_sz) / 2 + badge_sz,
    };
    let accent = if !snapshot.connected {
        COL_PRIMARY
    } else if snapshot.paused {
        COL_AMBER
    } else {
        COL_SUCCESS_DARK
    };
    draw_brand_icon(hdc, &badge_r, ui.icon_badge, accent, d);

    let title_r = RECT {
        left: badge_r.right + scale(12, d),
        top: hr.top + scale(1, d),
        right: badge_r.right + scale(96, d),
        bottom: hr.top + scale(26, d),
    };
    draw_text_line(hdc, &title_r, "Byproc", COL_INK, ui.fonts.title, DT_LEFT);

    let ver_r = RECT {
        left: badge_r.right + scale(88, d),
        top: hr.top + scale(6, d),
        right: badge_r.right + scale(142, d),
        bottom: hr.top + scale(22, d),
    };
    draw_round_rect(
        hdc,
        &ver_r,
        scale(4, d),
        COL_PRIMARY_SOFT,
        Some(COL_PRIMARY_BORDER),
    );
    draw_text_line(
        hdc,
        &ver_r,
        &format!("v{}", snapshot.ui_version),
        COL_PRIMARY,
        ui.fonts.small,
        DT_CENTER,
    );

    let sub_r = RECT {
        left: badge_r.right + scale(12, d),
        top: hr.top + scale(24, d),
        right: hr.right - scale(250, d),
        bottom: hr.bottom,
    };
    draw_text_line(
        hdc,
        &sub_r,
        "Sadece seçili uygulamalar · oyunlara sıfır dokunuş",
        COL_INK_MUTED,
        ui.fonts.small,
        DT_LEFT,
    );
    paint_status_pill(hdc, ui, snapshot, &hr);
}

fn paint_banner(hdc: HDC, ui: &WindowHandles, snapshot: &UiState) {
    let d = ui.dpi;
    let (tone, banner_text) = snapshot.warning_banner();
    if !ui.layout.show_banner || tone == BannerTone::None {
        return;
    }
    let br = ui.layout.banner_rect;
    let (bg, border, acc, fg) = banner_colors(tone);
    draw_round_rect(hdc, &br, scale(6, d), bg, Some(border));
    let bar = RECT {
        left: br.left + 1,
        top: br.top + scale(4, d),
        right: br.left + scale(5, d),
        bottom: br.bottom - scale(4, d),
    };
    draw_round_rect(hdc, &bar, scale(2, d), acc, None);
    let has_conflict = matches!(
        snapshot.driver_conflict,
        DriverConflict::ForeignDriver { .. }
    );
    let right_reserve = if has_conflict {
        scale(134, d)
    } else {
        scale(12, d)
    };
    let tr = RECT {
        left: br.left + scale(13, d),
        top: br.top,
        right: br.right - right_reserve,
        bottom: br.bottom,
    };
    draw_text_line(hdc, &tr, &banner_text, fg, ui.fonts.normal, DT_LEFT);
}

fn paint_metrics_and_tune(hdc: HDC, ui: &WindowHandles, snapshot: &UiState) {
    let d = ui.dpi;
    let (dns_val, dns_sub) = snapshot.dns_label();
    let dns_col = match snapshot.dns_status.as_str() {
        "clean" => COL_SUCCESS_DARK,
        "auto_doh_active" | "force_doh" => COL_PRIMARY,
        _ => COL_INK,
    };
    let mod_val = snapshot.total_modified.to_string();
    let mod_sub = format!("{} aktif kural", snapshot.active_rules);
    let qf_val = format!(
        "{} / {}",
        snapshot.total_quic_dropped, snapshot.total_send_failures
    );
    let qf_col = if snapshot.total_send_failures > 0 {
        COL_DANGER
    } else {
        COL_INK
    };

    let cards = [
        MetricCardSpec {
            rect: &ui.layout.metric_rects[0],
            label: "DEĞİŞTİRİLEN PAKET",
            value: &mod_val,
            value_color: COL_INK,
            sub: &mod_sub,
            font_small: ui.fonts.small,
            font_value: ui.fonts.kpi,
            dpi: d,
        },
        MetricCardSpec {
            rect: &ui.layout.metric_rects[1],
            label: "DNS DURUMU",
            value: dns_val,
            value_color: dns_col,
            sub: dns_sub,
            font_small: ui.fonts.small,
            font_value: ui.fonts.kpi,
            dpi: d,
        },
        MetricCardSpec {
            rect: &ui.layout.metric_rects[2],
            label: "QUIC / HATA",
            value: &qf_val,
            value_color: qf_col,
            sub: "engellenen QUIC · gönderim hatası",
            font_small: ui.fonts.small,
            font_value: ui.fonts.kpi,
            dpi: d,
        },
    ];
    for card in &cards {
        draw_metric_card(hdc, card);
    }

    let tc = ui.layout.tune_card;
    draw_card(hdc, &tc, d);
    let total = snapshot.autotune_total.max(1);
    let (percent, bar_col, right_label) = if snapshot.autotune_running {
        let step = snapshot.autotune_step.min(total);
        let pct = u32::try_from((step.saturating_mul(100)) / total)
            .unwrap_or(0)
            .max(6);
        (
            pct,
            COL_PRIMARY,
            format!("{step}/{total} · {} ms", snapshot.autotune_elapsed_ms),
        )
    } else if !snapshot.active_profile_name.is_empty() {
        (100, COL_SUCCESS, "hazır".to_string())
    } else {
        (0, COL_AMBER, "beklemede".to_string())
    };
    let tr = RECT {
        left: tc.left + scale(12, d),
        top: tc.top + scale(7, d),
        right: tc.right - scale(112, d),
        bottom: tc.top + scale(26, d),
    };
    draw_text_line(
        hdc,
        &tr,
        &snapshot.autotune_status_line(),
        COL_INK,
        ui.fonts.bold,
        DT_LEFT,
    );
    let rr = RECT {
        left: tc.right - scale(110, d),
        top: tc.top + scale(7, d),
        right: tc.right - scale(12, d),
        bottom: tc.top + scale(26, d),
    };
    draw_text_line(
        hdc,
        &rr,
        &right_label,
        COL_INK_MUTED,
        ui.fonts.small,
        DT_RIGHT,
    );
    draw_progress_bar(hdc, &ui.layout.tune_bar, percent, bar_col, d);
}

fn paint_main_surface(hdc: HDC, ui: &WindowHandles, snapshot: &UiState) {
    let d = ui.dpi;
    let full = RECT {
        left: 0,
        top: 0,
        right: ui.layout.client_w,
        bottom: ui.layout.client_h,
    };
    fill_solid(hdc, &full, COL_BG);
    paint_header(hdc, ui, snapshot);
    paint_banner(hdc, ui, snapshot);
    paint_metrics_and_tune(hdc, ui, snapshot);

    let rc = ui.layout.rules_card;
    draw_card(hdc, &rc, d);
    let rt = RECT {
        left: rc.left + scale(12, d),
        top: rc.top + scale(8, d),
        right: rc.left + scale(210, d),
        bottom: rc.top + scale(28, d),
    };
    draw_text_line(
        hdc,
        &rt,
        "Korumalı Uygulamalar",
        COL_INK,
        ui.fonts.bold,
        DT_LEFT,
    );
    let rcnt = RECT {
        left: rc.right - scale(260, d),
        top: rc.top + scale(9, d),
        right: rc.right - scale(12, d),
        bottom: rc.top + scale(27, d),
    };
    draw_text_line(
        hdc,
        &rcnt,
        &format!("{} kural · çift tık: aç/kapat", snapshot.config.rules.len()),
        COL_INK_MUTED,
        ui.fonts.small,
        DT_RIGHT,
    );

    let lc = ui.layout.logs_card;
    draw_card(hdc, &lc, d);
    let lt = RECT {
        left: lc.left + scale(12, d),
        top: lc.top + scale(8, d),
        right: lc.left + scale(200, d),
        bottom: lc.top + scale(28, d),
    };
    draw_text_line(
        hdc,
        &lt,
        "Canlı Günlük / Tanılama",
        COL_INK,
        ui.fonts.bold,
        DT_LEFT,
    );

    let hint_r = RECT {
        left: ui.layout.logs_card.left,
        top: ui.layout.client_h - scale(24, d),
        right: ui.layout.logs_card.right,
        bottom: ui.layout.client_h - scale(6, d),
    };
    draw_text_line(
        hdc,
        &hint_r,
        "Hizmet kuruluysa pencereyi kapatmak korumayı durdurmaz.",
        COL_INK_MUTED,
        ui.fonts.small,
        DT_RIGHT,
    );
}

fn render_progress_and_logs(ui: &mut WindowHandles, snapshot: &UiState) {
    let log_text = if snapshot.log_lines.is_empty() {
        "(Henüz günlük kaydı yok — hizmet bağlandığında adımlar burada görünecek.)".to_string()
    } else {
        snapshot.log_lines.join("\r\n")
    };
    if log_text != ui.last_log_text {
        let w = wide_nul(&log_text);
        // SAFETY: valid EDIT HWND; w is NUL-terminated.
        unsafe {
            SetWindowTextW(ui.edit_log, w.as_ptr());
        }
        if snapshot.auto_scroll_logs {
            let end = log_text.encode_utf16().count();
            let end_isize = isize::try_from(end).unwrap_or(isize::MAX);
            // SAFETY: scroll read-only EDIT control to bottom only when auto-scroll is enabled.
            unsafe {
                SendMessageW(ui.edit_log, EM_SETSEL, end, end_isize);
            }
            // SAFETY: scroll caret into view.
            unsafe {
                SendMessageW(ui.edit_log, EM_SCROLLCARET, 0, 0);
            }
        }
        ui.last_log_text = log_text;
    }
}

fn sync_rule_toolbar_states(ui: &WindowHandles, snapshot: &UiState) {
    let busy = ui.busy;
    let connected_on = if !busy && snapshot.connected {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    // SAFETY: valid listbox HWND.
    let sel = unsafe { SendMessageW(ui.list_rules, LB_GETCURSEL, 0, 0) };
    let selected_row = if sel >= 0 {
        usize::try_from(sel)
            .ok()
            .and_then(|i| ui.cached_rows.get(i))
    } else {
        None
    };
    let sel_on = if !busy && snapshot.connected && selected_row.is_some() {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    let tune_rule_on = if !busy
        && snapshot.connected
        && !snapshot.autotune_running
        && selected_row.is_some_and(|r| r.is_dpi)
    {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    set_control_state(ui.btn_rule_toggle, sel_on);
    set_control_state(ui.btn_rule_children, sel_on);
    set_control_state(ui.btn_rule_tune, tune_rule_on);
    set_control_state(ui.btn_rule_delete, sel_on);
    set_control_state(ui.btn_rule_add_running, connected_on);
    set_control_state(ui.btn_rule_add_file, connected_on);
    set_control_state(ui.btn_rule_presets, connected_on);
}

fn render_action_buttons(ui: &mut WindowHandles, snapshot: &UiState) {
    let busy = ui.busy;
    let installed = snapshot.service.is_installed();
    let running = snapshot.service.is_running();
    let (install_label, install_kind) = if snapshot.update_available() {
        ("Hizmeti Güncelle", ButtonKind::Success)
    } else if !installed || snapshot.service_path_mismatch() {
        ("Hizmet Olarak Kur", ButtonKind::Primary)
    } else if !running {
        ("Hizmeti Başlat", ButtonKind::Success)
    } else {
        ("Hizmeti Yeniden Kur", ButtonKind::Secondary)
    };
    let btn_install = ui.btn_install;
    set_btn(ui, ID_BTN_INSTALL, btn_install, install_label, install_kind);
    set_control_state(
        ui.btn_install,
        if !busy && snapshot.local_files.is_ready() {
            ControlState::Enabled
        } else {
            ControlState::Disabled
        },
    );
    set_control_state(
        ui.btn_uninstall,
        if !busy && installed {
            ControlState::Enabled
        } else {
            ControlState::Disabled
        },
    );
    let connected_on = if !busy && snapshot.connected {
        ControlState::Enabled
    } else {
        ControlState::Disabled
    };
    let btn_toggle = ui.btn_toggle;
    set_btn(
        ui,
        ID_BTN_TOGGLE_ENGINE,
        btn_toggle,
        if snapshot.paused {
            "Etkinleştir"
        } else {
            "Duraklat"
        },
        if snapshot.paused && snapshot.connected {
            ButtonKind::Success
        } else {
            ButtonKind::Secondary
        },
    );
    set_control_state(ui.btn_toggle, connected_on);
    let btn_autotune = ui.btn_autotune;
    set_btn(
        ui,
        ID_BTN_AUTOTUNE,
        btn_autotune,
        if snapshot.autotune_running {
            "Taranıyor..."
        } else {
            "Auto-Tune Tara"
        },
        if snapshot.autotune_running {
            ButtonKind::Secondary
        } else {
            ButtonKind::Primary
        },
    );
    set_control_state(
        ui.btn_autotune,
        if !busy && snapshot.connected && !snapshot.autotune_running {
            ControlState::Enabled
        } else {
            ControlState::Disabled
        },
    );
}

fn sync_rule_listbox(ui: &mut WindowHandles, snapshot: &UiState) {
    let rows = snapshot.rule_rows();
    if rows == ui.cached_rows {
        return;
    }
    // SAFETY: valid listbox HWND.
    let prev_sel = unsafe { SendMessageW(ui.list_rules, LB_GETCURSEL, 0, 0) };
    let prev_id = if prev_sel >= 0 {
        usize::try_from(prev_sel)
            .ok()
            .and_then(|i| ui.cached_rows.get(i))
            .map(|r| r.id.clone())
    } else {
        None
    };
    // SAFETY: valid listbox HWND.
    let prev_top = unsafe { SendMessageW(ui.list_rules, LB_GETTOPINDEX, 0, 0) };
    // SAFETY: valid listbox HWND.
    unsafe {
        SendMessageW(ui.list_rules, LB_RESETCONTENT, 0, 0);
    }
    for row in &rows {
        lb_add_string(ui.list_rules, &row.name);
    }
    ui.cached_rows = rows;
    if let Some(id) = prev_id {
        if let Some(pos) = ui.cached_rows.iter().position(|r| r.id == id) {
            // SAFETY: index validated inside `cached_rows`.
            unsafe {
                SendMessageW(ui.list_rules, LB_SETCURSEL, pos, 0);
            }
        }
    }
    if prev_top > 0 {
        let top_u = usize::try_from(prev_top)
            .unwrap_or(0)
            .min(ui.cached_rows.len().saturating_sub(1));
        // SAFETY: restoring prior scroll position inside bounds.
        unsafe {
            SendMessageW(ui.list_rules, LB_SETTOPINDEX, top_u, 0);
        }
    }
}

fn render(ctx: &AppContext) {
    let snapshot = lock_state(&ctx.state).clone();
    let mut ui = lock_ui(ctx);
    let busy = ui.busy;

    let (tone, _) = snapshot.warning_banner();
    let show_banner = tone != BannerTone::None;
    let mut layout_changed = false;
    if show_banner != ui.layout.show_banner {
        let cw = ui.layout.client_w;
        let ch = ui.layout.client_h;
        if cw > 0 && ch > 0 {
            let mode = if show_banner {
                BannerMode::Shown
            } else {
                BannerMode::Hidden
            };
            compute_layout(&mut ui, cw, ch, mode);
            layout_changed = true;
        }
    }

    let has_conflict = matches!(
        snapshot.driver_conflict,
        DriverConflict::ForeignDriver { .. }
    );
    if !ui.btn_clean_conflict.is_null() {
        // SAFETY: valid child button HWND.
        unsafe {
            ShowWindow(
                ui.btn_clean_conflict,
                if has_conflict { SW_SHOW } else { SW_HIDE },
            );
        }
        set_control_state(
            ui.btn_clean_conflict,
            if !busy && has_conflict {
                ControlState::Enabled
            } else {
                ControlState::Disabled
            },
        );
    }

    render_action_buttons(&mut ui, &snapshot);
    render_progress_and_logs(&mut ui, &snapshot);
    sync_rule_listbox(&mut ui, &snapshot);
    sync_rule_toolbar_states(&ui, &snapshot);

    let tray_val = if snapshot.show_tray_icon {
        BST_CHECKED_VAL
    } else {
        BST_UNCHECKED_VAL
    };
    // SAFETY: valid checkbox HWND.
    unsafe {
        SendMessageW(ui.chk_tray, BM_SETCHECK, tray_val, 0);
    }
    let auto_val = if snapshot.auto_scroll_logs {
        BST_CHECKED_VAL
    } else {
        BST_UNCHECKED_VAL
    };
    // SAFETY: valid checkbox HWND.
    unsafe {
        SendMessageW(ui.chk_autoscroll, BM_SETCHECK, auto_val, 0);
    }
    let diag_val = if snapshot.connected && snapshot.config.diagnostics_log {
        BST_CHECKED_VAL
    } else {
        BST_UNCHECKED_VAL
    };
    // SAFETY: valid checkbox HWND.
    unsafe {
        SendMessageW(ui.chk_diag_log, BM_SETCHECK, diag_val, 0);
    }
    set_control_state(
        ui.chk_diag_log,
        if snapshot.connected && !ui.busy {
            ControlState::Enabled
        } else {
            ControlState::Disabled
        },
    );

    sync_tray(&mut ui, &snapshot);
    let main_hwnd = ui.hwnd;
    let chk_tray = ui.chk_tray;
    let chk_diag_log = ui.chk_diag_log;
    let to_repaint = layout_changed.then(|| collect_layout_children(&ui));
    drop(ui);
    invalidate_all(main_hwnd);
    if let Some(ctls) = to_repaint {
        repaint_children(&ctls);
        repaint_children(&[chk_tray, chk_diag_log]);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConflictAction {
    Keep,
    CleanFirst,
}

fn build_service_args(base_arg: &str, conflict_action: ConflictAction) -> String {
    if conflict_action == ConflictAction::CleanFirst && base_arg != "--clean-driver-conflict" {
        format!("--clean-driver-conflict {base_arg}")
    } else {
        base_arg.to_string()
    }
}

fn spawn_service_op(ctx: &'static AppContext, arg: &'static str, ok_msg: &'static str) {
    spawn_service_op_with_cleanup(ctx, arg, ok_msg, ConflictAction::Keep);
}

fn spawn_service_op_with_cleanup(
    ctx: &'static AppContext,
    arg: &'static str,
    ok_msg: &'static str,
    conflict_action: ConflictAction,
) {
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
        s.status_is_error = false;
    }
    render(ctx);

    let _ = std::thread::Builder::new()
        .name("byproc-ui-svc-op".to_string())
        .spawn(move || {
            let hwnd: HWND = std::ptr::with_exposed_provenance_mut(hwnd_addr);
            let res = if crate::bundle::IS_STANDALONE && is_install {
                match crate::bundle::extract_to_temp() {
                    Ok(extracted) => {
                        let base_args = std::env::current_exe().ok().map_or_else(
                            || "--install-bundle".to_string(),
                            |me| format!("--install-bundle --ui-source \"{}\"", me.display()),
                        );
                        let args = build_service_args(&base_args, conflict_action);
                        let outcome = run_engine_elevated(&extracted.engine_exe, &args, hwnd)
                            .map(|()| ok_msg.to_string());
                        drop(extracted);
                        outcome
                    }
                    Err(e) => Err(e),
                }
            } else if crate::bundle::IS_STANDALONE && arg == "--clean-driver-conflict" {
                match crate::bundle::extract_to_temp() {
                    Ok(extracted) => {
                        let outcome = run_engine_elevated(&extracted.engine_exe, arg, hwnd)
                            .map(|()| ok_msg.to_string());
                        drop(extracted);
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
                let args = build_service_args(arg, conflict_action);
                run_engine_elevated(&engine_exe, &args, hwnd).map(|()| ok_msg.to_string())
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
    // SAFETY: valid modal dialog with NUL-terminated strings.
    unsafe {
        MessageBoxW(hwnd, body.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

fn show_info(ctx: &AppContext, text: &str) {
    let hwnd = lock_ui(ctx).hwnd;
    let body = wide_nul(text);
    let title = wide_nul(&format!("Byproc v{}", env!("CARGO_PKG_VERSION")));
    // SAFETY: valid modal dialog with NUL-terminated strings.
    unsafe {
        MessageBoxW(
            hwnd,
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

fn selected_rule_id(ctx: &AppContext) -> Option<String> {
    let list_hwnd = lock_ui(ctx).list_rules;
    // SAFETY: valid listbox HWND queried outside `ui` mutex.
    let sel = unsafe { SendMessageW(list_hwnd, LB_GETCURSEL, 0, 0) };
    if sel == isize::try_from(LB_ERR).unwrap_or(-1) || sel < 0 {
        return None;
    }
    let idx = usize::try_from(sel).ok()?;
    lock_ui(ctx).cached_rows.get(idx).map(|r| r.id.clone())
}

/// Optimistically update `state.config`, refresh UI immediately, and enqueue
/// `SetRules` so rapid clicks never overwrite each other with stale snapshots.
fn mutate_rules(ctx: &AppContext, f: impl FnOnce(&mut AppConfig) -> bool) {
    let next = {
        let mut s = lock_state(&ctx.state);
        if !f(&mut s.config) {
            return;
        }
        s.active_rules = s.config.rules.iter().filter(|r| r.enabled).count();
        s.config_epoch = s.config_epoch.wrapping_add(1);
        s.version += 1;
        s.config.clone()
    };
    let _ = ctx.cmd_tx.send(TrayCommand::SetRules(next));
    render(ctx);
}

fn toggle_selected_rule(ctx: &AppContext) {
    let Some(rule_id) = selected_rule_id(ctx) else {
        return;
    };
    mutate_rules(ctx, |cfg| {
        if let Some(rule) = cfg.rules.iter_mut().find(|r| r.id == rule_id) {
            rule.enabled = !rule.enabled;
            true
        } else {
            false
        }
    });
}

fn toggle_selected_rule_children(ctx: &AppContext) {
    let Some(rule_id) = selected_rule_id(ctx) else {
        return;
    };
    mutate_rules(ctx, |cfg| toggle_rule_children(cfg, &rule_id));
}

fn tune_selected_rule(ctx: &AppContext) {
    let Some(rule_id) = selected_rule_id(ctx) else {
        return;
    };
    {
        let mut s = lock_state(&ctx.state);
        if !s.connected || s.autotune_running {
            return;
        }
        s.autotune_running = true;
        s.autotune_step = 0;
        s.autotune_total = s.autotune_total.max(1);
        s.autotune_current = format!("{rule_id} taranıyor...");
        s.autotune_elapsed_ms = 0;
    }
    render(ctx);
    let _ = ctx.cmd_tx.send(TrayCommand::RunAutoTuneForRule(rule_id));
}

fn delete_selected_rule(ctx: &AppContext) {
    let Some(rule_id) = selected_rule_id(ctx) else {
        return;
    };
    mutate_rules(ctx, |cfg| {
        let before = cfg.rules.len();
        cfg.rules.retain(|r| r.id != rule_id);
        cfg.rules.len() != before
    });
}

fn add_rule_for_exe(ctx: &AppContext, exe_name: String) {
    let inherited = lock_state(&ctx.state).active_dpi_profile();
    mutate_rules(ctx, |cfg| {
        let rule = make_exe_rule_with_profile(exe_name, &cfg.rules, inherited);
        cfg.rules.push(rule);
        true
    });
}

fn request_apps_refresh(ctx: &AppContext) {
    {
        let mut s = lock_state(&ctx.state);
        s.apps_loading = true;
        s.apps.clear();
    }
    populate_picker(ctx);
    let _ = ctx.cmd_tx.send(TrayCommand::RefreshApps);
}

fn build_picker_controls(ctx: &AppContext, picker: HWND, inst: HINSTANCE, dpi: u32, font: HFONT) {
    // SAFETY: query actual picker client area.
    let mut cr: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: valid picker HWND.
    unsafe {
        GetClientRect(picker, &raw mut cr);
    }
    let pad = scale(14, dpi);
    let btn_h = scale(30, dpi);
    let btn_y = cr.bottom - pad - btn_h;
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
            id: ID_LIST_PICK,
            font,
        },
    );
    move_ctl(
        list,
        pad,
        pad,
        cr.right - pad * 2,
        btn_y - pad - scale(10, dpi),
    );
    // Create buttons into a temporary holder so `ctx.ui` is never locked during CreateWindowExW.
    let mut tmp = WindowHandles::default();
    let b_add = add_owner_btn(
        picker,
        inst,
        &mut tmp,
        ID_BTN_PICK_ADD,
        "Ekle",
        ButtonKind::Primary,
        font,
    );
    let b_ref = add_owner_btn(
        picker,
        inst,
        &mut tmp,
        ID_BTN_PICK_REFRESH,
        "Yenile",
        ButtonKind::Secondary,
        font,
    );
    let b_can = add_owner_btn(
        picker,
        inst,
        &mut tmp,
        ID_BTN_PICK_CANCEL,
        "İptal",
        ButtonKind::Secondary,
        font,
    );
    let bw = scale(86, dpi);
    let bgap = scale(8, dpi);
    move_ctl(b_ref, pad, btn_y, bw, btn_h);
    move_ctl(b_can, cr.right - pad - bw, btn_y, bw, btn_h);
    move_ctl(b_add, cr.right - pad - bw * 2 - bgap, btn_y, bw, btn_h);
    let mut ui = lock_ui(ctx);
    ui.orig_btn_procs.extend(tmp.orig_btn_procs);
    ui.button_texts.extend(tmp.button_texts);
    ui.button_kinds.extend(tmp.button_kinds);
    ui.picker_hwnd = picker;
    ui.picker_list = list;
    ui.picker_btn_add = b_add;
    ui.picker_btn_refresh = b_ref;
    ui.picker_btn_cancel = b_can;
}

fn open_running_apps_picker(ctx: &'static AppContext) {
    let (parent, inst, dpi, font) = {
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
        (ui.hwnd, inst, ui.dpi, ui.fonts.normal)
    };
    let class = wide_nul(PICKER_WINDOW_CLASS);
    let title = wide_nul("Çalışan Uygulamadan Ekle");
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
    let mut pr = RECT {
        left: 0,
        top: 0,
        right: scale(LOGICAL_PICKER_W, dpi),
        bottom: scale(LOGICAL_PICKER_H, dpi),
    };
    // SAFETY: compute outer window size preserving exact scaled client area.
    unsafe {
        AdjustWindowRectExForDpi(&raw mut pr, style, 0, 0, dpi);
    }
    let pw = pr.right - pr.left;
    let ph = pr.bottom - pr.top;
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
            style,
            (sx - pw) / 2,
            (sy - ph) / 2,
            pw,
            ph,
            parent,
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        )
    };
    if picker.is_null() {
        return;
    }
    build_picker_controls(ctx, picker, inst, dpi, font);
    request_apps_refresh(ctx);
}

fn populate_picker(ctx: &AppContext) {
    let (loading, apps) = {
        let s = lock_state(&ctx.state);
        (
            s.apps_loading,
            s.apps
                .iter()
                .filter(|a| !a.has_rule)
                .cloned()
                .collect::<Vec<_>>(),
        )
    };
    let mut ui = lock_ui(ctx);
    if ui.picker_list.is_null() {
        return;
    }
    // SAFETY: valid listbox HWND.
    unsafe {
        SendMessageW(ui.picker_list, LB_RESETCONTENT, 0, 0);
    }
    ui.picker_apps = apps;
    if loading {
        lb_add_string(ui.picker_list, "Çalışan uygulamalar alınıyor...");
        set_control_state(ui.picker_btn_add, ControlState::Disabled);
        return;
    }
    if ui.picker_apps.is_empty() {
        lb_add_string(ui.picker_list, "(Eklenecek yeni uygulama bulunamadı)");
        set_control_state(ui.picker_btn_add, ControlState::Disabled);
        return;
    }
    for app in &ui.picker_apps {
        let label = if app.pids.len() > 1 {
            format!("{}  ({} süreç)", app.exe_name, app.pids.len())
        } else {
            app.exe_name.clone()
        };
        lb_add_string(ui.picker_list, &label);
    }
    // SAFETY: pre-select first item for immediate Enter/click convenience.
    unsafe {
        SendMessageW(ui.picker_list, LB_SETCURSEL, 0, 0);
    }
    set_control_state(ui.picker_btn_add, ControlState::Enabled);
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

fn save_support_report(ctx: &AppContext) {
    let (hwnd, report) = {
        let hwnd = lock_ui(ctx).hwnd;
        let report = lock_state(&ctx.state).build_support_report();
        (hwnd, report)
    };
    let Some(path) = pick_save_report_file(hwnd) else {
        return;
    };
    match std::fs::write(&path, report.as_bytes()) {
        Ok(()) => show_info(
            ctx,
            &format!(
                "Destek raporu kaydedildi:\n{}\n\nBu dosyada parola veya kişisel klasör adı yer almaz.",
                path.display()
            ),
        ),
        Err(e) => show_msg(ctx, &format!("Rapor dosyası kaydedilemedi: {e}")),
    }
}

fn prompt_conflicting_dpi_removal(ctx: &AppContext) -> Option<ConflictAction> {
    let services = probe_conflicting_services();
    let local = probe_local_files();
    let foreign_driver = match probe_driver_conflict(&local) {
        DriverConflict::ForeignDriver { path } => Some(path),
        DriverConflict::None => None,
    };
    if services.is_empty() && foreign_driver.is_none() {
        return Some(ConflictAction::Keep);
    }
    let hwnd = lock_ui(ctx).hwnd;
    let body = wide_nul(&format_conflict_prompt(
        &services,
        foreign_driver.as_deref(),
    ));
    let title = wide_nul("Çakışan DPI Araçları Bulundu");
    // SAFETY: modal Yes/No/Cancel confirmation dialog with NUL-terminated strings.
    let ans = unsafe {
        MessageBoxW(
            hwnd,
            body.as_ptr(),
            title.as_ptr(),
            MB_YESNOCANCEL | MB_ICONWARNING,
        )
    };
    if ans == IDYES {
        Some(ConflictAction::CleanFirst)
    } else if ans == IDNO {
        Some(ConflictAction::Keep)
    } else {
        let _ = IDCANCEL;
        None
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
    let Some(conflict_action) = prompt_conflicting_dpi_removal(ctx) else {
        return;
    };
    if installed && !running && !mismatch && !updating {
        let msg = if conflict_action == ConflictAction::CleanFirst {
            "Çakışan araçlar kaldırıldı ve ByprocService başlatıldı."
        } else {
            "Hizmet başlatıldı."
        };
        spawn_service_op_with_cleanup(ctx, "--start-service", msg, conflict_action);
    } else if updating {
        let msg = if conflict_action == ConflictAction::CleanFirst {
            "Çakışan araçlar kaldırıldı ve ByprocService yeni sürüme güncellendi."
        } else {
            "ByprocService yeni sürüme güncellendi ve başlatıldı."
        };
        spawn_service_op_with_cleanup(ctx, "--install-service", msg, conflict_action);
    } else {
        let msg = if conflict_action == ConflictAction::CleanFirst {
            "Çakışan araçlar kaldırıldı; ByprocService kuruldu ve sessizce çalışmaya başladı."
        } else {
            "ByprocService kuruldu ve sessizce çalışmaya başladı."
        };
        spawn_service_op_with_cleanup(ctx, "--install-service", msg, conflict_action);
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
    // SAFETY: Win32 docs recommend SetForegroundWindow before TrackPopupMenu.
    unsafe {
        SetForegroundWindow(hwnd);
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
                mutate_rules(ctx, |cfg| apply_preset_rule(cfg, preset));
            }
        }
    }
}

fn handle_clean_conflict_click(ctx: &'static AppContext) {
    let hwnd = lock_ui(ctx).hwnd;
    let body = wide_nul(
        "Farklı imzalı WinDivert sürücüsü / çakışan DPI hizmetleri (GoodbyeDPI / zapret / SplitWire) durdurulup kaldırılsın mı?\n\nSistem DNS veya proxy ayarlarınıza dokunulmaz.",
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
                if !s.connected || s.autotune_running {
                    return;
                }
                s.autotune_running = true;
                s.autotune_step = 0;
                s.autotune_total = s.autotune_total.max(1);
                s.autotune_current = "Başlatılıyor...".to_string();
                s.autotune_elapsed_ms = 0;
                s.status_is_error = false;
            }
            render(ctx);
            let _ = ctx.cmd_tx.send(TrayCommand::RunAutoTune);
        }
        ID_BTN_COPY_LOG => copy_support_report(ctx),
        ID_BTN_SAVE_LOG => save_support_report(ctx),
        ID_BTN_OPEN_LOGS => open_folder(&program_data_dir()),
        ID_BTN_REFRESH_LOG => {
            let _ = ctx.cmd_tx.send(TrayCommand::RefreshLogs);
        }
        ID_LIST_RULES if notify_code == u16::try_from(LBN_DBLCLK).unwrap_or(2) => {
            toggle_selected_rule(ctx);
        }
        ID_LIST_RULES if notify_code == u16::try_from(LBN_SELCHANGE).unwrap_or(1) => {
            let snapshot = lock_state(&ctx.state).clone();
            let ui = lock_ui(ctx);
            sync_rule_toolbar_states(&ui, &snapshot);
        }
        ID_BTN_RULE_TOGGLE => toggle_selected_rule(ctx),
        ID_BTN_RULE_CHILDREN => toggle_selected_rule_children(ctx),
        ID_BTN_RULE_TUNE => tune_selected_rule(ctx),
        ID_BTN_RULE_DELETE => delete_selected_rule(ctx),
        ID_BTN_RULE_ADD_RUNNING => open_running_apps_picker(ctx),
        ID_BTN_RULE_ADD_FILE => {
            let hwnd = lock_ui(ctx).hwnd;
            if let Some(exe_name) = pick_exe_file(hwnd) {
                add_rule_for_exe(ctx, exe_name);
            }
        }
        ID_BTN_RULE_PRESETS => open_presets_menu(ctx),
        ID_CHK_AUTOSCROLL if notify_code == u16::try_from(BN_CLICKED).unwrap_or(0) => {
            let mut s = lock_state(&ctx.state);
            s.auto_scroll_logs = !s.auto_scroll_logs;
            drop(s);
            render(ctx);
        }
        ID_CHK_TRAY if notify_code == u16::try_from(BN_CLICKED).unwrap_or(0) => {
            toggle_tray_pref(ctx);
        }
        ID_CHK_DIAG_LOG if notify_code == u16::try_from(BN_CLICKED).unwrap_or(0) => {
            toggle_diag_log_pref(ctx);
        }
        _ => {}
    }
}

fn toggle_tray_pref(ctx: &AppContext) {
    let checked = {
        let mut s = lock_state(&ctx.state);
        s.show_tray_icon = !s.show_tray_icon;
        s.show_tray_icon
    };
    UiPrefs {
        show_tray_icon: checked,
    }
    .save(&ctx.prefs_path);
    render(ctx);
}

fn toggle_diag_log_pref(ctx: &AppContext) {
    let (connected, needs_update) = {
        let s = lock_state(&ctx.state);
        (s.connected, s.connected && s.update_available())
    };
    if !connected {
        render(ctx);
        return;
    }
    if needs_update {
        render(ctx);
        show_info(
            ctx,
            "Bu ayarı kullanmak için arka plan hizmetini güncellemeniz gerekiyor.\n\nÜstteki \"Hizmeti Güncelle\" düğmesine tıklayın.",
        );
        return;
    }
    mutate_rules(ctx, |cfg| {
        cfg.diagnostics_log = !cfg.diagnostics_log;
        true
    });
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
                {
                    let mut s = lock_state(&ctx.state);
                    if s.connected && !s.autotune_running {
                        s.autotune_running = true;
                        s.autotune_step = 0;
                        s.autotune_current = "Başlatılıyor...".to_string();
                        s.autotune_elapsed_ms = 0;
                    }
                }
                render(ctx);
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

fn handle_draw_item(ctx: &AppContext, lparam: LPARAM) -> bool {
    if lparam == 0 {
        return false;
    }
    let ptr: *const DRAWITEMSTRUCT = std::ptr::with_exposed_provenance(lparam.cast_unsigned());
    // SAFETY: Win32 passes a live DRAWITEMSTRUCT pointer for WM_DRAWITEM.
    let dis = unsafe { &*ptr };
    let ctl_id = i32::try_from(dis.CtlID).unwrap_or(0);
    let Ok(ui) = ctx.ui.try_lock() else {
        return false;
    };
    if ctl_id == ID_LIST_RULES {
        let idx = usize::try_from(dis.itemID).unwrap_or(usize::MAX);
        if let Some(row) = ui.cached_rows.get(idx) {
            let selected = (dis.itemState & ODS_SELECTED) != 0;
            draw_rule_item(&RuleDrawCtx {
                hdc: dis.hDC,
                rect: &dis.rcItem,
                row,
                selected,
                font_bold: ui.fonts.bold,
                font_small: ui.fonts.small,
                dpi: ui.dpi,
            });
        } else {
            fill_solid(dis.hDC, &dis.rcItem, COL_CARD);
        }
        return true;
    }
    if let (Some(text), Some(kind)) = (ui.button_texts.get(&ctl_id), ui.button_kinds.get(&ctl_id)) {
        let hovered = ui.hovered_btn == dis.hwndItem.expose_provenance();
        draw_button_item(&ButtonDrawCtx {
            hdc: dis.hDC,
            rect: &dis.rcItem,
            text,
            kind: *kind,
            item_state: dis.itemState,
            hovered,
            font: if matches!(kind, ButtonKind::Compact) {
                ui.fonts.small
            } else {
                ui.fonts.bold
            },
            dpi: ui.dpi,
        });
        return true;
    }
    false
}

fn handle_wm_destroy(hwnd: HWND) {
    let pending_picker = if let Some(c) = ctx() {
        let mut ui = lock_ui(c);
        let p = ui.picker_hwnd;
        ui.picker_hwnd = std::ptr::null_mut();
        ui.tray = None;
        if ui.tray_timer_active {
            // SAFETY: hwnd is being destroyed; clean up timer.
            unsafe {
                KillTimer(hwnd, TIMER_TRAY_EVENTS);
            }
            ui.tray_timer_active = false;
        }
        ui.fonts.destroy();
        c.brush_bg_addr
            .store(0, std::sync::atomic::Ordering::Relaxed);
        c.brush_card_addr
            .store(0, std::sync::atomic::Ordering::Relaxed);
        c.brush_console_addr
            .store(0, std::sync::atomic::Ordering::Relaxed);
        c.edit_log_hwnd
            .store(0, std::sync::atomic::Ordering::Relaxed);
        c.chk_autoscroll_hwnd
            .store(0, std::sync::atomic::Ordering::Relaxed);
        delete_brush(&mut ui.brush_bg);
        delete_brush(&mut ui.brush_card);
        delete_brush(&mut ui.brush_console);
        destroy_hicon(ui.icon_big);
        ui.icon_big = std::ptr::null_mut();
        destroy_hicon(ui.icon_small);
        ui.icon_small = std::ptr::null_mut();
        destroy_hicon(ui.icon_badge);
        ui.icon_badge = std::ptr::null_mut();
        p
    } else {
        std::ptr::null_mut()
    };
    if !pending_picker.is_null() {
        // SAFETY: destroy owned picker dialog outside the `ui` mutex.
        unsafe {
            DestroyWindow(pending_picker);
        }
    }
    info!("Byproc UI exiting (ByprocService untouched)");
    // SAFETY: ends the GetMessageW loop cleanly.
    unsafe {
        PostQuitMessage(0);
    }
}

fn handle_dpi_changed(c: &AppContext, hwnd: HWND, new_dpi: u32, lparam: LPARAM) {
    let clamped_dpi = new_dpi.max(96);
    c.current_dpi
        .store(clamped_dpi, std::sync::atomic::Ordering::Relaxed);
    let (all_ctls, list_rules, rh) = {
        let mut ui = lock_ui(c);
        ui.dpi = clamped_dpi;
        ui.fonts.destroy();
        ui.fonts = FontSet::create(ui.dpi);
        destroy_hicon(ui.icon_badge);
        let badge_sz = scale(36, ui.dpi);
        let badge_icon = load_exe_icon(badge_sz, IconOwnership::Owned);
        ui.icon_badge = if badge_icon.is_null() {
            create_hicon_from_rgba(u32::try_from(badge_sz).unwrap_or(36), None)
        } else {
            badge_icon
        };
        let ctls = [
            (ui.btn_clean_conflict, ui.fonts.small),
            (ui.btn_install, ui.fonts.bold),
            (ui.btn_uninstall, ui.fonts.bold),
            (ui.btn_toggle, ui.fonts.bold),
            (ui.btn_autotune, ui.fonts.bold),
            (ui.list_rules, ui.fonts.normal),
            (ui.btn_rule_toggle, ui.fonts.small),
            (ui.btn_rule_children, ui.fonts.small),
            (ui.btn_rule_tune, ui.fonts.small),
            (ui.btn_rule_add_running, ui.fonts.small),
            (ui.btn_rule_add_file, ui.fonts.small),
            (ui.btn_rule_presets, ui.fonts.small),
            (ui.btn_rule_delete, ui.fonts.small),
            (ui.edit_log, ui.fonts.mono),
            (ui.btn_copy_log, ui.fonts.small),
            (ui.btn_save_log, ui.fonts.small),
            (ui.btn_open_logs, ui.fonts.small),
            (ui.btn_refresh_log, ui.fonts.small),
            (ui.chk_autoscroll, ui.fonts.small),
            (ui.chk_tray, ui.fonts.small),
            (ui.chk_diag_log, ui.fonts.small),
        ];
        let row_h = isize::try_from(scale(RULE_ROW_HEIGHT, ui.dpi)).unwrap_or(46);
        (ctls, ui.list_rules, row_h)
    };
    for (ctl, font) in all_ctls {
        apply_font(ctl, font);
    }
    // SAFETY: update owner-drawn row height outside the `ui` mutex.
    unsafe {
        SendMessageW(
            list_rules,
            LB_SETITEMHEIGHT,
            0,
            usize::try_from(rh).unwrap_or(46).cast_signed(),
        );
    }
    if lparam != 0 {
        let ptr: *const RECT = std::ptr::with_exposed_provenance(lparam.cast_unsigned());
        // SAFETY: Win32 provides suggested scaled window rect on WM_DPICHANGED.
        let r = unsafe { &*ptr };
        // SAFETY: resize to OS-suggested DPI rect.
        unsafe {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    } else {
        let banner = if lock_state(&c.state).warning_banner().0 == BannerTone::None {
            BannerMode::Hidden
        } else {
            BannerMode::Shown
        };
        let (ctls, chk_tray, chk_diag_log) = if let Ok(mut ui) = c.ui.try_lock() {
            let cw = ui.layout.client_w;
            let ch = ui.layout.client_h;
            if cw > 0 && ch > 0 {
                compute_layout(&mut ui, cw, ch, banner);
                (
                    Some(collect_layout_children(&ui)),
                    ui.chk_tray,
                    ui.chk_diag_log,
                )
            } else {
                (None, std::ptr::null_mut(), std::ptr::null_mut())
            }
        } else {
            (None, std::ptr::null_mut(), std::ptr::null_mut())
        };
        invalidate_all(hwnd);
        if let Some(list) = ctls {
            repaint_children(&list);
            repaint_children(&[chk_tray, chk_diag_log]);
        }
    }
}

fn handle_ctl_color(c: &AppContext, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    use std::sync::atomic::Ordering::Relaxed;
    let hdc: HDC = std::ptr::with_exposed_provenance_mut(wparam);
    let ctl_addr = lparam.cast_unsigned();
    if ctl_addr != 0 && ctl_addr == c.edit_log_hwnd.load(Relaxed) {
        // SAFETY: valid DC provided by WM_CTLCOLORSTATIC / WM_CTLCOLOREDIT.
        unsafe {
            SetTextColor(hdc, COL_CONSOLE_FG);
        }
        // SAFETY: valid DC provided by WM_CTLCOLORSTATIC / WM_CTLCOLOREDIT.
        unsafe {
            SetBkColor(hdc, COL_CONSOLE_BG);
        }
        return c.brush_console_addr.load(Relaxed).cast_signed();
    }
    if ctl_addr != 0 && ctl_addr == c.chk_autoscroll_hwnd.load(Relaxed) {
        // SAFETY: valid DC provided by WM_CTLCOLORSTATIC.
        unsafe {
            SetTextColor(hdc, COL_INK_MUTED);
        }
        // SAFETY: valid DC provided by WM_CTLCOLORSTATIC.
        unsafe {
            SetBkColor(hdc, COL_CARD);
        }
        return c.brush_card_addr.load(Relaxed).cast_signed();
    }
    // SAFETY: valid DC provided by WM_CTLCOLORSTATIC / WM_CTLCOLORBTN.
    unsafe {
        SetTextColor(hdc, COL_INK_MUTED);
    }
    // SAFETY: valid DC provided by WM_CTLCOLORSTATIC / WM_CTLCOLORBTN.
    unsafe {
        SetBkColor(hdc, COL_BG);
    }
    c.brush_bg_addr.load(Relaxed).cast_signed()
}

fn paint_double_buffered(c: &AppContext, hwnd: HWND) {
    let snapshot = lock_state(&c.state).clone();
    let Ok(ui) = c.ui.try_lock() else {
        return;
    };
    // SAFETY: PAINTSTRUCT is POD; zeroed is valid before BeginPaint.
    let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
    // SAFETY: BeginPaint/EndPaint pair on WM_PAINT.
    let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
    if hdc.is_null() {
        return;
    }
    let cw = ui.layout.client_w.max(1);
    let ch = ui.layout.client_h.max(1);
    // SAFETY: creating off-screen memory DC for flicker-free painting.
    let mem_dc = unsafe { CreateCompatibleDC(hdc) };
    if mem_dc.is_null() {
        paint_main_surface(hdc, &ui, &snapshot);
    } else {
        // SAFETY: bitmap matches client dimensions.
        let bmp = unsafe { CreateCompatibleBitmap(hdc, cw, ch) };
        // SAFETY: select bitmap into mem_dc.
        let old = unsafe { SelectObject(mem_dc, bmp.cast()) };
        paint_main_surface(mem_dc, &ui, &snapshot);
        // SAFETY: blit completed off-screen frame to screen DC.
        unsafe {
            BitBlt(hdc, 0, 0, cw, ch, mem_dc, 0, 0, SRCCOPY);
        }
        // SAFETY: restore prior bitmap.
        unsafe {
            SelectObject(mem_dc, old);
        }
        // SAFETY: free temporary bitmap.
        unsafe {
            DeleteObject(bmp.cast());
        }
        // SAFETY: free temporary memory DC.
        unsafe {
            DeleteDC(mem_dc);
        }
    }
    // SAFETY: completes BeginPaint above.
    unsafe {
        EndPaint(hwnd, &raw const ps);
    }
}

fn handle_action_done(c: &AppContext) {
    let res = match c.action_result.lock() {
        Ok(mut g) => g.take(),
        Err(p) => p.into_inner().take(),
    };
    lock_ui(c).busy = false;
    let local = probe_local_files();
    let conflict = probe_driver_conflict(&local);
    let svc = probe_byproc_service();
    {
        let mut s = lock_state(&c.state);
        s.local_files = local;
        s.driver_conflict = conflict;
        s.service = svc;
        s.status_message.clear();
        s.status_is_error = false;
    }
    render(c);
    if let Some(Err(err)) = res {
        show_msg(c, &err);
    }
}

fn handle_resize(c: &AppContext, hwnd: HWND, lparam: LPARAM) {
    let cw = i32::from(u16::try_from(lparam.cast_unsigned() & 0xFFFF).unwrap_or(0));
    let ch = i32::from(u16::try_from((lparam.cast_unsigned() >> 16) & 0xFFFF).unwrap_or(0));
    if cw > 0 && ch > 0 {
        let banner = if lock_state(&c.state).warning_banner().0 == BannerTone::None {
            BannerMode::Hidden
        } else {
            BannerMode::Shown
        };
        let (ctls, chk_tray, chk_diag_log) = if let Ok(mut ui) = c.ui.try_lock() {
            compute_layout(&mut ui, cw, ch, banner);
            (
                Some(collect_layout_children(&ui)),
                ui.chk_tray,
                ui.chk_diag_log,
            )
        } else {
            (None, std::ptr::null_mut(), std::ptr::null_mut())
        };
        invalidate_all(hwnd);
        if let Some(list) = ctls {
            repaint_children(&list);
            repaint_children(&[chk_tray, chk_diag_log]);
        }
    }
}

fn handle_minmax(c: &AppContext, lparam: LPARAM) {
    let d = c.current_dpi.load(std::sync::atomic::Ordering::Relaxed);
    let ptr: *mut MINMAXINFO = std::ptr::with_exposed_provenance_mut(lparam.cast_unsigned());
    let pt = POINT {
        x: scale(LOGICAL_MIN_W, d),
        y: scale(LOGICAL_MIN_H, d),
    };
    // SAFETY: Win32 passes writable MINMAXINFO pointer.
    unsafe {
        (*ptr).ptMinTrackSize = pt;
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
        WM_ERASEBKGND => 1,
        WM_GETMINMAXINFO => {
            if let Some(c) = ctx() {
                handle_minmax(c, lparam);
            }
            0
        }
        WM_SIZE => {
            if let Some(c) = ctx() {
                handle_resize(c, hwnd, lparam);
            }
            0
        }
        WM_DPICHANGED => {
            if let Some(c) = ctx() {
                let new_dpi = u32::try_from(wparam & 0xFFFF).unwrap_or(96);
                handle_dpi_changed(c, hwnd, new_dpi, lparam);
            }
            0
        }
        WM_MEASUREITEM => {
            let ptr: *mut MEASUREITEMSTRUCT =
                std::ptr::with_exposed_provenance_mut(lparam.cast_unsigned());
            let d = ctx().map_or(96, |c| {
                c.current_dpi.load(std::sync::atomic::Ordering::Relaxed)
            });
            let h = u32::try_from(scale(RULE_ROW_HEIGHT, d)).unwrap_or(46);
            // SAFETY: Win32 passes writable MEASUREITEMSTRUCT pointer.
            unsafe {
                (*ptr).itemHeight = h;
            }
            1
        }
        WM_DRAWITEM => LRESULT::from(ctx().is_some_and(|c| handle_draw_item(c, lparam))),
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN | WM_CTLCOLOREDIT => {
            ctx().map_or(0, |c| handle_ctl_color(c, wparam, lparam))
        }
        WM_PAINT => {
            if let Some(c) = ctx() {
                paint_double_buffered(c, hwnd);
            }
            0
        }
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
                handle_action_done(c);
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
                if lock_state(&c.state).show_tray_icon {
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

fn confirm_picker_add(c: &AppContext, hwnd: HWND) {
    let list_hwnd = lock_ui(c).picker_list;
    // SAFETY: valid listbox HWND queried outside `ui` mutex.
    let sel = unsafe { SendMessageW(list_hwnd, LB_GETCURSEL, 0, 0) };
    let chosen = if sel >= 0 {
        let ui = lock_ui(c);
        usize::try_from(sel)
            .ok()
            .and_then(|i| ui.picker_apps.get(i))
            .map(|a| a.exe_name.clone())
    } else {
        None
    };
    if let Some(exe) = chosen {
        add_rule_for_exe(c, exe);
        // SAFETY: close picker after adding.
        unsafe {
            DestroyWindow(hwnd);
        }
    }
}

unsafe extern "system" fn picker_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_DRAWITEM => {
            if let Some(c) = ctx() {
                if handle_draw_item(c, lparam) {
                    return 1;
                }
            }
            0
        }
        WM_KEYDOWN => {
            if let Some(c) = ctx() {
                let vk = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
                if vk == VK_ESCAPE {
                    // SAFETY: close picker on Escape.
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                } else if vk == VK_RETURN {
                    confirm_picker_add(c, hwnd);
                }
            }
            0
        }
        WM_COMMAND => {
            let id = i32::from(u16::try_from(wparam & 0xFFFF).unwrap_or(0));
            let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
            if let Some(c) = ctx() {
                if id == ID_BTN_PICK_CANCEL || id == DIALOG_ID_CANCEL {
                    // SAFETY: close picker on Cancel button or Escape (via IsDialogMessageW).
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                } else if id == ID_BTN_PICK_REFRESH {
                    request_apps_refresh(c);
                } else if id == ID_BTN_PICK_ADD
                    || id == DIALOG_ID_OK
                    || (id == ID_LIST_PICK && code == u16::try_from(LBN_DBLCLK).unwrap_or(2))
                {
                    confirm_picker_add(c, hwnd);
                }
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: close picker cleanly.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            if let Some(c) = ctx() {
                let mut ui = lock_ui(c);
                // Drop subclass map entries for destroyed picker buttons so recycled
                // HWNDs can never collide with stale WNDPROCs on reopen.
                for btn in [
                    ui.picker_btn_add,
                    ui.picker_btn_refresh,
                    ui.picker_btn_cancel,
                ] {
                    let key = btn.expose_provenance();
                    if key != 0 {
                        ui.orig_btn_procs.remove(&key);
                        if ui.hovered_btn == key {
                            ui.hovered_btn = 0;
                        }
                    }
                }
                ui.picker_hwnd = std::ptr::null_mut();
                ui.picker_list = std::ptr::null_mut();
                ui.picker_btn_add = std::ptr::null_mut();
                ui.picker_btn_refresh = std::ptr::null_mut();
                ui.picker_btn_cancel = std::ptr::null_mut();
                ui.picker_apps.clear();
            }
            0
        }
        // SAFETY: default procedure handles remaining picker messages.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn build_rule_controls(hwnd: HWND, inst: HINSTANCE, ui: &mut WindowHandles) {
    let fn_s = ui.fonts.small;
    let fn_n = ui.fonts.normal;
    ui.list_rules = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "LISTBOX",
            text: "",
            style: LBS_OWNERDRAWFIXED.cast_unsigned()
                | LBS_HASSTRINGS.cast_unsigned()
                | LBS_NOTIFY.cast_unsigned()
                | LBS_NOINTEGRALHEIGHT.cast_unsigned()
                | WS_VSCROLL
                | WS_TABSTOP,
            id: ID_LIST_RULES,
            font: fn_n,
        },
    );
    let rh = usize::try_from(scale(RULE_ROW_HEIGHT, ui.dpi)).unwrap_or(46);
    // SAFETY: valid owner-drawn listbox HWND.
    unsafe {
        SendMessageW(
            ui.list_rules,
            LB_SETITEMHEIGHT,
            0,
            isize::try_from(rh).unwrap_or(46),
        );
    }
    ui.btn_rule_toggle = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_TOGGLE,
        "Aç / Kapat",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_rule_children = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_CHILDREN,
        "+Alt",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_rule_tune = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_TUNE,
        "Tara",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_rule_add_running = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_ADD_RUNNING,
        "+ Çalışan",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_rule_add_file = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_ADD_FILE,
        ".exe Seç",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_rule_presets = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_PRESETS,
        "Hızlı Ekle ▾",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_rule_delete = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_RULE_DELETE,
        "Sil",
        ButtonKind::Danger,
        fn_s,
    );
}

fn build_log_controls(hwnd: HWND, inst: HINSTANCE, ui: &mut WindowHandles) {
    let fn_s = ui.fonts.small;
    let fn_m = ui.fonts.mono;
    ui.edit_log = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "EDIT",
            text: "",
            style: ES_MULTILINE.cast_unsigned()
                | ES_READONLY.cast_unsigned()
                | ES_AUTOVSCROLL.cast_unsigned()
                | WS_VSCROLL,
            id: ID_EDIT_LOG,
            font: fn_m,
        },
    );
    ui.chk_autoscroll = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "BUTTON",
            text: "Otomatik kaydır",
            style: BS_CHECKBOX.cast_unsigned() | WS_TABSTOP,
            id: ID_CHK_AUTOSCROLL,
            font: fn_s,
        },
    );
    ui.btn_copy_log = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_COPY_LOG,
        "Kopyala",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_save_log = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_SAVE_LOG,
        "Kaydet (.txt)",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_open_logs = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_OPEN_LOGS,
        "Klasör",
        ButtonKind::Compact,
        fn_s,
    );
    ui.btn_refresh_log = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_REFRESH_LOG,
        "Yenile",
        ButtonKind::Compact,
        fn_s,
    );
    ui.chk_tray = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "BUTTON",
            text: "Sistem tepsisinde simge göster",
            style: BS_CHECKBOX.cast_unsigned() | WS_TABSTOP,
            id: ID_CHK_TRAY,
            font: fn_s,
        },
    );
    let diag_log_label = format!(
        "Hata günlüğü kaydet ({})",
        program_data_dir().join("engine.log").display()
    );
    ui.chk_diag_log = add_child(
        hwnd,
        inst,
        ChildSpec {
            class: "BUTTON",
            text: &diag_log_label,
            style: BS_CHECKBOX.cast_unsigned() | WS_TABSTOP,
            id: ID_CHK_DIAG_LOG,
            font: fn_s,
        },
    );
}

fn attach_window_icons(hwnd: HWND, ui: &mut WindowHandles) {
    // SAFETY: query standard system icon dimensions for current DPI.
    let big_sz = unsafe { GetSystemMetrics(SM_CXICON) }.max(32);
    // SAFETY: query standard small icon dimension for titlebar.
    let small_sz = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
    let badge_sz = scale(36, ui.dpi);

    let big = load_exe_icon(big_sz, IconOwnership::Owned);
    ui.icon_big = if big.is_null() {
        create_hicon_from_rgba(u32::try_from(big_sz).unwrap_or(32), None)
    } else {
        big
    };
    let small = load_exe_icon(small_sz, IconOwnership::Owned);
    ui.icon_small = if small.is_null() {
        create_hicon_from_rgba(u32::try_from(small_sz).unwrap_or(16), None)
    } else {
        small
    };
    let badge = load_exe_icon(badge_sz, IconOwnership::Owned);
    ui.icon_badge = if badge.is_null() {
        create_hicon_from_rgba(u32::try_from(badge_sz).unwrap_or(36), None)
    } else {
        badge
    };
    if !ui.icon_big.is_null() {
        // SAFETY: setting window big icon owned by WindowHandles.
        unsafe {
            SendMessageW(
                hwnd,
                WM_SETICON,
                usize::try_from(ICON_BIG).unwrap_or(1),
                isize::try_from(ui.icon_big.expose_provenance()).unwrap_or(0),
            );
        }
    }
    if !ui.icon_small.is_null() {
        // SAFETY: setting window small icon owned by WindowHandles.
        unsafe {
            SendMessageW(
                hwnd,
                WM_SETICON,
                usize::try_from(ICON_SMALL).unwrap_or(0),
                isize::try_from(ui.icon_small.expose_provenance()).unwrap_or(0),
            );
        }
    }
}

fn build_main_controls(hwnd: HWND, inst: HINSTANCE, ui: &mut WindowHandles) {
    ui.dpi = query_dpi(hwnd);
    ui.fonts = FontSet::create(ui.dpi);
    // SAFETY: allocating persistent brushes freed in WM_DESTROY.
    ui.brush_bg = unsafe { CreateSolidBrush(COL_BG) };
    // SAFETY: allocating persistent brushes freed in WM_DESTROY.
    ui.brush_card = unsafe { CreateSolidBrush(COL_CARD) };
    // SAFETY: allocating persistent brushes freed in WM_DESTROY.
    ui.brush_console = unsafe { CreateSolidBrush(COL_CONSOLE_BG) };

    let fn_b = ui.fonts.bold;
    let fn_s = ui.fonts.small;
    ui.btn_clean_conflict = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_CLEAN_CONFLICT,
        "Çakışmayı Çöz",
        ButtonKind::Danger,
        fn_s,
    );
    // SAFETY: hidden until a foreign WinDivert driver conflict is detected.
    unsafe {
        ShowWindow(ui.btn_clean_conflict, SW_HIDE);
    }
    ui.btn_install = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_INSTALL,
        "Hizmet Olarak Kur",
        ButtonKind::Primary,
        fn_b,
    );
    ui.btn_uninstall = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_UNINSTALL,
        "Kaldır",
        ButtonKind::Danger,
        fn_b,
    );
    ui.btn_toggle = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_TOGGLE_ENGINE,
        "Duraklat",
        ButtonKind::Secondary,
        fn_b,
    );
    ui.btn_autotune = add_owner_btn(
        hwnd,
        inst,
        ui,
        ID_BTN_AUTOTUNE,
        "Auto-Tune Tara",
        ButtonKind::Primary,
        fn_b,
    );

    build_rule_controls(hwnd, inst, ui);
    build_log_controls(hwnd, inst, ui);
    ui.hwnd = hwnd;
    attach_window_icons(hwnd, ui);

    // SAFETY: query client rect right after creation to run initial layout.
    let mut cr: RECT = unsafe { std::mem::zeroed() };
    // SAFETY: valid main HWND.
    unsafe {
        GetClientRect(hwnd, &raw mut cr);
    }
    compute_layout(ui, cr.right.max(1), cr.bottom.max(1), BannerMode::Hidden);
}

fn register_window_classes(inst: HINSTANCE) -> Result<(), String> {
    // SAFETY: standard arrow cursor resource.
    let cursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) };
    let main_cls = wide_nul(MAIN_WINDOW_CLASS);
    let pick_cls = wide_nul(PICKER_WINDOW_CLASS);
    // SAFETY: solid class background brush owned by window class lifetime.
    let bg_brush = unsafe { CreateSolidBrush(COL_BG) };
    // SAFETY: query system big/small icon sizes for shared class icons.
    let big_sz = unsafe { GetSystemMetrics(SM_CXICON) }.max(32);
    // SAFETY: query system small icon size for shared class icon.
    let small_sz = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
    // Shared icons loaded from resource ID 1 are owned by the OS class lifetime.
    let class_icon = load_exe_icon(big_sz, IconOwnership::Shared);
    let class_icon_sm = load_exe_icon(small_sz, IconOwnership::Shared);
    // SAFETY: WNDCLASSEXW is POD; zeroed is valid before setting fields.
    let mut wc: WNDCLASSEXW = unsafe { std::mem::zeroed() };
    wc.cbSize = u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0);
    wc.lpfnWndProc = Some(main_wnd_proc);
    wc.hInstance = inst;
    wc.hIcon = class_icon;
    wc.hIconSm = class_icon_sm;
    wc.hCursor = cursor;
    wc.hbrBackground = bg_brush;
    wc.lpszClassName = main_cls.as_ptr();
    // SAFETY: class struct initialized with live pointers.
    if unsafe { RegisterClassExW(&raw const wc) } == 0 {
        let mut b = bg_brush;
        delete_brush(&mut b);
        return Err("ana pencere sınıfı kaydedilemedi".to_string());
    }
    wc.lpfnWndProc = Some(picker_wnd_proc);
    wc.lpszClassName = pick_cls.as_ptr();
    // SAFETY: picker class struct initialized cleanly.
    let _ = unsafe { RegisterClassExW(&raw const wc) };
    Ok(())
}

fn create_main_hwnd(inst: HINSTANCE) -> Result<HWND, String> {
    // SAFETY: query screen width/height.
    let sx = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    // SAFETY: query screen height.
    let sy = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: LOGICAL_WIN_W,
        bottom: LOGICAL_WIN_H,
    };
    // SAFETY: compute outer dimensions matching exact logical client area at 96 DPI.
    unsafe {
        AdjustWindowRectExForDpi(&raw mut rect, style, 0, 0, 96);
    }
    let init_w = rect.right - rect.left;
    let init_h = rect.bottom - rect.top;
    let main_cls = wide_nul(MAIN_WINDOW_CLASS);
    let title = wide_nul(&format!("Byproc v{}", env!("CARGO_PKG_VERSION")));
    // SAFETY: registered class, valid instance, NUL-terminated strings.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            main_cls.as_ptr(),
            title.as_ptr(),
            style,
            (sx - init_w) / 2,
            (sy - init_h) / 2,
            init_w,
            init_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            inst,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err("ana pencere oluşturulamadı".to_string());
    }
    let actual_dpi = query_dpi(hwnd);
    if actual_dpi != 96 {
        let mut srect = RECT {
            left: 0,
            top: 0,
            right: scale(LOGICAL_WIN_W, actual_dpi),
            bottom: scale(LOGICAL_WIN_H, actual_dpi),
        };
        // SAFETY: compute outer dimensions matching exact scaled client area.
        unsafe {
            AdjustWindowRectExForDpi(&raw mut srect, style, 0, 0, actual_dpi);
        }
        let sw = srect.right - srect.left;
        let sh = srect.bottom - srect.top;
        // SAFETY: resize & re-center window on scaled monitor.
        unsafe {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                (sx - sw) / 2,
                (sy - sh) / 2,
                sw,
                sh,
                SWP_NOZORDER,
            );
        }
    }
    Ok(hwnd)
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
    register_window_classes(inst)?;
    let _ = APP_CTX.set(AppContext {
        state,
        cmd_tx,
        prefs_path,
        visible_flag,
        current_dpi: std::sync::atomic::AtomicU32::new(96),
        edit_log_hwnd: std::sync::atomic::AtomicUsize::new(0),
        chk_autoscroll_hwnd: std::sync::atomic::AtomicUsize::new(0),
        brush_bg_addr: std::sync::atomic::AtomicUsize::new(0),
        brush_card_addr: std::sync::atomic::AtomicUsize::new(0),
        brush_console_addr: std::sync::atomic::AtomicUsize::new(0),
        ui: Mutex::new(WindowHandles::default()),
        action_result: Mutex::new(None),
    });
    let Some(c) = ctx() else {
        return Err("uygulama bağlamı başlatılamadı".to_string());
    };
    let hwnd = create_main_hwnd(inst)?;
    c.current_dpi
        .store(query_dpi(hwnd), std::sync::atomic::Ordering::Relaxed);
    // Build all child controls into a local struct so `ctx.ui` is NEVER locked
    // while Win32 dispatches synchronous WM_MEASUREITEM / WM_SIZE / WM_DRAWITEM.
    let mut local_ui = WindowHandles::default();
    build_main_controls(hwnd, inst, &mut local_ui);
    c.edit_log_hwnd.store(
        local_ui.edit_log.expose_provenance(),
        std::sync::atomic::Ordering::Relaxed,
    );
    c.chk_autoscroll_hwnd.store(
        local_ui.chk_autoscroll.expose_provenance(),
        std::sync::atomic::Ordering::Relaxed,
    );
    c.brush_bg_addr.store(
        local_ui.brush_bg.expose_provenance(),
        std::sync::atomic::Ordering::Relaxed,
    );
    c.brush_card_addr.store(
        local_ui.brush_card.expose_provenance(),
        std::sync::atomic::Ordering::Relaxed,
    );
    c.brush_console_addr.store(
        local_ui.brush_console.expose_provenance(),
        std::sync::atomic::Ordering::Relaxed,
    );
    let edit_log = local_ui.edit_log;
    let chk_autoscroll = local_ui.chk_autoscroll;
    let chk_tray = local_ui.chk_tray;
    let chk_diag_log = local_ui.chk_diag_log;
    *lock_ui(c) = local_ui;
    for ctl in [edit_log, chk_autoscroll, chk_tray, chk_diag_log] {
        // SAFETY: force full background erase now that lock-free brush addresses are stored.
        unsafe {
            InvalidateRect(ctl, std::ptr::null(), 1);
        }
    }
    on_hwnd(hwnd.expose_provenance());
    render(c);

    // SAFETY: MSG is plain POD; zeroed is valid.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: msg is live; null hwnd reads this thread's message queue.
        let msg_status = unsafe { GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) };
        if msg_status <= 0 {
            break;
        }
        let picker = lock_ui(c).picker_hwnd;
        let handled_by_dialog = if picker.is_null() {
            // SAFETY: route Tab/Shift+Tab keyboard navigation inside main window.
            unsafe { IsDialogMessageW(hwnd, &raw mut msg) != 0 }
        } else {
            // SAFETY: route keyboard navigation for open picker dialog.
            unsafe { IsDialogMessageW(picker, &raw mut msg) != 0 }
        };
        if !handled_by_dialog {
            // SAFETY: msg filled by GetMessageW.
            unsafe {
                TranslateMessage(&raw const msg);
            }
            // SAFETY: msg filled by GetMessageW.
            unsafe {
                DispatchMessageW(&raw const msg);
            }
        }
    }
    debug!("GetMessageW loop exited");
    Ok(())
}
