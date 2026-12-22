//! Visual design tokens, DPI scaling, procedural shield icon, and pure-Win32
//! owner-draw painters for `Byproc.exe`. Zero external dependencies.

use crate::state::{BannerTone, RuleRowSummary};
use windows_sys::Win32::Foundation::{COLORREF, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, Ellipse, FillRect, GetStockObject,
    RoundRect, SelectObject, SetBkMode, SetTextColor, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT,
    DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, HDC, HFONT, HGDIOBJ, NULL_PEN, PS_SOLID,
    TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{ODS_DISABLED, ODS_FOCUS, ODS_SELECTED};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIcon, DestroyIcon, DrawIconEx, LoadImageW, DI_NORMAL, HICON, IMAGE_ICON, LR_DEFAULTCOLOR,
    LR_SHARED,
};

/// Win32 resource ID embedded into `Byproc.exe` by `build.rs`.
pub const APP_ICON_RESOURCE_ID: usize = 1;

/// Exact 32×32 RGBA render of `docs/assets/byproc-logo.svg` for tray & fallback icons.
const BRAND_ICON_32_RGBA: &[u8; 32 * 32 * 4] = include_bytes!("../assets/byproc-logo-32.rgba");

/// Convert RGB bytes to Win32 `COLORREF` (`0x00BB_GGRR`).
#[expect(
    clippy::as_conversions,
    reason = "lossless u8-to-u32 widening inside const fn"
)]
pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

// Cohesive Light-Slate + Deep Navy Console palette.
pub const COL_BG: COLORREF = rgb(243, 246, 250);
pub const COL_CARD: COLORREF = rgb(255, 255, 255);
pub const COL_CARD_BORDER: COLORREF = rgb(222, 229, 238);
pub const COL_DIVIDER: COLORREF = rgb(232, 237, 244);

pub const COL_INK: COLORREF = rgb(15, 23, 42);
pub const COL_INK_SEC: COLORREF = rgb(71, 85, 105);
pub const COL_INK_MUTED: COLORREF = rgb(100, 116, 139);

pub const COL_PRIMARY: COLORREF = rgb(37, 99, 235);
pub const COL_PRIMARY_HOVER: COLORREF = rgb(29, 78, 216);
pub const COL_PRIMARY_PRESS: COLORREF = rgb(30, 64, 175);
pub const COL_PRIMARY_SOFT: COLORREF = rgb(239, 246, 255);
pub const COL_PRIMARY_BORDER: COLORREF = rgb(191, 219, 254);

pub const COL_SUCCESS: COLORREF = rgb(16, 185, 129);
pub const COL_SUCCESS_DARK: COLORREF = rgb(5, 122, 85);
pub const COL_SUCCESS_SOFT: COLORREF = rgb(236, 253, 245);
pub const COL_SUCCESS_BORDER: COLORREF = rgb(167, 243, 208);

pub const COL_AMBER: COLORREF = rgb(217, 119, 6);
pub const COL_AMBER_SOFT: COLORREF = rgb(255, 251, 235);
pub const COL_AMBER_BORDER: COLORREF = rgb(253, 230, 138);

pub const COL_DANGER: COLORREF = rgb(220, 38, 38);
pub const COL_DANGER_HOVER: COLORREF = rgb(185, 28, 28);
pub const COL_DANGER_SOFT: COLORREF = rgb(254, 242, 242);
pub const COL_DANGER_BORDER: COLORREF = rgb(254, 202, 202);

pub const COL_CONSOLE_BG: COLORREF = rgb(15, 23, 42);
pub const COL_CONSOLE_FG: COLORREF = rgb(226, 232, 240);

pub const COL_TRACK: COLORREF = rgb(226, 232, 240);
pub const COL_DISABLED_BG: COLORREF = rgb(241, 245, 249);
pub const COL_DISABLED_FG: COLORREF = rgb(148, 163, 184);
pub const COL_DISABLED_BORDER: COLORREF = rgb(226, 232, 240);

/// Scale a 96-DPI logical pixel count to physical pixels for `dpi`.
pub fn scale(px: i32, dpi: u32) -> i32 {
    let dpi_i = i32::try_from(dpi.max(96)).unwrap_or(96);
    (px * dpi_i + 48) / 96
}

fn wide_chars(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Fill a plain solid rectangle.
pub fn fill_solid(hdc: HDC, rect: &RECT, color: COLORREF) {
    // SAFETY: creating temporary solid brush for immediate FillRect + DeleteObject.
    let brush = unsafe { CreateSolidBrush(color) };
    if brush.is_null() {
        return;
    }
    // SAFETY: hdc and rect are valid; brush is non-null.
    unsafe {
        FillRect(hdc, rect, brush);
    }
    let obj: HGDIOBJ = brush.cast();
    // SAFETY: brush owned exclusively by this function.
    unsafe {
        DeleteObject(obj);
    }
}

/// Draw a crisp solid filled circle inside `rect` (smoother than small `RoundRect`).
pub fn draw_dot(hdc: HDC, rect: &RECT, fill: COLORREF) {
    // SAFETY: temporary solid brush created and deleted inside this function.
    let brush = unsafe { CreateSolidBrush(fill) };
    if brush.is_null() {
        return;
    }
    // SAFETY: stock NULL_PEN needs no deletion.
    let pen = unsafe { GetStockObject(NULL_PEN) };
    // SAFETY: selecting brush into valid DC; restored below.
    let old_brush = unsafe { SelectObject(hdc, brush.cast()) };
    // SAFETY: selecting pen into valid DC; restored below.
    let old_pen = unsafe { SelectObject(hdc, pen) };
    // SAFETY: drawing smooth ellipse inside valid DC bounds.
    unsafe {
        Ellipse(hdc, rect.left, rect.top, rect.right, rect.bottom);
    }
    // SAFETY: restoring previous brush.
    unsafe {
        SelectObject(hdc, old_brush);
    }
    // SAFETY: restoring previous pen.
    unsafe {
        SelectObject(hdc, old_pen);
    }
    let obj: HGDIOBJ = brush.cast();
    // SAFETY: brush owned exclusively by this function.
    unsafe {
        DeleteObject(obj);
    }
}

/// Draw a crisp rounded rectangle with fill and optional 1px border.
pub fn draw_round_rect(
    hdc: HDC,
    rect: &RECT,
    radius: i32,
    fill: COLORREF,
    border: Option<COLORREF>,
) {
    // SAFETY: temporary solid brush created and deleted inside this function.
    let brush = unsafe { CreateSolidBrush(fill) };
    if brush.is_null() {
        return;
    }
    let (pen, owns_pen) = if let Some(bcol) = border {
        // SAFETY: temporary solid 1px pen created and deleted inside this function.
        let p = unsafe { CreatePen(PS_SOLID, 1, bcol) };
        (p, !p.is_null())
    } else {
        // SAFETY: stock NULL_PEN does not require deletion.
        let p = unsafe { GetStockObject(NULL_PEN) };
        (p, false)
    };
    // SAFETY: selecting brush into valid DC; restoring prior object below.
    let old_brush = unsafe { SelectObject(hdc, brush.cast()) };
    // SAFETY: selecting pen into valid DC; restoring prior object below.
    let old_pen = unsafe { SelectObject(hdc, pen) };
    let diam = (radius * 2).max(2);
    // SAFETY: drawing inside valid DC bounds.
    unsafe {
        RoundRect(
            hdc,
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
            diam,
            diam,
        );
    }
    // SAFETY: restoring previous brush.
    unsafe {
        SelectObject(hdc, old_brush);
    }
    // SAFETY: restoring previous pen.
    unsafe {
        SelectObject(hdc, old_pen);
    }
    if owns_pen {
        // SAFETY: pen allocated above and no longer selected in DC.
        unsafe {
            DeleteObject(pen);
        }
    }
    let obj: HGDIOBJ = brush.cast();
    // SAFETY: brush allocated above and no longer selected in DC.
    unsafe {
        DeleteObject(obj);
    }
}

/// Draw single-line text with ellipsis clipping and transparent background.
pub fn draw_text_line(hdc: HDC, rect: &RECT, text: &str, color: COLORREF, font: HFONT, align: u32) {
    if text.is_empty() || rect.right <= rect.left || rect.bottom <= rect.top {
        return;
    }
    let wide = wide_chars(text);
    let len = i32::try_from(wide.len()).unwrap_or(0);
    if len == 0 {
        return;
    }
    let old_font = if font.is_null() {
        std::ptr::null_mut()
    } else {
        // SAFETY: selecting live font into valid DC; restored below.
        unsafe { SelectObject(hdc, font.cast()) }
    };
    // SAFETY: setting transparent text mode on valid DC.
    unsafe {
        SetBkMode(hdc, TRANSPARENT.cast_signed());
    }
    // SAFETY: setting foreground color on valid DC.
    unsafe {
        SetTextColor(hdc, color);
    }
    let mut r = *rect;
    let flags = align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX;
    // SAFETY: wide slice matches `len`; rect is writable for DrawTextW.
    unsafe {
        DrawTextW(hdc, wide.as_ptr(), len, &raw mut r, flags);
    }
    if !old_font.is_null() {
        // SAFETY: restoring previous font.
        unsafe {
            SelectObject(hdc, old_font);
        }
    }
}

/// Visual button style variant for owner-drawn buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Success,
    Secondary,
    Danger,
    Compact,
}

#[derive(Clone, Copy)]
pub struct ButtonDrawCtx<'a> {
    pub hdc: HDC,
    pub rect: &'a RECT,
    pub text: &'a str,
    pub kind: ButtonKind,
    pub item_state: u32,
    pub hovered: bool,
    pub font: HFONT,
    pub dpi: u32,
}

#[derive(Clone, Copy)]
enum ButtonDrawState {
    Disabled,
    Enabled {
        pressed: bool,
        hovered: bool,
        focused: bool,
    },
}

fn button_colors(kind: ButtonKind, state: ButtonDrawState) -> (COLORREF, COLORREF, COLORREF) {
    let ButtonDrawState::Enabled {
        pressed,
        hovered,
        focused,
    } = state
    else {
        return (COL_DISABLED_BG, COL_DISABLED_BORDER, COL_DISABLED_FG);
    };
    match kind {
        ButtonKind::Primary => {
            let bg = if pressed {
                COL_PRIMARY_PRESS
            } else if hovered {
                COL_PRIMARY_HOVER
            } else {
                COL_PRIMARY
            };
            (bg, bg, COL_CARD)
        }
        ButtonKind::Success => {
            let bg = if pressed {
                rgb(4, 96, 67)
            } else if hovered {
                rgb(6, 148, 100)
            } else {
                COL_SUCCESS_DARK
            };
            (bg, bg, COL_CARD)
        }
        ButtonKind::Secondary => {
            let bg = if pressed {
                rgb(226, 232, 240)
            } else if hovered {
                rgb(241, 245, 249)
            } else {
                COL_CARD
            };
            let b = if hovered || focused {
                rgb(148, 163, 184)
            } else {
                COL_CARD_BORDER
            };
            (bg, b, COL_INK)
        }
        ButtonKind::Danger => {
            let bg = if pressed {
                rgb(254, 202, 202)
            } else if hovered {
                COL_DANGER_SOFT
            } else {
                COL_CARD
            };
            let b = if hovered {
                COL_DANGER_HOVER
            } else {
                COL_DANGER_BORDER
            };
            (bg, b, COL_DANGER)
        }
        ButtonKind::Compact => {
            let bg = if pressed {
                rgb(226, 232, 240)
            } else if hovered {
                rgb(241, 245, 249)
            } else {
                COL_BG
            };
            let b = if hovered || focused {
                COL_PRIMARY_BORDER
            } else {
                COL_CARD_BORDER
            };
            (bg, b, COL_INK_SEC)
        }
    }
}

pub fn draw_button_item(ctx: &ButtonDrawCtx<'_>) {
    let state = if (ctx.item_state & ODS_DISABLED) != 0 {
        ButtonDrawState::Disabled
    } else {
        ButtonDrawState::Enabled {
            pressed: (ctx.item_state & ODS_SELECTED) != 0,
            hovered: ctx.hovered,
            focused: (ctx.item_state & ODS_FOCUS) != 0,
        }
    };
    let parent_bg = if matches!(ctx.kind, ButtonKind::Compact) {
        COL_CARD
    } else {
        COL_BG
    };
    fill_solid(ctx.hdc, ctx.rect, parent_bg);

    let (fill, border, fg) = button_colors(ctx.kind, state);
    let radius = scale(6, ctx.dpi);
    draw_round_rect(ctx.hdc, ctx.rect, radius, fill, Some(border));

    let mut text_rect = *ctx.rect;
    if let ButtonDrawState::Enabled {
        pressed, focused, ..
    } = state
    {
        if focused {
            let inset = RECT {
                left: ctx.rect.left + 2,
                top: ctx.rect.top + 2,
                right: ctx.rect.right - 2,
                bottom: ctx.rect.bottom - 2,
            };
            draw_round_rect(
                ctx.hdc,
                &inset,
                (radius - 2).max(2),
                fill,
                Some(COL_PRIMARY),
            );
        }
        if pressed {
            text_rect.top += 1;
            text_rect.bottom += 1;
        }
    }
    draw_text_line(ctx.hdc, &text_rect, ctx.text, fg, ctx.font, DT_CENTER);
}

#[derive(Clone, Copy)]
pub struct RuleDrawCtx<'a> {
    pub hdc: HDC,
    pub rect: &'a RECT,
    pub row: &'a RuleRowSummary,
    pub selected: bool,
    pub font_bold: HFONT,
    pub font_small: HFONT,
    pub dpi: u32,
}

fn draw_rule_badges(ctx: &RuleDrawCtx<'_>, start_x: i32, top: i32, h: i32, limit_x: i32) {
    let d = ctx.dpi;
    let mut bx = start_x;
    let mode_w = scale(42, d);
    if bx + mode_w <= limit_x {
        let br = RECT {
            left: bx,
            top: top + scale(1, d),
            right: bx + mode_w,
            bottom: top + h - scale(1, d),
        };
        let (bfill, bborder, bfg) = if ctx.row.enabled {
            (COL_PRIMARY_SOFT, COL_PRIMARY_BORDER, COL_PRIMARY)
        } else {
            (COL_DISABLED_BG, COL_DISABLED_BORDER, COL_INK_MUTED)
        };
        draw_round_rect(ctx.hdc, &br, scale(4, d), bfill, Some(bborder));
        draw_text_line(
            ctx.hdc,
            &br,
            ctx.row.mode_tag,
            bfg,
            ctx.font_small,
            DT_CENTER,
        );
        bx = br.right + scale(4, d);
    }
    if ctx.row.include_children {
        let child_w = scale(36, d);
        if bx + child_w <= limit_x {
            let br = RECT {
                left: bx,
                top: top + scale(1, d),
                right: bx + child_w,
                bottom: top + h - scale(1, d),
            };
            draw_round_rect(
                ctx.hdc,
                &br,
                scale(4, d),
                COL_SUCCESS_SOFT,
                Some(COL_SUCCESS_BORDER),
            );
            draw_text_line(
                ctx.hdc,
                &br,
                "+alt",
                COL_SUCCESS_DARK,
                ctx.font_small,
                DT_CENTER,
            );
        }
    }
}

fn draw_rule_stats(ctx: &RuleDrawCtx<'_>, text_right: i32, line1_top: i32, line1_h: i32) {
    let d = ctx.dpi;
    let stat_top = RECT {
        left: text_right + scale(4, d),
        top: line1_top,
        right: ctx.rect.right - scale(12, d),
        bottom: line1_top + line1_h,
    };
    let pkt_col = if ctx.row.packets_modified > 0 {
        COL_INK
    } else {
        COL_INK_MUTED
    };
    draw_text_line(
        ctx.hdc,
        &stat_top,
        &format!("{} pkt", ctx.row.packets_modified),
        pkt_col,
        ctx.font_bold,
        DT_RIGHT,
    );
    let stat_bot = RECT {
        left: text_right + scale(4, d),
        top: line1_top + line1_h + scale(1, d),
        right: ctx.rect.right - scale(12, d),
        bottom: ctx.rect.bottom - scale(5, d),
    };
    let (sub_text, sub_col) = if ctx.row.send_failures > 0 {
        (format!("! {} hata", ctx.row.send_failures), COL_DANGER)
    } else if !ctx.row.enabled {
        ("devre dışı".to_string(), COL_INK_MUTED)
    } else {
        (
            format!(
                "{} quic · {} udp",
                ctx.row.quic_dropped, ctx.row.udp_fakes_sent
            ),
            COL_INK_MUTED,
        )
    };
    draw_text_line(
        ctx.hdc,
        &stat_bot,
        &sub_text,
        sub_col,
        ctx.font_small,
        DT_RIGHT,
    );
}

/// Paint one modern two-line rule row inside an owner-drawn `LISTBOX`.
pub fn draw_rule_item(ctx: &RuleDrawCtx<'_>) {
    let d = ctx.dpi;
    fill_solid(
        ctx.hdc,
        ctx.rect,
        if ctx.selected {
            COL_PRIMARY_SOFT
        } else {
            COL_CARD
        },
    );
    let sep = RECT {
        left: ctx.rect.left + scale(10, d),
        top: ctx.rect.bottom - 1,
        right: ctx.rect.right - scale(10, d),
        bottom: ctx.rect.bottom,
    };
    fill_solid(ctx.hdc, &sep, COL_DIVIDER);
    if ctx.selected {
        let bar = RECT {
            left: ctx.rect.left,
            top: ctx.rect.top + scale(4, d),
            right: ctx.rect.left + scale(3, d),
            bottom: ctx.rect.bottom - scale(4, d),
        };
        fill_solid(ctx.hdc, &bar, COL_PRIMARY);
    }

    let dot_sz = scale(9, d);
    let mid_y = i32::midpoint(ctx.rect.top, ctx.rect.bottom);
    let dot_left = ctx.rect.left + scale(14, d);
    let dot_rect = RECT {
        left: dot_left,
        top: mid_y - dot_sz / 2,
        right: dot_left + dot_sz,
        bottom: mid_y + dot_sz / 2 + (dot_sz % 2),
    };
    let dot_col = if ctx.row.send_failures > 0 {
        COL_DANGER
    } else if ctx.row.enabled {
        COL_SUCCESS
    } else {
        COL_DISABLED_FG
    };
    draw_dot(ctx.hdc, &dot_rect, dot_col);

    let text_left = dot_rect.right + scale(10, d);
    let text_right = (ctx.rect.right - scale(164, d)).max(text_left + 40);
    let line1_top = ctx.rect.top + scale(6, d);
    let line1_h = scale(18, d);
    let max_name_w = (text_right - text_left - scale(96, d)).max(60);
    let est_name_w = i32::try_from(ctx.row.name.chars().count())
        .unwrap_or(8)
        .saturating_mul(scale(8, d))
        .clamp(scale(38, d), max_name_w);
    let name_rect = RECT {
        left: text_left,
        top: line1_top,
        right: text_left + est_name_w,
        bottom: line1_top + line1_h,
    };
    let name_col = if ctx.row.enabled {
        COL_INK
    } else {
        COL_INK_MUTED
    };
    draw_text_line(
        ctx.hdc,
        &name_rect,
        &ctx.row.name,
        name_col,
        ctx.font_bold,
        DT_LEFT,
    );
    draw_rule_badges(
        ctx,
        name_rect.right + scale(6, d),
        line1_top,
        line1_h,
        text_right,
    );

    let line2_rect = RECT {
        left: text_left,
        top: line1_top + line1_h + scale(1, d),
        right: text_right,
        bottom: ctx.rect.bottom - scale(5, d),
    };
    draw_text_line(
        ctx.hdc,
        &line2_rect,
        &ctx.row.criteria,
        COL_INK_MUTED,
        ctx.font_small,
        DT_LEFT,
    );
    draw_rule_stats(ctx, text_right, line1_top, line1_h);
}

/// Colors for a status banner `(bg, border, accent, fg)`.
pub fn banner_colors(tone: BannerTone) -> (COLORREF, COLORREF, COLORREF, COLORREF) {
    match tone {
        BannerTone::None => (COL_BG, COL_BG, COL_BG, COL_INK_SEC),
        BannerTone::Info => (
            COL_PRIMARY_SOFT,
            COL_PRIMARY_BORDER,
            COL_PRIMARY,
            rgb(30, 64, 175),
        ),
        BannerTone::Success => (
            COL_SUCCESS_SOFT,
            COL_SUCCESS_BORDER,
            COL_SUCCESS,
            COL_SUCCESS_DARK,
        ),
        BannerTone::Warning => (
            COL_AMBER_SOFT,
            COL_AMBER_BORDER,
            COL_AMBER,
            rgb(146, 64, 14),
        ),
        BannerTone::Error => (
            COL_DANGER_SOFT,
            COL_DANGER_BORDER,
            COL_DANGER,
            rgb(153, 27, 27),
        ),
    }
}

/// Paint a white rounded card with 1px subtle border.
pub fn draw_card(hdc: HDC, rect: &RECT, dpi: u32) {
    draw_round_rect(hdc, rect, scale(8, dpi), COL_CARD, Some(COL_CARD_BORDER));
}

#[derive(Clone, Copy)]
pub struct MetricCardSpec<'a> {
    pub rect: &'a RECT,
    pub label: &'a str,
    pub value: &'a str,
    pub value_color: COLORREF,
    pub sub: &'a str,
    pub font_small: HFONT,
    pub font_value: HFONT,
    pub dpi: u32,
}

/// Paint a compact metric KPI card (label, big value, subtle subtext).
pub fn draw_metric_card(hdc: HDC, spec: &MetricCardSpec<'_>) {
    let d = spec.dpi;
    draw_card(hdc, spec.rect, d);
    let pad_x = scale(12, d);
    let lbl_r = RECT {
        left: spec.rect.left + pad_x,
        top: spec.rect.top + scale(8, d),
        right: spec.rect.right - pad_x,
        bottom: spec.rect.top + scale(22, d),
    };
    draw_text_line(
        hdc,
        &lbl_r,
        spec.label,
        COL_INK_MUTED,
        spec.font_small,
        DT_LEFT,
    );

    let val_r = RECT {
        left: spec.rect.left + pad_x,
        top: spec.rect.top + scale(22, d),
        right: spec.rect.right - pad_x,
        bottom: spec.rect.top + scale(46, d),
    };
    draw_text_line(
        hdc,
        &val_r,
        spec.value,
        spec.value_color,
        spec.font_value,
        DT_LEFT,
    );

    let sub_r = RECT {
        left: spec.rect.left + pad_x,
        top: spec.rect.top + scale(45, d),
        right: spec.rect.right - pad_x,
        bottom: spec.rect.bottom - scale(6, d),
    };
    draw_text_line(
        hdc,
        &sub_r,
        spec.sub,
        COL_INK_MUTED,
        spec.font_small,
        DT_LEFT,
    );
}

/// Paint a rounded progress bar track + smooth filled portion using integer math.
pub fn draw_progress_bar(hdc: HDC, rect: &RECT, percent: u32, fill_color: COLORREF, dpi: u32) {
    let radius = (rect.bottom - rect.top) / 2;
    draw_round_rect(hdc, rect, radius, COL_TRACK, None);
    let pct = percent.min(100);
    if pct == 0 {
        return;
    }
    let total_w = u32::try_from((rect.right - rect.left).max(0)).unwrap_or(0);
    let fill_w = i32::try_from((total_w.saturating_mul(pct) + 50) / 100).unwrap_or(0);
    let fill_rect = RECT {
        left: rect.left,
        top: rect.top,
        right: (rect.left + fill_w.max(scale(8, dpi))).min(rect.right),
        bottom: rect.bottom,
    };
    draw_round_rect(hdc, &fill_rect, radius, fill_color, None);
}

/// Paint the compact rounded Byproc shield emblem inside `rect`.
pub fn draw_brand_badge(hdc: HDC, rect: &RECT, accent: COLORREF, dpi: u32) {
    draw_round_rect(hdc, rect, scale(9, dpi), accent, None);
    let cx = i32::midpoint(rect.left, rect.right);
    let cy = i32::midpoint(rect.top, rect.bottom);
    let s = (rect.right - rect.left).min(rect.bottom - rect.top);
    let bar_h = (s / 8).max(2);
    let r = (bar_h / 2).max(1);
    let top_bar = RECT {
        left: cx - s / 3,
        top: cy - bar_h / 2 - s / 7,
        right: cx + s / 3,
        bottom: cy + bar_h / 2 - s / 7,
    };
    let bot_l = RECT {
        left: cx - s / 3,
        top: cy - bar_h / 2 + s / 7,
        right: cx - s / 16,
        bottom: cy + bar_h / 2 + s / 7,
    };
    let bot_r = RECT {
        left: cx + s / 16,
        top: cy - bar_h / 2 + s / 7,
        right: cx + s / 3,
        bottom: cy + bar_h / 2 + s / 7,
    };
    draw_round_rect(hdc, &top_bar, r, COL_CARD, None);
    draw_round_rect(hdc, &bot_l, r, rgb(191, 219, 254), None);
    draw_round_rect(hdc, &bot_r, r, COL_CARD, None);
}

/// Paint the embedded Byproc logo icon inside `rect`, falling back to a simple
/// vector badge if the `.ico` resource was not embedded during build.
pub fn draw_brand_icon(hdc: HDC, rect: &RECT, hicon: HICON, fallback: COLORREF, dpi: u32) {
    let w = (rect.right - rect.left).max(1);
    let h = (rect.bottom - rect.top).max(1);
    if !hicon.is_null() {
        // SAFETY: hdc is valid, hicon is owned and live during WM_PAINT.
        let ok = unsafe {
            DrawIconEx(
                hdc,
                rect.left,
                rect.top,
                hicon,
                w,
                h,
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            )
        };
        if ok != 0 {
            return;
        }
    }
    draw_brand_badge(hdc, rect, fallback, dpi);
}

/// Ownership mode for `load_exe_icon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconOwnership {
    /// Caller owns the returned `HICON` and must call `destroy_hicon`.
    Owned,
    /// OS owns the returned `HICON` (`LR_SHARED`); caller must not destroy it.
    Shared,
}

/// Load the embedded `byproc.ico` resource ID `1` from the running executable.
pub fn load_exe_icon(size: i32, ownership: IconOwnership) -> HICON {
    let clamped = size.max(16);
    let flags = match ownership {
        IconOwnership::Shared => LR_SHARED | LR_DEFAULTCOLOR,
        IconOwnership::Owned => LR_DEFAULTCOLOR,
    };
    // SAFETY: NULL returns the handle to the current executable module.
    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    if hinst.is_null() {
        return std::ptr::null_mut();
    }
    let res_ptr: *const u16 = std::ptr::without_provenance(APP_ICON_RESOURCE_ID);
    // SAFETY: resource ID 1 is embedded as `ICON` by `build.rs` when available;
    // returns NULL cleanly otherwise.
    let handle = unsafe { LoadImageW(hinst, res_ptr, IMAGE_ICON, clamped, clamped, flags) };
    handle.cast()
}

/// Stamp a small crisp bottom-right circular status indicator dot onto an RGBA icon.
fn overlay_status_dot(rgba: &mut [u8], size: usize, color: [u8; 4]) {
    let r = (size * 20) / 100;
    let ring = r + (size / 18).max(1);
    let cx = size.saturating_sub(ring + 1);
    let cy = size.saturating_sub(ring + 1);
    let r_sq = r * r;
    let ring_sq = ring * ring;
    for y in 0..size {
        for x in 0..size {
            let dx = x.abs_diff(cx);
            let dy = y.abs_diff(cy);
            let dist_sq = dx * dx + dy * dy;
            if dist_sq > ring_sq {
                continue;
            }
            let idx = (y * size + x) * 4;
            if idx + 4 > rgba.len() {
                continue;
            }
            if dist_sq <= r_sq {
                rgba[idx..idx + 4].copy_from_slice(&color);
            } else {
                // Dark border ring separates the dot cleanly from copper/white pixels.
                rgba[idx..idx + 4].copy_from_slice(&[15, 23, 42, 255]);
            }
        }
    }
}

/// Build RGBA pixels from the exact chosen broken-chain logo (`byproc-logo.svg`),
/// optionally stamped with a subtle corner status dot for the system tray icon.
pub fn build_app_icon_rgba(size: u32, status_dot: Option<[u8; 4]>) -> Vec<u8> {
    let dim = usize::try_from(size).unwrap_or(32).max(1);
    let mut rgba = if dim == 32 {
        BRAND_ICON_32_RGBA.to_vec()
    } else {
        let mut out = vec![0u8; dim * dim * 4];
        for y in 0..dim {
            let sy = (y * 32) / dim;
            for x in 0..dim {
                let sx = (x * 32) / dim;
                let sidx = (sy * 32 + sx) * 4;
                let didx = (y * dim + x) * 4;
                out[didx..didx + 4].copy_from_slice(&BRAND_ICON_32_RGBA[sidx..sidx + 4]);
            }
        }
        out
    };
    if let Some(dot_color) = status_dot {
        overlay_status_dot(&mut rgba, dim, dot_color);
    }
    rgba
}

/// Convert RGBA pixels to a Win32 `HICON` (caller must call `DestroyIcon`).
pub fn create_hicon_from_rgba(size: u32, status_dot: Option<[u8; 4]>) -> HICON {
    let rgba = build_app_icon_rgba(size, status_dot);
    let dim = usize::try_from(size).unwrap_or(32);
    let mut xor_bgra = Vec::with_capacity(dim * dim * 4);
    for chunk in rgba.as_chunks::<4>().0 {
        xor_bgra.push(chunk[2]);
        xor_bgra.push(chunk[1]);
        xor_bgra.push(chunk[0]);
        xor_bgra.push(chunk[3]);
    }
    let mask_bytes = dim.div_ceil(8) * dim;
    let mut and_mask = vec![0u8; mask_bytes];
    for y in 0..dim {
        for x in 0..dim {
            if rgba[(y * dim + x) * 4 + 3] == 0 {
                let row = y * dim.div_ceil(8);
                and_mask[row + x / 8] |= 1u8 << (7 - (x % 8));
            }
        }
    }
    let sz_i = i32::try_from(size).unwrap_or(32);
    // SAFETY: valid BGRA XOR + 1-bpp AND buffers matching `size x size`.
    unsafe {
        CreateIcon(
            std::ptr::null_mut(),
            sz_i,
            sz_i,
            1,
            32,
            and_mask.as_ptr(),
            xor_bgra.as_ptr(),
        )
    }
}

pub fn destroy_hicon(icon: HICON) {
    if !icon.is_null() {
        // SAFETY: icon created by `create_hicon_from_rgba` or non-shared `load_exe_icon`.
        unsafe {
            DestroyIcon(icon);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{build_app_icon_rgba, create_hicon_from_rgba, destroy_hicon};

    #[test]
    fn brand_icon_has_transparent_corners_and_opaque_copper_body() {
        let rgba = build_app_icon_rgba(32, None);
        assert_eq!(rgba.len(), 32 * 32 * 4, "32x32 RGBA buffer size mismatch");
        assert_eq!(rgba[3], 0, "top-left corner must stay transparent");
        let center = (16 * 32 + 16) * 4;
        assert_eq!(rgba[center + 3], 255, "center pixel must be opaque");
        // Orange-copper body must dominate red over blue.
        let body = (6 * 32 + 16) * 4;
        assert!(
            rgba[body] > rgba[body + 2],
            "body should be warm rust-copper (R > B)"
        );
    }

    #[test]
    fn tray_status_dot_modifies_only_corner() {
        let base = build_app_icon_rgba(32, None);
        let dot_color = [16, 185, 129, 255];
        let dotted = build_app_icon_rgba(32, Some(dot_color));
        assert_eq!(
            base[..4],
            dotted[..4],
            "top-left corner must stay unchanged"
        );
        let dot_px = (24 * 32 + 24) * 4;
        assert_eq!(
            &dotted[dot_px..dot_px + 4],
            &dot_color,
            "bottom-right status dot must carry requested color"
        );
        let hicon = create_hicon_from_rgba(32, Some(dot_color));
        assert!(!hicon.is_null(), "CreateIcon must succeed for 32x32 RGBA");
        destroy_hicon(hicon);
    }
}
