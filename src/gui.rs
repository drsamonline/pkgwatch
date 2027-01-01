#![windows_subsystem = "windows"]

use pkgwatch::core::{
    compute_inventory_digest, export_packages, filter_catalog, filter_packages, Arch,
    ExportFormat, PackageEntry,
};
use pkgwatch::{platform, state};
use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, InvalidateRect,
    RoundRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, UpdateWindow,
    CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_QUALITY, DT_CENTER, DT_LEFT,
    DT_SINGLELINE, DT_VCENTER, FF_DONTCARE, FF_MODERN, FIXED_PITCH, FW_BOLD, FW_NORMAL,
    FW_SEMIBOLD, HBRUSH, HDC, HFONT, HPEN, OPAQUE, OUT_DEFAULT_PRECIS, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, GetModuleHandleW, LoadLibraryW};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetSaveFileNameW, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, BST_CHECKED, DRAWITEMSTRUCT, ICC_BAR_CLASSES, ICC_STANDARD_CLASSES,
    INITCOMMONCONTROLSEX, ODS_DISABLED, ODS_SELECTED, SBARS_SIZEGRIP, SB_SETTEXTW,
    STATUSCLASSNAMEW, TOOLTIPS_CLASSW, TTF_IDISHWND, TTF_SUBCLASS, TTM_ADDTOOLW,
    TTM_SETMAXTIPWIDTH, TTTOOLINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowTextLengthW, GetWindowTextW, LoadCursorW, MessageBoxW, MoveWindow, PeekMessageW,
    PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetWindowTextW, ShowWindow,
    TranslateMessage, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, BS_OWNERDRAW,
    CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL, CBS_DROPDOWNLIST, CS_HREDRAW, CS_VREDRAW,
    CW_USEDEFAULT, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, IDC_ARROW,
    MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MSG, PM_REMOVE, SW_SHOW, WM_APP,
    WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_DRAWITEM, WM_PAINT, WM_SETFONT, WM_SIZE, WNDCLASSEXW, WS_CHILD, WS_HSCROLL,
    WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

// Dark-Slate Palette (Win32 COLORREF = 0x00BBGGRR)
const CLR_BG: COLORREF = 0x0020140F; // #0F1420
const CLR_CARD: COLORREF = 0x002E1E17; // #171E2E
const CLR_BORDER: COLORREF = 0x004E3428; // #28344E
const CLR_SURFACE: COLORREF = 0x001B100B; // #0B101B
const CLR_TEXT: COLORREF = 0x00F9F5F1; // #F1F5F9
const CLR_MUTED: COLORREF = 0x00B8A394; // #94A3B8
const CLR_INDIGO: COLORREF = 0x00FF6C5B; // #5B6CFF
const CLR_EMERALD: COLORREF = 0x0081B910; // #10B981
const CLR_AMBER: COLORREF = 0x000B9EF5; // #F59E0B
const CLR_ROSE: COLORREF = 0x005E3FF4; // #F43F5E
const CLR_SLATE: COLORREF = 0x003B291E; // #1E293B

const WM_APP_TASK_DONE: u32 = WM_APP + 1;

const ID_EDIT_FILTER: usize = 101;
const ID_COMBO_ARCH: usize = 102;
const ID_CHK_SILENT: usize = 103;
const ID_BTN_SCAN: usize = 104;
const ID_BTN_UPDATES: usize = 105;
const ID_BTN_UPDATE_ALL: usize = 106;
const ID_BTN_INSTALL: usize = 107;
const ID_BTN_CATALOG: usize = 108;
const ID_BTN_SETUP_WINGET: usize = 109;
const ID_BTN_DOWNLOAD: usize = 110;
const ID_BTN_SCHEDULE: usize = 111;
const ID_BTN_UNINSTALL: usize = 112;
const ID_BTN_EXPORT: usize = 113;
const ID_EDIT_OUTPUT: usize = 114;
const ID_STATUSBAR: usize = 115;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusPill {
    Ready,
    WingetOk,
    Updating,
    WingetMissing,
}

impl StatusPill {
    fn label(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::WingetOk => "WINGET OK",
            Self::Updating => "WORKING",
            Self::WingetMissing => "WINGET MISSING",
        }
    }

    fn color(self) -> COLORREF {
        match self {
            Self::Ready => CLR_INDIGO,
            Self::WingetOk => CLR_EMERALD,
            Self::Updating => CLR_AMBER,
            Self::WingetMissing => CLR_ROSE,
        }
    }
}

struct TaskResult {
    output: Option<String>,
    status_text: String,
    pill: StatusPill,
    inventory: Option<Vec<PackageEntry>>,
    scan_count: Option<usize>,
    update_count: Option<usize>,
    sha256: Option<String>,
    crc32: Option<u32>,
    error_title: Option<String>,
}

struct GuiHandles {
    hwnd_main: HWND,
    lbl_filter: HWND,
    edit_filter: HWND,
    lbl_arch: HWND,
    combo_arch: HWND,
    chk_silent: HWND,
    btn_scan: HWND,
    btn_updates: HWND,
    btn_update_all: HWND,
    btn_install: HWND,
    btn_catalog: HWND,
    btn_setup_winget: HWND,
    btn_download: HWND,
    btn_schedule: HWND,
    btn_uninstall: HWND,
    btn_export: HWND,
    edit_output: HWND,
    status_bar: HWND,
    tooltip: HWND,
    font_title: HFONT,
    font_ui: HFONT,
    font_bold: HFONT,
    font_mono: HFONT,
    bg_brush: HBRUSH,
    card_brush: HBRUSH,
    surface_brush: HBRUSH,
    pill: StatusPill,
    is_busy: bool,
    cached_inventory: Vec<PackageEntry>,
}

impl Default for GuiHandles {
    fn default() -> Self {
        Self {
            hwnd_main: std::ptr::null_mut(),
            lbl_filter: std::ptr::null_mut(),
            edit_filter: std::ptr::null_mut(),
            lbl_arch: std::ptr::null_mut(),
            combo_arch: std::ptr::null_mut(),
            chk_silent: std::ptr::null_mut(),
            btn_scan: std::ptr::null_mut(),
            btn_updates: std::ptr::null_mut(),
            btn_update_all: std::ptr::null_mut(),
            btn_install: std::ptr::null_mut(),
            btn_catalog: std::ptr::null_mut(),
            btn_setup_winget: std::ptr::null_mut(),
            btn_download: std::ptr::null_mut(),
            btn_schedule: std::ptr::null_mut(),
            btn_uninstall: std::ptr::null_mut(),
            btn_export: std::ptr::null_mut(),
            edit_output: std::ptr::null_mut(),
            status_bar: std::ptr::null_mut(),
            tooltip: std::ptr::null_mut(),
            font_title: std::ptr::null_mut(),
            font_ui: std::ptr::null_mut(),
            font_bold: std::ptr::null_mut(),
            font_mono: std::ptr::null_mut(),
            bg_brush: std::ptr::null_mut(),
            card_brush: std::ptr::null_mut(),
            surface_brush: std::ptr::null_mut(),
            pill: StatusPill::Ready,
            is_busy: false,
            cached_inventory: Vec::new(),
        }
    }
}

thread_local! {
    static GUI: RefCell<GuiHandles> = RefCell::new(GuiHandles::default());
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn enable_dark_titlebar(hwnd: HWND) {
    unsafe {
        let dll = to_wide("dwmapi.dll");
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod.is_null() {
            return;
        }
        let proc_name = b"DwmSetWindowAttribute\0";
        if let Some(addr) = GetProcAddress(hmod, proc_name.as_ptr()) {
            type DwmSetWindowAttributeFn =
                unsafe extern "system" fn(HWND, u32, *const std::ffi::c_void, u32) -> i32;
            let func: DwmSetWindowAttributeFn = std::mem::transmute(addr);
            let dark: i32 = 1;
            // DWMWA_USE_IMMERSIVE_DARK_MODE = 20
            let _ = func(
                hwnd,
                20,
                &dark as *const i32 as *const std::ffi::c_void,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}

fn get_window_text(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..copied as usize])
}

fn set_window_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn set_status(hwnd_sb: HWND, text: &str) {
    if hwnd_sb.is_null() {
        return;
    }
    let w = to_wide(text);
    unsafe {
        SendMessageW(hwnd_sb, SB_SETTEXTW, 0, w.as_ptr() as LPARAM);
    }
}

fn show_msg(hwnd: HWND, title: &str, msg: &str, flags: u32) {
    let wt = to_wide(title);
    let wm = to_wide(msg);
    unsafe {
        MessageBoxW(hwnd, wm.as_ptr(), wt.as_ptr(), flags);
    }
}

fn add_tooltip(tooltip: HWND, parent: HWND, target: HWND, text: &str) {
    if tooltip.is_null() || target.is_null() {
        return;
    }
    let mut wtext = to_wide(text);
    let mut ti: TTTOOLINFOW = unsafe { std::mem::zeroed() };
    ti.cbSize = std::mem::size_of::<TTTOOLINFOW>() as u32;
    ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = parent;
    ti.uId = target as usize;
    ti.lpszText = wtext.as_mut_ptr();
    unsafe {
        SendMessageW(tooltip, TTM_ADDTOOLW, 0, &ti as *const TTTOOLINFOW as LPARAM);
    }
}

fn create_ui_font(name: &str, height: i32, weight: u32, pitch_family: u8) -> HFONT {
    let wname = to_wide(name);
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            DEFAULT_QUALITY as u32,
            pitch_family as u32,
            wname.as_ptr(),
        )
    }
}

fn set_font(hwnd: HWND, font: HFONT) {
    if !hwnd.is_null() && !font.is_null() {
        unsafe {
            SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
        }
    }
}

fn selected_arch(combo: HWND) -> Arch {
    let idx = unsafe { SendMessageW(combo, CB_GETCURSEL, 0, 0) };
    match idx {
        1 => Arch::X64,
        2 => Arch::X86,
        _ => Arch::All,
    }
}

fn is_silent_checked(chk: HWND) -> bool {
    unsafe { SendMessageW(chk, BM_GETCHECK, 0, 0) == BST_CHECKED as isize }
}

fn button_color(id: usize) -> COLORREF {
    match id {
        ID_BTN_SCAN | ID_BTN_UPDATES | ID_BTN_SETUP_WINGET => CLR_INDIGO,
        ID_BTN_UPDATE_ALL | ID_BTN_INSTALL | ID_BTN_CATALOG => CLR_EMERALD,
        ID_BTN_DOWNLOAD | ID_BTN_SCHEDULE => CLR_AMBER,
        ID_BTN_UNINSTALL => CLR_ROSE,
        _ => CLR_SLATE,
    }
}

fn darken_color(clr: COLORREF, delta: u32) -> COLORREF {
    let r = (clr & 0xFF).saturating_sub(delta);
    let g = ((clr >> 8) & 0xFF).saturating_sub(delta);
    let b = ((clr >> 16) & 0xFF).saturating_sub(delta);
    (b << 16) | (g << 8) | r
}

fn draw_card(hdc: HDC, rect: &RECT, fill: COLORREF, border: COLORREF) {
    unsafe {
        let brush = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, 1, border);
        let old_b = SelectObject(hdc, brush as _);
        let old_p = SelectObject(hdc, pen as _);
        RoundRect(hdc, rect.left, rect.top, rect.right, rect.bottom, 10, 10);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        DeleteObject(brush as _);
        DeleteObject(pen as _);
    }
}

fn draw_owner_button(dis: &DRAWITEMSTRUCT) {
    let id = dis.CtlID as usize;
    let base_clr = button_color(id);
    let is_disabled = (dis.itemState & ODS_DISABLED) != 0;
    let is_pressed = (dis.itemState & ODS_SELECTED) != 0;

    let fill_clr = if is_disabled {
        CLR_SLATE
    } else if is_pressed {
        darken_color(base_clr, 28)
    } else {
        base_clr
    };
    let border_clr = if is_disabled {
        CLR_BORDER
    } else {
        darken_color(base_clr, 15)
    };
    let text_clr = if is_disabled { CLR_MUTED } else { CLR_TEXT };

    unsafe {
        let bg = CreateSolidBrush(CLR_CARD);
        FillRect(dis.hDC, &dis.rcItem, bg);
        DeleteObject(bg as _);

        let brush = CreateSolidBrush(fill_clr);
        let pen: HPEN = CreatePen(PS_SOLID, 1, border_clr);
        let old_b = SelectObject(dis.hDC, brush as _);
        let old_p = SelectObject(dis.hDC, pen as _);
        RoundRect(
            dis.hDC,
            dis.rcItem.left,
            dis.rcItem.top,
            dis.rcItem.right,
            dis.rcItem.bottom,
            8,
            8,
        );
        SelectObject(dis.hDC, old_b);
        SelectObject(dis.hDC, old_p);
        DeleteObject(brush as _);
        DeleteObject(pen as _);

        let label = get_window_text(dis.hwndItem);
        let mut wlabel = to_wide(&label);
        let mut rc = dis.rcItem;
        if is_pressed {
            rc.top += 1;
            rc.left += 1;
        }
        SetBkMode(dis.hDC, TRANSPARENT as i32);
        SetTextColor(dis.hDC, text_clr);
        DrawTextW(
            dis.hDC,
            wlabel.as_mut_ptr(),
            -1,
            &mut rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
    }
}

fn paint_window(hwnd: HWND) {
    let mut rc_client: RECT = unsafe { std::mem::zeroed() };
    unsafe { GetClientRect(hwnd, &mut rc_client) };
    let w = (rc_client.right - rc_client.left).max(780);
    let h = (rc_client.bottom - rc_client.top).max(560);
    let pad = 14;
    let cw = w - pad * 2;

    let mut ps: windows_sys::Win32::Graphics::Gdi::PAINTSTRUCT = unsafe { std::mem::zeroed() };
    let hdc = unsafe { windows_sys::Win32::Graphics::Gdi::BeginPaint(hwnd, &mut ps) };

    let (font_title, font_ui, pill) = GUI.with(|cell| {
        let g = cell.borrow();
        (g.font_title, g.font_ui, g.pill)
    });

    // Header banner card
    let rc_header = RECT {
        left: pad,
        top: 10,
        right: pad + cw,
        bottom: 66,
    };
    draw_card(hdc, &rc_header, CLR_CARD, CLR_BORDER);

    unsafe {
        SetBkMode(hdc, TRANSPARENT as i32);
        let old_font = SelectObject(hdc, font_title as _);
        SetTextColor(hdc, CLR_TEXT);
        let mut title = to_wide("pkgwatch");
        let mut rc_title = RECT {
            left: pad + 16,
            top: 16,
            right: pad + 300,
            bottom: 42,
        };
        DrawTextW(hdc, title.as_mut_ptr(), -1, &mut rc_title, DT_LEFT | DT_SINGLELINE);

        SelectObject(hdc, font_ui as _);
        SetTextColor(hdc, CLR_MUTED);
        let mut sub = to_wide("Software Inventory, Patch Manager & Silent Installer");
        let mut rc_sub = RECT {
            left: pad + 16,
            top: 42,
            right: pad + 520,
            bottom: 62,
        };
        DrawTextW(hdc, sub.as_mut_ptr(), -1, &mut rc_sub, DT_LEFT | DT_SINGLELINE);

        // Live status pill
        let rc_pill = RECT {
            left: pad + cw - 148,
            top: 24,
            right: pad + cw - 16,
            bottom: 52,
        };
        draw_card(hdc, &rc_pill, pill.color(), darken_color(pill.color(), 20));
        SetTextColor(hdc, CLR_TEXT);
        let mut pill_txt = to_wide(pill.label());
        let mut rc_pill_txt = rc_pill;
        DrawTextW(
            hdc,
            pill_txt.as_mut_ptr(),
            -1,
            &mut rc_pill_txt,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        SelectObject(hdc, old_font);
    }

    // Filter card
    let rc_filter = RECT {
        left: pad,
        top: 76,
        right: pad + cw,
        bottom: 132,
    };
    draw_card(hdc, &rc_filter, CLR_CARD, CLR_BORDER);

    // Actions card
    let rc_actions = RECT {
        left: pad,
        top: 142,
        right: pad + cw,
        bottom: 234,
    };
    draw_card(hdc, &rc_actions, CLR_CARD, CLR_BORDER);

    // Output card
    let rc_output = RECT {
        left: pad,
        top: 244,
        right: pad + cw,
        bottom: h - 30,
    };
    draw_card(hdc, &rc_output, CLR_CARD, CLR_BORDER);

    unsafe {
        windows_sys::Win32::Graphics::Gdi::EndPaint(hwnd, &ps);
    }
}

fn layout_controls(hwnd: HWND) {
    let mut rc: RECT = unsafe { std::mem::zeroed() };
    unsafe {
        GetClientRect(hwnd, &mut rc);
    }
    let w = (rc.right - rc.left).max(780);
    let h = (rc.bottom - rc.top).max(560);
    let pad = 14;
    let cw = w - pad * 2;

    GUI.with(|cell| {
        let g = cell.borrow();
        unsafe {
            // Filter card controls (top=76..132)
            MoveWindow(g.lbl_filter, pad + 14, 94, 118, 22, 1);
            let edit_w = (cw - 355).max(160);
            MoveWindow(g.edit_filter, pad + 136, 91, edit_w, 25, 1);
            let arch_x = pad + 136 + edit_w + 14;
            MoveWindow(g.lbl_arch, arch_x, 94, 42, 22, 1);
            MoveWindow(g.combo_arch, arch_x + 44, 91, 74, 120, 1);
            MoveWindow(g.chk_silent, arch_x + 130, 93, 72, 22, 1);

            // Actions card: 2 rows of 5 buttons (top=142..234)
            let gap = 8;
            let btn_w = (cw - 28 - gap * 4) / 5;
            let btn_h = 32;
            let row1_y = 152;
            let row2_y = 192;
            let row1 = [
                g.btn_scan,
                g.btn_updates,
                g.btn_update_all,
                g.btn_install,
                g.btn_catalog,
            ];
            let row2 = [
                g.btn_setup_winget,
                g.btn_download,
                g.btn_schedule,
                g.btn_uninstall,
                g.btn_export,
            ];
            for (idx, &btn) in row1.iter().enumerate() {
                let x = pad + 14 + (idx as i32) * (btn_w + gap);
                MoveWindow(btn, x, row1_y, btn_w, btn_h, 1);
            }
            for (idx, &btn) in row2.iter().enumerate() {
                let x = pad + 14 + (idx as i32) * (btn_w + gap);
                MoveWindow(btn, x, row2_y, btn_w, btn_h, 1);
            }

            // Output card (top=244..h-30)
            let out_h = (h - 30 - 244 - 24).max(160);
            MoveWindow(g.edit_output, pad + 12, 256, cw - 24, out_h, 1);
            MoveWindow(g.status_bar, 0, h - 22, w, 22, 1);
        }
    });
}

fn spawn_bg_task<F>(f: F)
where
    F: FnOnce() -> TaskResult + Send + 'static,
{
    let already_busy = GUI.with(|cell| {
        let mut g = cell.borrow_mut();
        if g.is_busy {
            true
        } else {
            g.is_busy = true;
            g.pill = StatusPill::Updating;
            set_status(g.status_bar, "Working in background...");
            unsafe {
                InvalidateRect(g.hwnd_main, std::ptr::null(), 0);
            }
            false
        }
    });
    if already_busy {
        return;
    }

    let hwnd_addr = GUI.with(|cell| cell.borrow().hwnd_main as usize);
    std::thread::spawn(move || {
        let result = f();
        let boxed = Box::into_raw(Box::new(result));
        unsafe {
            PostMessageW(hwnd_addr as HWND, WM_APP_TASK_DONE, 0, boxed as LPARAM);
        }
    });
}

fn format_inventory_text(items: &[PackageEntry], filter: &str, arch: Arch) -> (String, usize) {
    let matched = filter_packages(items, Some(filter), arch);
    let mut text = format!(
        "{:<42} {:<16} {:<24} {:<5} {}\r\n{}\r\n",
        "Name",
        "Version",
        "Publisher",
        "Arch",
        "Scope",
        "-".repeat(98)
    );
    for p in &matched {
        let name: String = p.name.chars().take(40).collect();
        let ver: String = p.version.chars().take(15).collect();
        let pub_s: String = p.publisher.chars().take(22).collect();
        text.push_str(&format!(
            "{:<42} {:<16} {:<24} {:<5} {}\r\n",
            name, ver, pub_s, p.arch, p.scope
        ));
    }
    (text, matched.len())
}

fn handle_scan() {
    let (filter, arch) = GUI.with(|cell| {
        let g = cell.borrow();
        (get_window_text(g.edit_filter), selected_arch(g.combo_arch))
    });

    spawn_bg_task(move || match platform::scan_installed_packages() {
        Ok(items) => {
            let (sha, crc) = compute_inventory_digest(&items);
            let (text, count) = format_inventory_text(&items, &filter, arch);
            let pill = if platform::winget_version().is_some() {
                StatusPill::WingetOk
            } else {
                StatusPill::WingetMissing
            };
            TaskResult {
                output: Some(text),
                status_text: format!("Scanned {} installed package(s) ({} shown).", items.len(), count),
                pill,
                inventory: Some(items),
                scan_count: Some(count),
                update_count: None,
                sha256: Some(sha),
                crc32: Some(crc),
                error_title: None,
            }
        }
        Err(e) => TaskResult {
            output: Some(format!("Scan failed: {e}")),
            status_text: "Scan failed.".to_string(),
            pill: StatusPill::Ready,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: Some("Scan Failed".to_string()),
        },
    });
}

fn handle_updates() {
    spawn_bg_task(move || {
        let report = platform::check_winget_updates();
        let mut text = format!(
            "{}\r\nwinget: {}\r\n\r\n",
            report.message,
            report.winget_version.as_deref().unwrap_or("unavailable")
        );
        if !report.updates.is_empty() {
            text.push_str(&format!(
                "{:<32} {:<30} {:<14} {:<14} Source\r\n{}\r\n",
                "Name",
                "Id",
                "Installed",
                "Available",
                "-".repeat(98)
            ));
            for u in &report.updates {
                let name: String = u.name.chars().take(30).collect();
                let id: String = u.id.chars().take(28).collect();
                text.push_str(&format!(
                    "{:<32} {:<30} {:<14} {:<14} {}\r\n",
                    name, id, u.installed_version, u.available_version, u.source
                ));
            }
        }
        let pill = if report.winget_available {
            StatusPill::WingetOk
        } else {
            StatusPill::WingetMissing
        };
        TaskResult {
            output: Some(text),
            status_text: report.message,
            pill,
            inventory: None,
            scan_count: None,
            update_count: Some(report.updates.len()),
            sha256: None,
            crc32: None,
            error_title: None,
        }
    });
}

fn handle_update_all() {
    let silent = GUI.with(|cell| is_silent_checked(cell.borrow().chk_silent));
    let dry_run = state::is_test_mode();
    spawn_bg_task(move || {
        let excluded = state::load_state().excluded_ids;
        let plan = platform::run_update_all(silent, dry_run, &excluded);
        let text = format!(
            "Action: update-all\r\nCommand: {} {}\r\nExecuted: {} (exit={:?})\r\n\r\n{}",
            plan.command,
            plan.args.join(" "),
            plan.executed,
            plan.exit_code,
            plan.output.replace('\n', "\r\n")
        );
        TaskResult {
            output: Some(text),
            status_text: format!("Update-all finished (exit={:?}).", plan.exit_code),
            pill: StatusPill::WingetOk,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: None,
        }
    });
}

fn handle_catalog() {
    let query = GUI.with(|cell| get_window_text(cell.borrow().edit_filter));
    let apps = filter_catalog(None, Some(&query));
    let mut text = format!(
        "Built-in Curated Catalog ({} app(s))\r\nType a Winget ID in Filter/ID box and click Install or Download Cache.\r\n\r\n{:<12} {:<26} {:<32} {}\r\n{}\r\n",
        apps.len(),
        "Category",
        "Name",
        "Winget ID",
        "Description",
        "-".repeat(100)
    );
    for a in &apps {
        text.push_str(&format!(
            "{:<12} {:<26} {:<32} {}\r\n",
            a.category, a.name, a.id, a.description
        ));
    }
    GUI.with(|cell| {
        let g = cell.borrow();
        set_window_text(g.edit_output, &text);
        set_status(g.status_bar, &format!("Showing {} catalog app(s).", apps.len()));
    });
}

fn handle_setup_winget() {
    let dry_run = state::is_test_mode();
    spawn_bg_task(move || match platform::ensure_winget(dry_run) {
        Ok(rep) => {
            let text = format!(
                "Auto-Setup Winget\r\nAvailable: {}\r\nVersion: {}\r\nAction: {}\r\nInstaller: {}\r\n\r\n{}",
                rep.winget_available,
                rep.winget_version.as_deref().unwrap_or("unavailable"),
                rep.action_taken,
                rep.installer_path,
                rep.message
            );
            TaskResult {
                output: Some(text),
                status_text: rep.message,
                pill: if rep.winget_available {
                    StatusPill::WingetOk
                } else {
                    StatusPill::WingetMissing
                },
                inventory: None,
                scan_count: None,
                update_count: None,
                sha256: None,
                crc32: None,
                error_title: None,
            }
        }
        Err(e) => TaskResult {
            output: Some(format!("Auto-Setup Winget failed: {e}")),
            status_text: "Auto-Setup Winget failed.".to_string(),
            pill: StatusPill::WingetMissing,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: Some("Setup Error".to_string()),
        },
    });
}

fn handle_install() {
    let (hwnd, target, silent) = GUI.with(|cell| {
        let g = cell.borrow();
        (
            g.hwnd_main,
            get_window_text(g.edit_filter),
            is_silent_checked(g.chk_silent),
        )
    });
    let id = target.trim().to_string();
    if id.is_empty() {
        show_msg(
            hwnd,
            "Install Package",
            "Enter a winget package ID (e.g. Git.Git) in the Filter / ID box first.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }
    let dry_run = state::is_test_mode();
    spawn_bg_task(move || {
        let plan = platform::run_install(&id, silent, dry_run);
        let text = format!(
            "Action: install {}\r\nCommand: {} {}\r\nExecuted: {} (exit={:?})\r\n\r\n{}",
            plan.target,
            plan.command,
            plan.args.join(" "),
            plan.executed,
            plan.exit_code,
            plan.output.replace('\n', "\r\n")
        );
        TaskResult {
            output: Some(text),
            status_text: format!("Install '{}' finished (exit={:?}).", id, plan.exit_code),
            pill: StatusPill::WingetOk,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: None,
        }
    });
}

fn handle_download() {
    let (hwnd, target) = GUI.with(|cell| {
        let g = cell.borrow();
        (g.hwnd_main, get_window_text(g.edit_filter))
    });
    let id = target.trim().to_string();
    if id.is_empty() {
        show_msg(
            hwnd,
            "Download Cache",
            "Enter a winget package ID (e.g. 7zip.7zip) in the Filter / ID box first.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }
    let dry_run = state::is_test_mode();
    spawn_bg_task(move || match platform::run_download(&id, None, dry_run) {
        Ok(plan) => {
            let text = format!(
                "Action: download {}\r\nCommand: {} {}\r\nExecuted: {} (exit={:?})\r\n\r\n{}",
                plan.target,
                plan.command,
                plan.args.join(" "),
                plan.executed,
                plan.exit_code,
                plan.output.replace('\n', "\r\n")
            );
            TaskResult {
                output: Some(text),
                status_text: format!("Download '{}' finished (exit={:?}).", id, plan.exit_code),
                pill: StatusPill::WingetOk,
                inventory: None,
                scan_count: None,
                update_count: None,
                sha256: None,
                crc32: None,
                error_title: None,
            }
        }
        Err(e) => TaskResult {
            output: Some(format!("Download failed: {e}")),
            status_text: "Download failed.".to_string(),
            pill: StatusPill::Ready,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: Some("Download Error".to_string()),
        },
    });
}

fn handle_schedule() {
    let mode = GUI.with(|cell| {
        let raw = get_window_text(cell.borrow().edit_filter)
            .trim()
            .to_ascii_lowercase();
        match raw.as_str() {
            "weekly" | "off" | "daily" => raw,
            _ => "daily".to_string(),
        }
    });
    let dry_run = state::is_test_mode();
    spawn_bg_task(move || match platform::run_schedule(&mode, dry_run) {
        Ok(plan) => {
            let text = format!(
                "Action: schedule ({})\r\nCommand: {} {}\r\nExecuted: {} (exit={:?})\r\n\r\n{}",
                mode,
                plan.command,
                plan.args.join(" "),
                plan.executed,
                plan.exit_code,
                plan.output.replace('\n', "\r\n")
            );
            TaskResult {
                output: Some(text),
                status_text: format!("Schedule '{}' finished (exit={:?}).", mode, plan.exit_code),
                pill: StatusPill::Ready,
                inventory: None,
                scan_count: None,
                update_count: None,
                sha256: None,
                crc32: None,
                error_title: None,
            }
        }
        Err(e) => TaskResult {
            output: Some(format!("Schedule failed: {e}")),
            status_text: "Schedule failed.".to_string(),
            pill: StatusPill::Ready,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: Some("Schedule Error".to_string()),
        },
    });
}

fn handle_uninstall() {
    let (hwnd, target, silent, cached) = GUI.with(|cell| {
        let g = cell.borrow();
        (
            g.hwnd_main,
            get_window_text(g.edit_filter),
            is_silent_checked(g.chk_silent),
            g.cached_inventory.clone(),
        )
    });

    let q = target.trim().to_string();
    if q.is_empty() {
        show_msg(
            hwnd,
            "Uninstall Package",
            "Enter a package name or winget ID in the Filter / ID box first.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }

    let dry_run = state::is_test_mode();
    spawn_bg_task(move || {
        let items = if cached.is_empty() {
            platform::scan_installed_packages().unwrap_or_default()
        } else {
            cached
        };
        let needle = q.to_ascii_lowercase();
        let found = items
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&q))
            .or_else(|| {
                items
                    .iter()
                    .find(|p| p.name.to_ascii_lowercase().contains(&needle))
            });

        let plan = if let Some(pkg) = found {
            match platform::run_uninstall(pkg, silent, dry_run) {
                Ok(p) => p,
                Err(_) => platform::run_winget_uninstall(&q, silent, dry_run),
            }
        } else {
            platform::run_winget_uninstall(&q, silent, dry_run)
        };

        let text = format!(
            "Action: uninstall {}\r\nCommand: {} {}\r\nExecuted: {} (exit={:?})\r\n\r\n{}",
            plan.target,
            plan.command,
            plan.args.join(" "),
            plan.executed,
            plan.exit_code,
            plan.output.replace('\n', "\r\n")
        );
        TaskResult {
            output: Some(text),
            status_text: format!("Uninstall '{}' finished (exit={:?}).", plan.target, plan.exit_code),
            pill: StatusPill::Ready,
            inventory: None,
            scan_count: None,
            update_count: None,
            sha256: None,
            crc32: None,
            error_title: None,
        }
    });
}

fn handle_export() {
    let (hwnd, filter, arch, mut items) = GUI.with(|cell| {
        let g = cell.borrow();
        (
            g.hwnd_main,
            get_window_text(g.edit_filter),
            selected_arch(g.combo_arch),
            g.cached_inventory.clone(),
        )
    });

    if items.is_empty() {
        if let Ok(scanned) = platform::scan_installed_packages() {
            items = scanned;
        }
    }

    let mut file_buf = [0u16; 512];
    let default_name = to_wide("pkgwatch-inventory.json");
    let copy_len = default_name.len().min(file_buf.len());
    file_buf[..copy_len].copy_from_slice(&default_name[..copy_len]);

    let filter_spec: Vec<u16> =
        "JSON (*.json)\0*.json\0CSV (*.csv)\0*.csv\0Markdown (*.md)\0*.md\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let def_ext = to_wide("json");

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter_spec.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;

    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return;
    }

    let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path = PathBuf::from(String::from_utf16_lossy(&file_buf[..end]));
    let format = ExportFormat::from_path(&path);
    let matched = filter_packages(&items, Some(&filter), arch);

    match export_packages(&matched, format).and_then(|c| {
        fs::write(&path, c).map_err(|e| format!("Failed to write '{}': {e}", path.display()))
    }) {
        Ok(()) => {
            let mut st = state::load_state();
            st.last_export_format = format.as_str().to_string();
            let _ = state::save_state(&st, false);
            GUI.with(|cell| {
                set_status(
                    cell.borrow().status_bar,
                    &format!("Exported {} package(s) to {}", matched.len(), path.display()),
                );
            });
        }
        Err(e) => {
            show_msg(hwnd, "Export Failed", &e, MB_OK | MB_ICONERROR);
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            enable_dark_titlebar(hwnd);

            let hinst = GetModuleHandleW(std::ptr::null());
            let bg_brush = CreateSolidBrush(CLR_BG);
            let card_brush = CreateSolidBrush(CLR_CARD);
            let surface_brush = CreateSolidBrush(CLR_SURFACE);

            let font_title = create_ui_font("Segoe UI", -20, FW_BOLD, FF_DONTCARE);
            let font_ui = create_ui_font("Segoe UI", -14, FW_NORMAL, FF_DONTCARE);
            let font_bold = create_ui_font("Segoe UI", -14, FW_SEMIBOLD, FF_DONTCARE);
            let font_mono =
                create_ui_font("Consolas", -13, FW_NORMAL, FIXED_PITCH | FF_MODERN);

            let w_static = to_wide("STATIC");
            let w_edit = to_wide("EDIT");
            let w_combo = to_wide("COMBOBOX");
            let w_btn = to_wide("BUTTON");

            let lbl_filter = CreateWindowExW(
                0,
                w_static.as_ptr(),
                to_wide("Filter / ID / Query:").as_ptr(),
                WS_CHILD | WS_VISIBLE,
                0,
                0,
                0,
                0,
                hwnd,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            let edit_filter = CreateWindowExW(
                0,
                w_edit.as_ptr(),
                to_wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
                0,
                0,
                0,
                0,
                hwnd,
                ID_EDIT_FILTER as _,
                hinst,
                std::ptr::null(),
            );
            let lbl_arch = CreateWindowExW(
                0,
                w_static.as_ptr(),
                to_wide("Arch:").as_ptr(),
                WS_CHILD | WS_VISIBLE,
                0,
                0,
                0,
                0,
                hwnd,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            let combo_arch = CreateWindowExW(
                0,
                w_combo.as_ptr(),
                to_wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
                0,
                0,
                0,
                0,
                hwnd,
                ID_COMBO_ARCH as _,
                hinst,
                std::ptr::null(),
            );
            for opt in ["All", "x64", "x86"] {
                let w = to_wide(opt);
                SendMessageW(combo_arch, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
            }
            SendMessageW(combo_arch, CB_SETCURSEL, 0, 0);

            let chk_silent = CreateWindowExW(
                0,
                w_btn.as_ptr(),
                to_wide("Silent").as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
                0,
                0,
                0,
                0,
                hwnd,
                ID_CHK_SILENT as _,
                hinst,
                std::ptr::null(),
            );

            let make_btn = |id: usize, text: &str| -> HWND {
                CreateWindowExW(
                    0,
                    w_btn.as_ptr(),
                    to_wide(text).as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                    0,
                    0,
                    0,
                    0,
                    hwnd,
                    id as _,
                    hinst,
                    std::ptr::null(),
                )
            };

            let btn_scan = make_btn(ID_BTN_SCAN, "Scan Installed");
            let btn_updates = make_btn(ID_BTN_UPDATES, "Check Updates");
            let btn_update_all = make_btn(ID_BTN_UPDATE_ALL, "Update All");
            let btn_install = make_btn(ID_BTN_INSTALL, "Install");
            let btn_catalog = make_btn(ID_BTN_CATALOG, "Catalog");
            let btn_setup_winget = make_btn(ID_BTN_SETUP_WINGET, "Auto-Setup Winget");
            let btn_download = make_btn(ID_BTN_DOWNLOAD, "Download Cache");
            let btn_schedule = make_btn(ID_BTN_SCHEDULE, "Schedule");
            let btn_uninstall = make_btn(ID_BTN_UNINSTALL, "Uninstall");
            let btn_export = make_btn(ID_BTN_EXPORT, "Export");

            let edit_output = CreateWindowExW(
                0,
                w_edit.as_ptr(),
                to_wide(
                    "Ready. Click 'Scan Installed' to inspect registry software, 'Catalog' to browse curated apps, or 'Check Updates' for winget upgrades.",
                )
                .as_ptr(),
                WS_CHILD
                    | WS_VISIBLE
                    | WS_VSCROLL
                    | WS_HSCROLL
                    | ES_MULTILINE as u32
                    | ES_READONLY as u32
                    | ES_AUTOVSCROLL as u32
                    | ES_AUTOHSCROLL as u32,
                0,
                0,
                0,
                0,
                hwnd,
                ID_EDIT_OUTPUT as _,
                hinst,
                std::ptr::null(),
            );

            let status_bar = CreateWindowExW(
                0,
                STATUSCLASSNAMEW,
                to_wide("").as_ptr(),
                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                0,
                0,
                0,
                0,
                hwnd,
                ID_STATUSBAR as _,
                hinst,
                std::ptr::null(),
            );

            let tooltip = CreateWindowExW(
                0,
                TOOLTIPS_CLASSW,
                std::ptr::null(),
                WS_POPUP_SAFE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                hwnd,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            SendMessageW(tooltip, TTM_SETMAXTIPWIDTH, 0, 320);

            add_tooltip(tooltip, hwnd, btn_scan, "Scan HKLM, WOW6432Node, and HKCU Uninstall keys");
            add_tooltip(tooltip, hwnd, btn_updates, "Check available updates via winget upgrade --include-unknown");
            add_tooltip(tooltip, hwnd, btn_update_all, "Silently update all outdated packages via winget");
            add_tooltip(tooltip, hwnd, btn_install, "Install the winget ID entered in the Filter / ID box");
            add_tooltip(tooltip, hwnd, btn_catalog, "Browse 30+ curated popular Windows apps");
            add_tooltip(tooltip, hwnd, btn_setup_winget, "Automatically download & install winget if missing");
            add_tooltip(tooltip, hwnd, btn_download, "Download installer to %APPDATA%\\pkgwatch\\cache");
            add_tooltip(tooltip, hwnd, btn_schedule, "Configure Windows Scheduled Task (daily/weekly/off)");
            add_tooltip(tooltip, hwnd, btn_uninstall, "Uninstall matching app via registry or winget");
            add_tooltip(tooltip, hwnd, btn_export, "Export inventory to JSON, CSV, or Markdown");

            let st = state::load_state();
            set_window_text(edit_filter, &st.last_filter);
            let arch_idx = match st.last_arch.as_str() {
                "x64" => 1,
                "x86" => 2,
                _ => 0,
            };
            SendMessageW(combo_arch, CB_SETCURSEL, arch_idx, 0);
            SendMessageW(
                chk_silent,
                BM_SETCHECK,
                if st.silent_mode { BST_CHECKED as WPARAM } else { 0 },
                0,
            );

            for h in [
                lbl_filter,
                edit_filter,
                lbl_arch,
                combo_arch,
                chk_silent,
                status_bar,
            ] {
                set_font(h, font_ui);
            }
            for h in [
                btn_scan,
                btn_updates,
                btn_update_all,
                btn_install,
                btn_catalog,
                btn_setup_winget,
                btn_download,
                btn_schedule,
                btn_uninstall,
                btn_export,
            ] {
                set_font(h, font_bold);
            }
            set_font(edit_output, font_mono);
            set_status(status_bar, "Ready.");

            GUI.with(|cell| {
                let mut g = cell.borrow_mut();
                g.hwnd_main = hwnd;
                g.lbl_filter = lbl_filter;
                g.edit_filter = edit_filter;
                g.lbl_arch = lbl_arch;
                g.combo_arch = combo_arch;
                g.chk_silent = chk_silent;
                g.btn_scan = btn_scan;
                g.btn_updates = btn_updates;
                g.btn_update_all = btn_update_all;
                g.btn_install = btn_install;
                g.btn_catalog = btn_catalog;
                g.btn_setup_winget = btn_setup_winget;
                g.btn_download = btn_download;
                g.btn_schedule = btn_schedule;
                g.btn_uninstall = btn_uninstall;
                g.btn_export = btn_export;
                g.edit_output = edit_output;
                g.status_bar = status_bar;
                g.tooltip = tooltip;
                g.font_title = font_title;
                g.font_ui = font_ui;
                g.font_bold = font_bold;
                g.font_mono = font_mono;
                g.bg_brush = bg_brush;
                g.card_brush = card_brush;
                g.surface_brush = surface_brush;
            });

            layout_controls(hwnd);

            if !state::is_test_mode() {
                let hwnd_addr = hwnd as usize;
                std::thread::spawn(move || {
                    let pill = if platform::winget_version().is_some() {
                        StatusPill::WingetOk
                    } else {
                        StatusPill::WingetMissing
                    };
                    let res = Box::into_raw(Box::new(TaskResult {
                        output: None,
                        status_text: if pill == StatusPill::WingetOk {
                            "Ready (winget detected).".to_string()
                        } else {
                            "Ready (winget missing - click Auto-Setup Winget).".to_string()
                        },
                        pill,
                        inventory: None,
                        scan_count: None,
                        update_count: None,
                        sha256: None,
                        crc32: None,
                        error_title: None,
                    }));
                    PostMessageW(hwnd_addr as HWND, WM_APP_TASK_DONE, 0, res as LPARAM);
                });
            }
            0
        }
        WM_SIZE => {
            layout_controls(hwnd);
            InvalidateRect(hwnd, std::ptr::null(), 1);
            0
        }
        WM_PAINT => {
            paint_window(hwnd);
            0
        }
        WM_DRAWITEM => {
            let dis = &*(lparam as *const DRAWITEMSTRUCT);
            draw_owner_button(dis);
            1
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wparam as HDC;
            let ctrl = lparam as HWND;
            let is_output = GUI.with(|cell| {
                let g = cell.borrow();
                !g.edit_output.is_null() && ctrl == g.edit_output
            });
            if is_output {
                SetBkMode(hdc, OPAQUE as i32);
                SetBkColor(hdc, CLR_SURFACE);
                SetTextColor(hdc, CLR_TEXT);
                return GUI.with(|cell| cell.borrow().surface_brush as LRESULT);
            }
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, CLR_TEXT);
            GUI.with(|cell| cell.borrow().card_brush as LRESULT)
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let hdc = wparam as HDC;
            SetBkColor(hdc, CLR_SURFACE);
            SetTextColor(hdc, CLR_TEXT);
            GUI.with(|cell| cell.borrow().surface_brush as LRESULT)
        }
        WM_APP_TASK_DONE => {
            let res = *Box::from_raw(lparam as *mut TaskResult);
            let error_info = res.error_title.map(|t| (t, res.status_text.clone()));
            let inventory = res.inventory;
            let sha256 = res.sha256;
            let crc32 = res.crc32;
            GUI.with(|cell| {
                let mut g = cell.borrow_mut();
                g.is_busy = false;
                g.pill = res.pill;
                if let Some(ref txt) = res.output {
                    set_window_text(g.edit_output, txt);
                }
                set_status(g.status_bar, &res.status_text);
                if let Some(inv) = inventory {
                    g.cached_inventory = inv;
                }
                if res.scan_count.is_some() || res.update_count.is_some() {
                    let mut st = state::load_state();
                    st.last_filter = get_window_text(g.edit_filter);
                    st.last_arch = selected_arch(g.combo_arch).as_str().to_string();
                    st.silent_mode = is_silent_checked(g.chk_silent);
                    if let Some(c) = res.scan_count {
                        st.last_scan_count = c;
                    }
                    if let Some(u) = res.update_count {
                        st.last_update_count = u;
                    }
                    if let Some(sha) = sha256 {
                        st.last_inventory_sha256 = sha;
                    }
                    if let Some(crc) = crc32 {
                        st.last_inventory_crc32 = crc;
                    }
                    let _ = state::save_state(&st, false);
                }
                InvalidateRect(g.hwnd_main, std::ptr::null(), 0);
            });
            if let Some((title, msg_txt)) = error_info {
                show_msg(hwnd, &title, &msg_txt, MB_OK | MB_ICONWARNING);
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            if code == BN_CLICKED {
                match id {
                    ID_BTN_SCAN => handle_scan(),
                    ID_BTN_UPDATES => handle_updates(),
                    ID_BTN_UPDATE_ALL => handle_update_all(),
                    ID_BTN_INSTALL => handle_install(),
                    ID_BTN_CATALOG => handle_catalog(),
                    ID_BTN_SETUP_WINGET => handle_setup_winget(),
                    ID_BTN_DOWNLOAD => handle_download(),
                    ID_BTN_SCHEDULE => handle_schedule(),
                    ID_BTN_UNINSTALL => handle_uninstall(),
                    ID_BTN_EXPORT => handle_export(),
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            GUI.with(|cell| {
                let mut g = cell.borrow_mut();
                for f in [g.font_title, g.font_ui, g.font_bold, g.font_mono] {
                    if !f.is_null() {
                        DeleteObject(f as _);
                    }
                }
                for b in [g.bg_brush, g.card_brush, g.surface_brush] {
                    if !b.is_null() {
                        DeleteObject(b as _);
                    }
                }
                g.font_title = std::ptr::null_mut();
                g.font_ui = std::ptr::null_mut();
                g.font_bold = std::ptr::null_mut();
                g.font_mono = std::ptr::null_mut();
                g.bg_brush = std::ptr::null_mut();
                g.card_brush = std::ptr::null_mut();
                g.surface_brush = std::ptr::null_mut();
            });
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

const WS_POPUP_SAFE: u32 = 0x80000000 | 0x01; // WS_POPUP | TTS_ALWAYSTIP

fn main() {
    let test_mode = state::is_test_mode();

    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_BAR_CLASSES | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(std::ptr::null());
        let cls_name = to_wide("PkgWatchMainWindow");
        let title = to_wide("pkgwatch - Software Inventory, Patch Manager & Silent Installer");

        let bg = CreateSolidBrush(CLR_BG);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: bg,
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };

        if RegisterClassExW(&wc) == 0 {
            return;
        }

        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            840,
            620,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        if test_mode {
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }

        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
