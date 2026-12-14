//! Real macOS HID permission probe (`AXIsProcessTrusted`) and native input
//! injection (`CGEventPost` + `CGEventKeyboardSetUnicodeString`).

use crate::{denormalize_pointer, usb_hid_to_platform_keycode, HidError};
use luciola_remote_proto::{DisplayInfo, HidEvent, PointerButtonKind};
use std::ffi::c_void;

type CGEventRef = *mut c_void;
type CGEventSourceRef = *const c_void;
type CFTypeRef = *const c_void;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CGPoint {
    x: f64,
    y: f64,
}

const K_CG_HID_EVENT_TAP: u32 = 0;
const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;

const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;

const K_CG_SCROLL_EVENT_UNIT_PIXEL: u32 = 0;

// CGEventFlags modifier bitmasks
const K_CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
const K_CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
const K_CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    fn CGEventCreateScrollWheelEvent(
        source: CGEventSourceRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        ...
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );
    fn CGEventPost(tap: u32, event: CGEventRef);
}

/// Probe macOS Accessibility trust for the current process (`AXIsProcessTrusted`).
pub fn is_accessibility_trusted() -> bool {
    // SAFETY: AXIsProcessTrusted takes no arguments and returns a C bool.
    unsafe { AXIsProcessTrusted() }
}

fn current_mouse_location() -> Result<CGPoint, HidError> {
    // SAFETY: CGEventCreate(NULL) creates an empty event capturing current cursor location.
    unsafe {
        let ev = CGEventCreate(std::ptr::null());
        if ev.is_null() {
            return Err(HidError::Platform("CGEventCreate returned null".into()));
        }
        let loc = CGEventGetLocation(ev);
        CFRelease(ev as CFTypeRef);
        Ok(loc)
    }
}

fn post_and_release(ev: CGEventRef, op: &str) -> Result<(), HidError> {
    if ev.is_null() {
        return Err(HidError::Platform(format!("{op} returned null")));
    }
    // SAFETY: ev is non-null and owned by this function.
    unsafe {
        CGEventPost(K_CG_HID_EVENT_TAP, ev);
        CFRelease(ev as CFTypeRef);
    }
    Ok(())
}

/// Inject one normalized [`HidEvent`] via macOS CoreGraphics `CGEventPost`.
pub fn inject_event(event: &HidEvent, displays: &[DisplayInfo]) -> Result<(), HidError> {
    match event {
        HidEvent::PointerMove {
            display_id,
            x_norm,
            y_norm,
        } => {
            let disp = displays
                .iter()
                .find(|d| d.display_id == *display_id)
                .ok_or(HidError::UnknownDisplay(*display_id))?;
            let (px, py) = denormalize_pointer(disp, *x_norm, *y_norm);
            let pt = CGPoint {
                x: px as f64,
                y: py as f64,
            };
            // SAFETY: Valid CoreGraphics mouse move event posted to HID tap.
            let ev = unsafe {
                CGEventCreateMouseEvent(
                    std::ptr::null(),
                    K_CG_EVENT_MOUSE_MOVED,
                    pt,
                    K_CG_MOUSE_BUTTON_LEFT,
                )
            };
            post_and_release(ev, "CGEventCreateMouseEvent(move)")
        }
        HidEvent::PointerRelative { dx, dy } => {
            let cur = current_mouse_location()?;
            let pt = CGPoint {
                x: (cur.x + *dx as f64).max(0.0),
                y: (cur.y + *dy as f64).max(0.0),
            };
            // SAFETY: Valid CoreGraphics relative mouse move event.
            let ev = unsafe {
                CGEventCreateMouseEvent(
                    std::ptr::null(),
                    K_CG_EVENT_MOUSE_MOVED,
                    pt,
                    K_CG_MOUSE_BUTTON_LEFT,
                )
            };
            post_and_release(ev, "CGEventCreateMouseEvent(relative)")
        }
        HidEvent::PointerButton { button, pressed } => {
            let cur = current_mouse_location()?;
            let (ev_type, cg_btn) = match (*button, *pressed) {
                (PointerButtonKind::Left, true) => (K_CG_EVENT_LEFT_MOUSE_DOWN, K_CG_MOUSE_BUTTON_LEFT),
                (PointerButtonKind::Left, false) => (K_CG_EVENT_LEFT_MOUSE_UP, K_CG_MOUSE_BUTTON_LEFT),
                (PointerButtonKind::Right, true) => (K_CG_EVENT_RIGHT_MOUSE_DOWN, K_CG_MOUSE_BUTTON_RIGHT),
                (PointerButtonKind::Right, false) => (K_CG_EVENT_RIGHT_MOUSE_UP, K_CG_MOUSE_BUTTON_RIGHT),
                (PointerButtonKind::Middle | PointerButtonKind::Back | PointerButtonKind::Forward, true) => {
                    (K_CG_EVENT_OTHER_MOUSE_DOWN, K_CG_MOUSE_BUTTON_CENTER)
                }
                (PointerButtonKind::Middle | PointerButtonKind::Back | PointerButtonKind::Forward, false) => {
                    (K_CG_EVENT_OTHER_MOUSE_UP, K_CG_MOUSE_BUTTON_CENTER)
                }
            };
            tracing::trace!(?button, pressed, "macos hid pointer button");
            // SAFETY: Valid CoreGraphics mouse button event at current cursor.
            let ev = unsafe { CGEventCreateMouseEvent(std::ptr::null(), ev_type, cur, cg_btn) };
            post_and_release(ev, "CGEventCreateMouseEvent(button)")
        }
        HidEvent::PointerScroll { dx, dy } => {
            // SAFETY: 2-axis pixel scroll wheel event.
            let ev = unsafe {
                CGEventCreateScrollWheelEvent(
                    std::ptr::null(),
                    K_CG_SCROLL_EVENT_UNIT_PIXEL,
                    2,
                    *dy as i32,
                    *dx as i32,
                )
            };
            post_and_release(ev, "CGEventCreateScrollWheelEvent")
        }
        HidEvent::KeyEvent {
            hid_usage,
            modifiers,
            pressed,
        } => {
            let keycode = usb_hid_to_platform_keycode(*hid_usage).ok_or_else(|| {
                HidError::Platform(format!("unmapped USB HID usage 0x{hid_usage:04x}"))
            })?;
            let mut flags = 0u64;
            // Bitmask per luciola-remote-proto: 1=Ctrl, 2=Shift, 4=Alt/Option, 8=Meta/Cmd.
            if modifiers & 0x01 != 0 {
                flags |= K_CG_EVENT_FLAG_MASK_CONTROL;
            }
            if modifiers & 0x02 != 0 {
                flags |= K_CG_EVENT_FLAG_MASK_SHIFT;
            }
            if modifiers & 0x04 != 0 {
                flags |= K_CG_EVENT_FLAG_MASK_ALTERNATE;
            }
            if modifiers & 0x08 != 0 {
                flags |= K_CG_EVENT_FLAG_MASK_COMMAND;
            }
            // SAFETY: Valid CoreGraphics keyboard event with modifier flags.
            let ev = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), keycode, *pressed) };
            if ev.is_null() {
                return Err(HidError::Platform(
                    "CGEventCreateKeyboardEvent returned null".into(),
                ));
            }
            if flags != 0 {
                unsafe { CGEventSetFlags(ev, flags) };
            }
            post_and_release(ev, "CGEventCreateKeyboardEvent")
        }
        HidEvent::TextCommit { utf8 } => {
            if utf8.is_empty() {
                return Ok(());
            }
            let utf16: Vec<u16> = utf8.encode_utf16().collect();
            // SAFETY: CoreGraphics supports direct UTF-16 Unicode string injection
            // on synthetic keyboard events (handles CJK / emoji without keymap hacks).
            let down = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, true) };
            if down.is_null() {
                return Err(HidError::Platform(
                    "CGEventCreateKeyboardEvent(text down) returned null".into(),
                ));
            }
            unsafe { CGEventKeyboardSetUnicodeString(down, utf16.len(), utf16.as_ptr()) };
            post_and_release(down, "CGEventPost(text down)")?;

            let up = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, false) };
            if up.is_null() {
                return Err(HidError::Platform(
                    "CGEventCreateKeyboardEvent(text up) returned null".into(),
                ));
            }
            unsafe { CGEventKeyboardSetUnicodeString(up, utf16.len(), utf16.as_ptr()) };
            post_and_release(up, "CGEventPost(text up)")
        }
    }
}
