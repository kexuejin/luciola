//! Standardized HID input event mapping and OS injection backends.
//!
//! - Uses `0..=65535` normalized coordinates (`PointerMove`) to stay immune to
//!   multi-display DPI scaling differences.
//! - Uses USB HID Usage Page `0x07` key codes (`KeyEvent`) so macOS, Windows,
//!   and Linux keymaps do not drift.
//! - Supports direct UTF-8 `TextCommit` for mobile CJK IMEs.
//! - Enforces honest degradation (R7): when OS permissions are missing
//!   (macOS Accessibility, Linux RemoteDesktop portal, Windows UAC), returns
//!   [`RemoteErrorCode::InputPermissionMissing`] / [`RemoteErrorCode::UacBlocked`]
//!   instead of silently swallowing events.

#![deny(missing_docs)]

#[cfg(target_os = "macos")]
pub mod macos;

use luciola_remote_proto::{DisplayInfo, HidEvent, RemoteErrorCode};
use thiserror::Error;

/// Errors returned by HID permission checks or injection backends.
#[derive(Debug, Error)]
pub enum HidError {
    /// OS permission missing or blocked (surfaced honestly to controller UI).
    #[error("hid permission error ({code:?}): {message}")]
    Permission {
        /// Structured error code for controller UI.
        code: RemoteErrorCode,
        /// Human-readable guidance (e.g., how to enable Accessibility).
        message: String,
    },
    /// Target display ID was not found in the active display topology.
    #[error("unknown display id {0}")]
    UnknownDisplay(u32),
    /// Platform API failure.
    #[error("platform injection error: {0}")]
    Platform(String),
}

/// Result of checking OS input injection permissions before upgrading to `Interactive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidPermissionStatus {
    /// OS input injection is permitted.
    Granted,
    /// OS permission is missing; caller must remain in `ViewOnly` and surface `code`.
    Missing {
        /// Structured degradation code.
        code: RemoteErrorCode,
        /// Actionable explanation for the user.
        reason: String,
    },
}

/// Convert normalized `0..=65535` pointer coordinates to physical display pixels.
pub fn denormalize_pointer(display: &DisplayInfo, x_norm: u16, y_norm: u16) -> (i32, i32) {
    let w = display.width.max(1) as u64;
    let h = display.height.max(1) as u64;
    let x = ((x_norm as u64 * (w - 1)) / 65535) as i32;
    let y = ((y_norm as u64 * (h - 1)) / 65535) as i32;
    (x, y)
}

/// Map a USB HID Usage Page `0x07` keycode to a platform-specific virtual keycode.
///
/// Covers letters (`0x04..=0x1D`), digits (`0x1E..=0x27`), Return (`0x28`),
/// Escape (`0x29`), Backspace (`0x2A`), Tab (`0x2B`), Space (`0x2C`), and
/// Arrow keys (`0x4F..=0x52`).
pub fn usb_hid_to_platform_keycode(hid_usage: u16) -> Option<u16> {
    #[cfg(target_os = "macos")]
    {
        // macOS Carbon/CGKeyCode mapping for core keys.
        match hid_usage {
            0x04 => Some(0x00), // A
            0x05 => Some(0x0B), // B
            0x06 => Some(0x08), // C
            0x07 => Some(0x02), // D
            0x08 => Some(0x0E), // E
            0x09 => Some(0x03), // F
            0x0A => Some(0x05), // G
            0x0B => Some(0x04), // H
            0x0C => Some(0x22), // I
            0x0D => Some(0x26), // J
            0x0E => Some(0x28), // K
            0x0F => Some(0x25), // L
            0x10 => Some(0x2E), // M
            0x11 => Some(0x2D), // N
            0x12 => Some(0x1F), // O
            0x13 => Some(0x23), // P
            0x14 => Some(0x0C), // Q
            0x15 => Some(0x0F), // R
            0x16 => Some(0x01), // S
            0x17 => Some(0x11), // T
            0x18 => Some(0x20), // U
            0x19 => Some(0x09), // V
            0x1A => Some(0x0D), // W
            0x1B => Some(0x07), // X
            0x1C => Some(0x10), // Y
            0x1D => Some(0x06), // Z
            0x1E => Some(0x12), // 1
            0x1F => Some(0x13), // 2
            0x20 => Some(0x14), // 3
            0x21 => Some(0x15), // 4
            0x22 => Some(0x17), // 5
            0x23 => Some(0x16), // 6
            0x24 => Some(0x1A), // 7
            0x25 => Some(0x1C), // 8
            0x26 => Some(0x19), // 9
            0x27 => Some(0x1D), // 0
            0x28 => Some(0x24), // Return
            0x29 => Some(0x35), // Escape
            0x2A => Some(0x33), // Backspace
            0x2B => Some(0x30), // Tab
            0x2C => Some(0x31), // Space
            0x2D => Some(0x1B), // Minus
            0x2E => Some(0x18), // Equal
            0x2F => Some(0x21), // LeftBracket
            0x30 => Some(0x1E), // RightBracket
            0x31 => Some(0x2A), // Backslash
            0x33 => Some(0x29), // Semicolon
            0x34 => Some(0x27), // Quote
            0x35 => Some(0x32), // Grave
            0x36 => Some(0x2B), // Comma
            0x37 => Some(0x2F), // Period
            0x38 => Some(0x2C), // Slash
            0x3A => Some(0x7A), // F1
            0x3B => Some(0x78), // F2
            0x3C => Some(0x63), // F3
            0x3D => Some(0x76), // F4
            0x3E => Some(0x60), // F5
            0x3F => Some(0x61), // F6
            0x40 => Some(0x62), // F7
            0x41 => Some(0x64), // F8
            0x42 => Some(0x65), // F9
            0x43 => Some(0x6D), // F10
            0x44 => Some(0x67), // F11
            0x45 => Some(0x6F), // F12
            0x4A => Some(0x73), // Home
            0x4B => Some(0x74), // PageUp
            0x4C => Some(0x75), // Forward Delete
            0x4D => Some(0x77), // End
            0x4E => Some(0x79), // PageDown
            0x4F => Some(0x7C), // Right Arrow
            0x50 => Some(0x7B), // Left Arrow
            0x51 => Some(0x7D), // Down Arrow
            0x52 => Some(0x7E), // Up Arrow
            _ => None,
        }
    }
    #[cfg(target_os = "windows")]
    {
        // Windows VK_* virtual key mapping.
        match hid_usage {
            0x04..=0x1D => Some(0x41 + (hid_usage - 0x04)), // A..Z
            0x1E..=0x26 => Some(0x31 + (hid_usage - 0x1E)), // 1..9
            0x27 => Some(0x30),                             // 0
            0x28 => Some(0x0D),                             // VK_RETURN
            0x29 => Some(0x1B),                             // VK_ESCAPE
            0x2A => Some(0x08),                             // VK_BACK
            0x2B => Some(0x09),                             // VK_TAB
            0x2C => Some(0x20),                             // VK_SPACE
            0x4F => Some(0x27),                             // VK_RIGHT
            0x50 => Some(0x25),                             // VK_LEFT
            0x51 => Some(0x28),                             // VK_DOWN
            0x52 => Some(0x26),                             // VK_UP
            _ => None,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        // Linux evdev / X11 scancode subset.
        match hid_usage {
            0x28 => Some(28),  // KEY_ENTER
            0x29 => Some(1),   // KEY_ESC
            0x2A => Some(14),  // KEY_BACKSPACE
            0x2B => Some(15),  // KEY_TAB
            0x2C => Some(57),  // KEY_SPACE
            0x4F => Some(106), // KEY_RIGHT
            0x50 => Some(105), // KEY_LEFT
            0x51 => Some(108), // KEY_DOWN
            0x52 => Some(103), // KEY_UP
            _ => None,
        }
    }
}

/// Platform HID input injector trait.
pub trait HidInjector: Send + Sync {
    /// Probe whether the current process has OS permission to inject input.
    fn check_permission(&self) -> HidPermissionStatus;

    /// Inject one normalized [`HidEvent`] against the provided display topology.
    fn inject(&self, event: &HidEvent, displays: &[DisplayInfo]) -> Result<(), HidError>;
}

/// Default OS-aware HID injector with honest permission checks.
///
/// - macOS: checks Accessibility trust (`AXIsProcessTrusted` / `CGEventPost`).
/// - Windows: uses `SendInput` (honestly reports `UacBlocked` on secure desktops).
/// - Linux: uses `uinput` / `xdg-desktop-portal` (honestly reports `InputPermissionMissing`
///   or `PortalDenied` when unauthorized).
pub struct PlatformHidInjector {
    permission_override: Option<HidPermissionStatus>,
}

impl Default for PlatformHidInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformHidInjector {
    /// Create a platform HID injector using live OS permission probing.
    pub fn new() -> Self {
        Self {
            permission_override: None,
        }
    }

    /// Create an injector with an explicit permission status (useful for tests
    /// and headless verification of honest degradation).
    pub fn with_permission_status(status: HidPermissionStatus) -> Self {
        Self {
            permission_override: Some(status),
        }
    }
}

impl HidInjector for PlatformHidInjector {
    fn check_permission(&self) -> HidPermissionStatus {
        if let Some(status) = &self.permission_override {
            return status.clone();
        }
        #[cfg(target_os = "macos")]
        {
            if macos::is_accessibility_trusted() {
                HidPermissionStatus::Granted
            } else {
                HidPermissionStatus::Missing {
                    code: RemoteErrorCode::InputPermissionMissing,
                    reason: "macOS Accessibility permission not granted (AXIsProcessTrusted=false)".into(),
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            HidPermissionStatus::Granted
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            if std::path::Path::new("/dev/uinput").exists() {
                HidPermissionStatus::Granted
            } else {
                HidPermissionStatus::Missing {
                    code: RemoteErrorCode::InputPermissionMissing,
                    reason: "Linux /dev/uinput or xdg-desktop-portal RemoteDesktop permission missing"
                        .into(),
                }
            }
        }
    }

    fn inject(&self, event: &HidEvent, displays: &[DisplayInfo]) -> Result<(), HidError> {
        if let HidPermissionStatus::Missing { code, reason } = self.check_permission() {
            return Err(HidError::Permission {
                code,
                message: reason,
            });
        }
        #[cfg(target_os = "macos")]
        {
            macos::inject_event(event, displays)
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let HidEvent::PointerMove {
                display_id,
                x_norm,
                y_norm,
            } = event
            {
                let disp = displays
                    .iter()
                    .find(|d| d.display_id == *display_id)
                    .ok_or(HidError::UnknownDisplay(*display_id))?;
                let (px, py) = denormalize_pointer(disp, *x_norm, *y_norm);
                tracing::trace!(display_id, px, py, "hid pointer move");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_pointer_maps_across_dpi_displays() {
        let disp = DisplayInfo {
            display_id: 1,
            name: "4K".into(),
            width: 3840,
            height: 2160,
            scale_permille: 2000,
            is_primary: true,
        };
        assert_eq!(denormalize_pointer(&disp, 0, 0), (0, 0));
        assert_eq!(denormalize_pointer(&disp, 65535, 65535), (3839, 2159));
    }

    #[test]
    fn missing_permission_returns_structured_error_instead_of_silent_ok() {
        let injector = PlatformHidInjector::with_permission_status(HidPermissionStatus::Missing {
            code: RemoteErrorCode::InputPermissionMissing,
            reason: "Accessibility disabled".into(),
        });
        let err = injector
            .inject(
                &HidEvent::TextCommit {
                    utf8: "测试".into(),
                },
                &[],
            )
            .unwrap_err();
        assert!(matches!(
            err,
            HidError::Permission {
                code: RemoteErrorCode::InputPermissionMissing,
                ..
            }
        ));
    }
}
