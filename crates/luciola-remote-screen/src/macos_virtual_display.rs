//! Safe Rust RAII wrapper for macOS HiDPI virtual displays backed by
//! `CoreGraphics` `CGVirtualDisplay` (compiled via `objc/virtual_display.m`).

use crate::ScreenError;
use std::ffi::{c_char, c_void, CString};

/// Configuration for creating or reconfiguring a macOS virtual display.
#[derive(Debug, Clone, PartialEq)]
pub struct VirtualDisplaySpec {
    /// Display name visible in macOS System Settings.
    pub name: String,
    /// Logical width in points (e.g., `1920`).
    pub logical_width: u32,
    /// Logical height in points (e.g., `1080`).
    pub logical_height: u32,
    /// Refresh rate in Hz (e.g., `60.0`).
    pub refresh_hz: f64,
    /// Enable 2x HiDPI Retina backing store (`3840x2160` for `1920x1080` logical).
    pub hi_dpi: bool,
}

impl Default for VirtualDisplaySpec {
    fn default() -> Self {
        Self {
            name: "Luciola Virtual Display".to_string(),
            logical_width: 1920,
            logical_height: 1080,
            refresh_hz: 60.0,
            hi_dpi: true,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[cfg(feature = "macos-virtual-display")]
extern "C" {
    fn lr_vd_create(
        name_utf8: *const c_char,
        max_px_w: u32,
        max_px_h: u32,
        ppi: u32,
        out_display_id: *mut u32,
    ) -> *mut c_void;
    fn lr_vd_configure(
        handle: *mut c_void,
        logical_w: u32,
        logical_h: u32,
        refresh_hz: f64,
        hi_dpi: bool,
    ) -> bool;
    fn lr_vd_is_terminated(handle: *mut c_void) -> bool;
    fn lr_vd_destroy(handle: *mut c_void);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut u32,
        display_count: *mut u32,
    ) -> i32;
    fn CGDisplayBounds(display: u32) -> CGRect;
    fn CGBeginDisplayConfiguration(config: *mut *mut c_void) -> i32;
    fn CGConfigureDisplayOrigin(config: *mut c_void, display: u32, x: i32, y: i32) -> i32;
    fn CGCompleteDisplayConfiguration(config: *mut c_void, option: u32) -> i32;
    fn CGCancelDisplayConfiguration(config: *mut c_void) -> i32;
}

const K_CG_CONFIGURE_FOR_SESSION: u32 = 1;

/// RAII handle to an active macOS virtual display.
///
/// Dropping this handle releases the underlying `CGVirtualDisplay` reference,
/// disconnecting the monitor cleanly from `WindowServer`.
pub struct MacOsVirtualDisplay {
    handle: *mut c_void,
    display_id: u32,
}

// SAFETY: Access to the Objective-C handle is owned exclusively by this struct
// (creation, reconfiguration via `&mut self`, and teardown on `Drop`).
unsafe impl Send for MacOsVirtualDisplay {}

impl MacOsVirtualDisplay {
    /// Create and activate a macOS HiDPI virtual display, placing it to the right
    /// of existing physical displays so cursor bounds never overlap.
    pub fn create(spec: &VirtualDisplaySpec) -> Result<Self, ScreenError> {
        #[cfg(not(feature = "macos-virtual-display"))]
        {
            let _ = spec;
            return Err(ScreenError::Pipeline(
                "macos-virtual-display feature is disabled in this build".into(),
            ));
        }

        #[cfg(feature = "macos-virtual-display")]
        {
            if spec.logical_width == 0 || spec.logical_height == 0 {
                return Err(ScreenError::Pipeline(
                    "virtual display dimensions must be non-zero".into(),
                ));
            }
            let scale = if spec.hi_dpi { 2 } else { 1 };
            let max_px_w = spec.logical_width.saturating_mul(scale).max(3840);
            let max_px_h = spec.logical_height.saturating_mul(scale).max(2160);
            let ppi = if spec.hi_dpi { 220 } else { 110 };

            let c_name = CString::new(spec.name.as_str())
                .map_err(|_| ScreenError::Pipeline("virtual display name contains NUL".into()))?;
            let right_edge = compute_right_edge_x();

            let mut display_id: u32 = 0;
            // SAFETY: Valid C string and output pointer.
            let handle =
                unsafe { lr_vd_create(c_name.as_ptr(), max_px_w, max_px_h, ppi, &mut display_id) };
            if handle.is_null() || display_id == 0 {
                return Err(ScreenError::Pipeline(
                    "CGVirtualDisplay unavailable or WindowServer rejected creation".into(),
                ));
            }

            let mut vd = Self { handle, display_id };
            vd.reconfigure(spec)?;
            place_display_origin(display_id, right_edge, 0);
            Ok(vd)
        }
    }

    /// Return the `CGDirectDisplayID` assigned by macOS `WindowServer`.
    pub fn display_id(&self) -> u32 {
        self.display_id
    }

    /// Reconfigure the virtual display's resolution, refresh rate, and HiDPI mode.
    pub fn reconfigure(&mut self, spec: &VirtualDisplaySpec) -> Result<(), ScreenError> {
        #[cfg(not(feature = "macos-virtual-display"))]
        {
            let _ = spec;
            return Err(ScreenError::Pipeline(
                "macos-virtual-display feature is disabled in this build".into(),
            ));
        }

        #[cfg(feature = "macos-virtual-display")]
        {
            // SAFETY: `self.handle` is a valid retained `LRVirtualDisplayBox` until `Drop`.
            let ok = unsafe {
                lr_vd_configure(
                    self.handle,
                    spec.logical_width,
                    spec.logical_height,
                    spec.refresh_hz,
                    spec.hi_dpi,
                )
            };
            if !ok {
                return Err(ScreenError::Pipeline(format!(
                    "macOS rejected virtual display mode {}x{} @ {}Hz (hiDPI={})",
                    spec.logical_width, spec.logical_height, spec.refresh_hz, spec.hi_dpi
                )));
            }
            Ok(())
        }
    }

    /// Return true if macOS `WindowServer` terminated the virtual display asynchronously.
    pub fn is_terminated(&self) -> bool {
        #[cfg(feature = "macos-virtual-display")]
        {
            // SAFETY: `self.handle` is valid for the lifetime of `self`.
            unsafe { lr_vd_is_terminated(self.handle) }
        }
        #[cfg(not(feature = "macos-virtual-display"))]
        {
            true
        }
    }
}

impl Drop for MacOsVirtualDisplay {
    fn drop(&mut self) {
        #[cfg(feature = "macos-virtual-display")]
        if !self.handle.is_null() {
            // SAFETY: Transfers ownership back to ARC and disconnects from WindowServer.
            unsafe { lr_vd_destroy(self.handle) };
            self.handle = std::ptr::null_mut();
        }
    }
}

fn compute_right_edge_x() -> i32 {
    let mut ids = [0u32; 16];
    let mut count = 0u32;
    let rc = unsafe { CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) };
    if rc != 0 || count == 0 {
        return 0;
    }
    let mut right_edge = 0i32;
    for &id in ids.iter().take(count as usize) {
        let bounds = unsafe { CGDisplayBounds(id) };
        let edge = (bounds.origin.x + bounds.size.width).round() as i32;
        if edge > right_edge {
            right_edge = edge;
        }
    }
    right_edge
}

fn place_display_origin(display_id: u32, x: i32, y: i32) {
    let mut cfg: *mut c_void = std::ptr::null_mut();
    if unsafe { CGBeginDisplayConfiguration(&mut cfg) } != 0 || cfg.is_null() {
        return;
    }
    if unsafe { CGConfigureDisplayOrigin(cfg, display_id, x, y) } == 0 {
        let _ = unsafe { CGCompleteDisplayConfiguration(cfg, K_CG_CONFIGURE_FOR_SESSION) };
    } else {
        let _ = unsafe { CGCancelDisplayConfiguration(cfg) };
    }
}

#[cfg(all(test, target_os = "macos", feature = "macos-virtual-display"))]
mod tests {
    use super::*;
    use crate::{MacOsScreenCaptureBackend, ScreenCaptureBackend};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn real_machine_virtual_display_create_reconfigure_and_drop() {
        let backend = MacOsScreenCaptureBackend::new();
        let before = backend.list_displays().unwrap_or_default();
        let spec = VirtualDisplaySpec {
            name: "Luciola Verify HiDPI".to_string(),
            logical_width: 1280,
            logical_height: 720,
            refresh_hz: 60.0,
            hi_dpi: true,
        };
        let mut vd = MacOsVirtualDisplay::create(&spec)
            .expect("macOS WindowServer should create CGVirtualDisplay on real machine");
        let id = vd.display_id();
        assert_ne!(id, 0, "virtual display must get a non-zero CGDirectDisplayID");
        assert!(
            !vd.is_terminated(),
            "virtual display should be active right after creation"
        );

        // Give WindowServer a moment to publish the virtual display into CGGetActiveDisplayList.
        thread::sleep(Duration::from_millis(350));
        let during = backend.list_displays().expect("list_displays should succeed");
        let found = during.iter().find(|d| d.display_id == id);
        assert!(
            found.is_some(),
            "virtual display {id} not found in list_displays (before={}, during={})",
            before.len(),
            during.len()
        );
        if let Some(d) = found {
            assert!(
                d.width >= 1280 && d.height >= 720,
                "virtual display pixel dimensions should be at least 1280x720, got {}x{}",
                d.width,
                d.height
            );
            assert!(
                d.scale_permille >= 1000 && d.scale_permille <= 4000,
                "virtual display scale_permille out of range: {}",
                d.scale_permille
            );
        }

        // Reconfigure to a different resolution on the fly.
        let resized = VirtualDisplaySpec {
            logical_width: 1440,
            logical_height: 900,
            ..spec
        };
        vd.reconfigure(&resized)
            .expect("reconfigure virtual display to 1440x900 should succeed");
        assert!(!vd.is_terminated());

        // Drop must disconnect the virtual display cleanly.
        drop(vd);
        thread::sleep(Duration::from_millis(350));
        let after = backend
            .list_displays()
            .expect("list_displays after drop should succeed");
        assert!(
            after.iter().all(|d| d.display_id != id),
            "virtual display {id} should be gone after Drop"
        );
    }
}
