import CoreGraphics
import Foundation

/// Touch interaction mode for native mobile remote control.
public enum LuciolaTouchMode: Equatable, Sendable {
    /// Direct tap/drag maps 1:1 to normalized desktop coordinates (`0..=65535`).
    case direct
    /// Relative laptop-style trackpad with pointer acceleration.
    case trackpad
    /// Viewport pan/zoom without sending HID pointer events.
    case pan
}

/// Normalized (`0..=65535`) desktop coordinates immune to HiDPI scaling.
public struct LuciolaNormalizedPoint: Equatable, Sendable {
    public let x: UInt16
    public let y: UInt16

    public init(x: UInt16, y: UInt16) {
        self.x = x
        self.y = y
    }
}

/// Pure-Swift viewport zoom/pan & gesture mapper shared by iOS and macOS views.
public struct LuciolaRemoteGestureMapper: Sendable {
    public static let minScale: CGFloat = 1.0
    public static let maxScale: CGFloat = 5.0

    public var mode: LuciolaTouchMode = .direct
    public var scale: CGFloat = 1.0
    public var translation: CGPoint = .zero

    public init(mode: LuciolaTouchMode = .direct) {
        self.mode = mode
    }

    /// Reset zoom & pan back to 1.0x fit-to-screen.
    public mutating func resetViewport() {
        scale = 1.0
        translation = .zero
    }

    /// Apply a pinch zoom delta anchored at `anchor` inside `viewportSize`.
    public mutating func applyPinch(scaleDelta: CGFloat, anchor: CGPoint, viewportSize: CGSize) {
        guard viewportSize.width > 0, viewportSize.height > 0 else { return }
        let oldScale = scale
        let newScale = min(max(oldScale * scaleDelta, Self.minScale), Self.maxScale)
        if newScale <= 1.01 {
            resetViewport()
            return
        }
        let ratio = newScale / oldScale
        let cx = viewportSize.width * 0.5
        let cy = viewportSize.height * 0.5
        let ax = anchor.x - cx
        let ay = anchor.y - cy
        let nx = ax - (ax - translation.x) * ratio
        let ny = ay - (ay - translation.y) * ratio
        scale = newScale
        translation = clampTranslation(CGPoint(x: nx, y: ny), scale: newScale, viewportSize: viewportSize)
    }

    /// Apply a pan delta inside `viewportSize`.
    public mutating func applyPan(delta: CGPoint, viewportSize: CGSize) {
        guard scale > 1.01 else {
            translation = .zero
            return
        }
        let next = CGPoint(x: translation.x + delta.x, y: translation.y + delta.y)
        translation = clampTranslation(next, scale: scale, viewportSize: viewportSize)
    }

    /// Map a touch point in viewport space into `0..=65535` normalized desktop coordinates,
    /// accounting for active zoom (`scale`) and pan (`translation`) as well as letterbox rect.
    public func mapPointToNormalized(
        point: CGPoint,
        viewportSize: CGSize,
        videoContentRect: CGRect
    ) -> LuciolaNormalizedPoint? {
        guard videoContentRect.width > 0, videoContentRect.height > 0 else { return nil }
        let cx = viewportSize.width * 0.5
        let cy = viewportSize.height * 0.5
        // Inverse of scale-around-center + translation
        let unscaledX = (point.x - cx - translation.x) / scale + cx
        let unscaledY = (point.y - cy - translation.y) / scale + cy
        let rx = (unscaledX - videoContentRect.minX) / videoContentRect.width
        let ry = (unscaledY - videoContentRect.minY) / videoContentRect.height
        let clampedX = min(max(rx, 0.0), 1.0)
        let clampedY = min(max(ry, 0.0), 1.0)
        return LuciolaNormalizedPoint(
            x: UInt16((clampedX * 65535.0).rounded()),
            y: UInt16((clampedY * 65535.0).rounded())
        )
    }

    /// Compute accelerated relative pointer delta (`dx, dy`) for trackpad mode.
    public func trackpadDelta(rawDx: CGFloat, rawDy: CGFloat) -> (Int16, Int16) {
        let speed = hypot(rawDx, rawDy)
        let gain: CGFloat = speed < 4 ? 1.0 : (speed < 16 ? 1.45 : 2.1)
        let dx = Int16(clamping: Int((rawDx * gain).rounded()))
        let dy = Int16(clamping: Int((rawDy * gain).rounded()))
        return (dx, dy)
    }

    private func clampTranslation(_ t: CGPoint, scale: CGFloat, viewportSize: CGSize) -> CGPoint {
        let maxX = max(0, (viewportSize.width * (scale - 1.0)) * 0.5)
        let maxY = max(0, (viewportSize.height * (scale - 1.0)) * 0.5)
        return CGPoint(
            x: min(max(t.x, -maxX), maxX),
            y: min(max(t.y, -maxY), maxY)
        )
    }
}
