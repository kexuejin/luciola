import AVFoundation
import CoreGraphics
import SwiftUI

/// Callbacks emitted by `LuciolaRemoteSurfaceView` in response to touch/trackpad gestures.
/// Forward these directly to `MobileRemoteController` (`luciola-remote-uniffi`).
public struct LuciolaRemoteInputHandlers {
    public var onPointerMoveAbs: ((UInt16, UInt16) -> Void)?
    public var onPointerMoveRel: ((Int16, Int16) -> Void)?
    public var onPointerButton: ((UInt8, Bool) -> Void)?
    public var onPointerScroll: ((Int16, Int16) -> Void)?

    public init(
        onPointerMoveAbs: ((UInt16, UInt16) -> Void)? = nil,
        onPointerMoveRel: ((Int16, Int16) -> Void)? = nil,
        onPointerButton: ((UInt8, Bool) -> Void)? = nil,
        onPointerScroll: ((Int16, Int16) -> Void)? = nil
    ) {
        self.onPointerMoveAbs = onPointerMoveAbs
        self.onPointerMoveRel = onPointerMoveRel
        self.onPointerButton = onPointerButton
        self.onPointerScroll = onPointerScroll
    }
}

/// Computes the aspect-fit letterbox rectangle of a `videoSize` frame inside `viewportSize`.
public func luciolaAspectFitRect(videoSize: CGSize, in viewportSize: CGSize) -> CGRect {
    guard videoSize.width > 0, videoSize.height > 0,
          viewportSize.width > 0, viewportSize.height > 0 else {
        return CGRect(origin: .zero, size: viewportSize)
    }
    let scale = min(viewportSize.width / videoSize.width, viewportSize.height / videoSize.height)
    let w = videoSize.width * scale
    let h = videoSize.height * scale
    return CGRect(
        x: (viewportSize.width - w) * 0.5,
        y: (viewportSize.height - h) * 0.5,
        width: w,
        height: h
    )
}

#if canImport(UIKit)
import UIKit

/// Native `UIView` hosting `AVSampleBufferDisplayLayer` for zero-copy VideoToolbox rendering.
public final class LuciolaDisplayLayerUIView: UIView {
    public let displayLayer: AVSampleBufferDisplayLayer

    public init(displayLayer: AVSampleBufferDisplayLayer) {
        self.displayLayer = displayLayer
        super.init(frame: .zero)
        backgroundColor = .black
        layer.addSublayer(displayLayer)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public override func layoutSubviews() {
        super.layoutSubviews()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        displayLayer.frame = bounds
        CATransaction.commit()
    }
}

/// SwiftUI view wrapping `LuciolaRemoteVideoDecoder` + `LuciolaRemoteGestureMapper` for iOS.
public struct LuciolaRemoteSurfaceView: View {
    public let decoder: LuciolaRemoteVideoDecoder
    @Binding public var gestureMapper: LuciolaRemoteGestureMapper
    public let videoSize: CGSize
    public let interactive: Bool
    public let handlers: LuciolaRemoteInputHandlers

    @State private var lastDragLocation: CGPoint?
    @State private var lastPinchScale: CGFloat = 1.0

    public init(
        decoder: LuciolaRemoteVideoDecoder,
        gestureMapper: Binding<LuciolaRemoteGestureMapper>,
        videoSize: CGSize = CGSize(width: 1920, height: 1080),
        interactive: Bool = false,
        handlers: LuciolaRemoteInputHandlers = LuciolaRemoteInputHandlers()
    ) {
        self.decoder = decoder
        self._gestureMapper = gestureMapper
        self.videoSize = videoSize
        self.interactive = interactive
        self.handlers = handlers
    }

    public var body: some View {
        GeometryReader { geo in
            let viewport = geo.size
            let contentRect = luciolaAspectFitRect(videoSize: videoSize, in: viewport)

            DisplayLayerBridge(displayLayer: decoder.displayLayer)
                .scaleEffect(gestureMapper.scale)
                .offset(x: gestureMapper.translation.x, y: gestureMapper.translation.y)
                .clipped()
                .contentShape(Rectangle())
                .gesture(
                    MagnificationGesture()
                        .onChanged { value in
                            let delta = value / max(lastPinchScale, 0.001)
                            lastPinchScale = value
                            gestureMapper.applyPinch(
                                scaleDelta: delta,
                                anchor: CGPoint(x: viewport.width * 0.5, y: viewport.height * 0.5),
                                viewportSize: viewport
                            )
                        }
                        .onEnded { _ in
                            lastPinchScale = 1.0
                        }
                )
                .simultaneousGesture(
                    DragGesture(minimumDistance: 0)
                        .onChanged { value in
                            let prev = lastDragLocation ?? value.startLocation
                            let rawDx = value.location.x - prev.x
                            let rawDy = value.location.y - prev.y
                            lastDragLocation = value.location

                            switch gestureMapper.mode {
                            case .pan:
                                gestureMapper.applyPan(
                                    delta: CGPoint(x: rawDx, y: rawDy),
                                    viewportSize: viewport
                                )
                            case .direct:
                                guard interactive,
                                      let norm = gestureMapper.mapPointToNormalized(
                                          point: value.location,
                                          viewportSize: viewport,
                                          videoContentRect: contentRect
                                      ) else { return }
                                handlers.onPointerMoveAbs?(norm.x, norm.y)
                            case .trackpad:
                                guard interactive else { return }
                                let (dx, dy) = gestureMapper.trackpadDelta(rawDx: rawDx, rawDy: rawDy)
                                if dx != 0 || dy != 0 {
                                    handlers.onPointerMoveRel?(dx, dy)
                                }
                            }
                        }
                        .onEnded { value in
                            lastDragLocation = nil
                            guard interactive else { return }
                            let dist = hypot(value.translation.width, value.translation.height)
                            if dist < 6 {
                                if gestureMapper.mode == .direct,
                                   let norm = gestureMapper.mapPointToNormalized(
                                       point: value.location,
                                       viewportSize: viewport,
                                       videoContentRect: contentRect
                                   ) {
                                    handlers.onPointerMoveAbs?(norm.x, norm.y)
                                }
                                if gestureMapper.mode != .pan {
                                    handlers.onPointerButton?(0, true)
                                    handlers.onPointerButton?(0, false)
                                }
                            }
                        }
                )
        }
    }

    private struct DisplayLayerBridge: UIViewRepresentable {
        let displayLayer: AVSampleBufferDisplayLayer

        func makeUIView(context: Context) -> LuciolaDisplayLayerUIView {
            LuciolaDisplayLayerUIView(displayLayer: displayLayer)
        }

        func updateUIView(_ uiView: LuciolaDisplayLayerUIView, context: Context) {}
    }
}
#elseif canImport(AppKit)
import AppKit

/// Native `NSView` hosting `AVSampleBufferDisplayLayer` for macOS SwiftUI apps.
public final class LuciolaDisplayLayerNSView: NSView {
    public let displayLayer: AVSampleBufferDisplayLayer

    public init(displayLayer: AVSampleBufferDisplayLayer) {
        self.displayLayer = displayLayer
        super.init(frame: .zero)
        wantsLayer = true
        layer = CALayer()
        layer?.backgroundColor = NSColor.black.cgColor
        layer?.addSublayer(displayLayer)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public override func layout() {
        super.layout()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        displayLayer.frame = bounds
        CATransaction.commit()
    }
}

/// SwiftUI view wrapping `LuciolaRemoteVideoDecoder` for macOS.
public struct LuciolaRemoteSurfaceView: NSViewRepresentable {
    public let decoder: LuciolaRemoteVideoDecoder

    public init(decoder: LuciolaRemoteVideoDecoder) {
        self.decoder = decoder
    }

    public func makeNSView(context: Context) -> LuciolaDisplayLayerNSView {
        LuciolaDisplayLayerNSView(displayLayer: decoder.displayLayer)
    }

    public func updateNSView(_ nsView: LuciolaDisplayLayerNSView, context: Context) {}
}
#endif
