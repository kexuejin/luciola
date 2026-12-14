import CoreMedia
import Foundation
import XCTest
@testable import LuciolaRemoteKit

final class LuciolaRemoteKitTests: XCTestCase {
    func testH264FormatDescriptionAndZeroCopyDisplayLayerEnqueue() throws {
        // Real H.264 Baseline 1280x720 SPS & PPS NAL payloads (without Annex-B start codes)
        let sps = Data([
            0x67, 0x42, 0xc0, 0x1f, 0xd9, 0x00, 0x50, 0x05,
            0xbb, 0x01, 0x10, 0x00, 0x00, 0x03, 0x00, 0x10,
            0x00, 0x00, 0x03, 0x03, 0xc0, 0xf1, 0x83, 0x19, 0x60,
        ])
        let pps = Data([0x68, 0xce, 0x3c, 0x80])
        // 4-byte length-prefixed AVCC IDR slice
        let idrSlice = Data([0x65, 0x88, 0x84, 0x00, 0x10, 0xff])
        var avcc = Data([0x00, 0x00, 0x00, UInt8(idrSlice.count)])
        avcc.append(idrSlice)

        let decoder = LuciolaRemoteVideoDecoder()
        var reportedSize: CGSize?
        decoder.onResolutionChange = { size in reportedSize = size }

        let unit = LuciolaVideoAccessUnit(
            displayId: 1,
            frameId: 1,
            ptsUs: 16_667,
            codec: .h264,
            isKeyframe: true,
            avccSampleBytes: avcc,
            sps: [sps],
            pps: [pps]
        )

        try decoder.enqueue(unit)
        XCTAssertEqual(decoder.enqueuedFrameCount, 1)
        XCTAssertEqual(reportedSize, CGSize(width: 1280, height: 720))
    }

    func testGestureMapperInverseZoomAndTrackpadAcceleration() {
        var mapper = LuciolaRemoteGestureMapper(mode: .direct)
        let viewport = CGSize(width: 1000, height: 500)
        let content = CGRect(x: 0, y: 0, width: 1000, height: 500)

        // Center point at 1.0x maps to exact center (32768, 32768)
        let center1x = mapper.mapPointToNormalized(
            point: CGPoint(x: 500, y: 250),
            viewportSize: viewport,
            videoContentRect: content
        )
        XCTAssertEqual(center1x, LuciolaNormalizedPoint(x: 32768, y: 32768))

        // Zoom 2x around center and pan right by 100pt
        mapper.applyPinch(scaleDelta: 2.0, anchor: CGPoint(x: 500, y: 250), viewportSize: viewport)
        XCTAssertEqual(mapper.scale, 2.0, accuracy: 0.001)
        mapper.applyPan(delta: CGPoint(x: 100, y: 0), viewportSize: viewport)

        // Touching screen center now corresponds to x = (500 - 500 - 100)/2 + 500 = 450 -> 0.45 * 65535 = 29491
        let zoomed = mapper.mapPointToNormalized(
            point: CGPoint(x: 500, y: 250),
            viewportSize: viewport,
            videoContentRect: content
        )
        XCTAssertEqual(zoomed?.x, 29491)
        XCTAssertEqual(zoomed?.y, 32768)

        // Trackpad acceleration scales fast swipes higher than fine movement
        let (slowDx, _) = mapper.trackpadDelta(rawDx: 2, rawDy: 0)
        let (fastDx, _) = mapper.trackpadDelta(rawDx: 20, rawDy: 0)
        XCTAssertEqual(slowDx, 2)
        XCTAssertEqual(fastDx, 42)
    }
}
