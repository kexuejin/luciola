import AVFoundation
import CoreMedia
import Foundation

/// Video codec matching `luciola_remote_uniffi::FfiVideoCodec`.
public enum LuciolaVideoCodec: Equatable, Sendable {
    case h264
    case hevc
}

/// Decoded access unit payload matching `luciola_remote_uniffi::FfiVideoAccessUnit`.
/// Produced by Rust (`MobileRemoteController.pushScreenFragment`) with pre-extracted
/// parameter sets and 4-byte length-prefixed AVCC/HVCC sample bytes.
public struct LuciolaVideoAccessUnit: Sendable {
    public let displayId: UInt32
    public let frameId: UInt32
    public let ptsUs: UInt64
    public let codec: LuciolaVideoCodec
    public let isKeyframe: Bool
    public let isChroma444: Bool
    public let avccSampleBytes: Data
    public let vps: [Data]
    public let sps: [Data]
    public let pps: [Data]

    public init(
        displayId: UInt32,
        frameId: UInt32,
        ptsUs: UInt64,
        codec: LuciolaVideoCodec,
        isKeyframe: Bool,
        isChroma444: Bool = false,
        avccSampleBytes: Data,
        vps: [Data] = [],
        sps: [Data] = [],
        pps: [Data] = []
    ) {
        self.displayId = displayId
        self.frameId = frameId
        self.ptsUs = ptsUs
        self.codec = codec
        self.isKeyframe = isKeyframe
        self.isChroma444 = isChroma444
        self.avccSampleBytes = avccSampleBytes
        self.vps = vps
        self.sps = sps
        self.pps = pps
    }
}

public enum LuciolaDecoderError: Error, Equatable {
    case missingParameterSets
    case formatDescriptionFailed(OSStatus)
    case blockBufferFailed(OSStatus)
    case sampleBufferFailed(OSStatus)
}

/// Zero-copy hardware H.264 / HEVC decoder backed by Apple's
/// `AVSampleBufferDisplayLayer` (VideoToolbox).
///
/// Consumes `LuciolaVideoAccessUnit` directly from `luciola-remote-uniffi` with
/// `kCMSampleAttachmentKey_DisplayImmediately` (zero reorder buffering) and
/// automatic PLI keyframe recovery on format changes or layer failures.
public final class LuciolaRemoteVideoDecoder {
    public let displayLayer: AVSampleBufferDisplayLayer
    public var onRequestKeyframe: ((UInt32) -> Void)?
    public var onResolutionChange: ((CGSize) -> Void)?

    private var formatDescription: CMVideoFormatDescription?
    private var activeCodec: LuciolaVideoCodec?
    private var lastParamDigest: [Data] = []
    private var waitingForKeyframe: Bool = true
    private(set) public var enqueuedFrameCount: UInt64 = 0

    public init(displayLayer: AVSampleBufferDisplayLayer = AVSampleBufferDisplayLayer()) {
        self.displayLayer = displayLayer
        self.displayLayer.videoGravity = .resizeAspect
    }

    /// Flush queued frames and wait for the next IDR keyframe (e.g. on reconnect or foreground resume).
    public func reset(requestKeyframeFor displayId: UInt32? = nil) {
        displayLayer.flush()
        waitingForKeyframe = true
        if let id = displayId {
            onRequestKeyframe?(id)
        }
    }

    /// Build or refresh `CMVideoFormatDescription` when parameter sets arrive or change.
    public func updateFormatDescription(from unit: LuciolaVideoAccessUnit) throws -> CMVideoFormatDescription {
        let paramSignature: [Data] = unit.vps + unit.sps + unit.pps
        if let existing = formatDescription, activeCodec == unit.codec, paramSignature.isEmpty || paramSignature == lastParamDigest {
            return existing
        }

        let desc: CMVideoFormatDescription
        switch unit.codec {
        case .h264:
            guard let sps = unit.sps.first, let pps = unit.pps.first else {
                if let existing = formatDescription, activeCodec == .h264 {
                    return existing
                }
                throw LuciolaDecoderError.missingParameterSets
            }
            desc = try Self.makeH264FormatDescription(sps: sps, pps: pps)

        case .hevc:
            guard let vps = unit.vps.first, let sps = unit.sps.first, let pps = unit.pps.first else {
                if let existing = formatDescription, activeCodec == .hevc {
                    return existing
                }
                throw LuciolaDecoderError.missingParameterSets
            }
            desc = try Self.makeHEVCFormatDescription(vps: vps, sps: sps, pps: pps)
        }

        let dims = CMVideoFormatDescriptionGetDimensions(desc)
        formatDescription = desc
        activeCodec = unit.codec
        lastParamDigest = paramSignature
        onResolutionChange?(CGSize(width: Int(dims.width), height: Int(dims.height)))
        return desc
    }

    /// Decode and display one access unit immediately on the hardware display layer.
    public func enqueue(_ unit: LuciolaVideoAccessUnit) throws {
        if displayLayer.status == .failed {
            displayLayer.flush()
            waitingForKeyframe = true
            onRequestKeyframe?(unit.displayId)
        }

        if waitingForKeyframe && !unit.isKeyframe {
            return
        }

        let formatDesc = try updateFormatDescription(from: unit)
        guard !unit.avccSampleBytes.isEmpty else { return }

        let sampleBuffer = try Self.makeSampleBuffer(
            avccBytes: unit.avccSampleBytes,
            ptsUs: unit.ptsUs,
            formatDescription: formatDesc
        )

        if #available(iOS 17.0, macOS 14.0, *) {
            displayLayer.sampleBufferRenderer.enqueue(sampleBuffer)
        } else {
            displayLayer.enqueue(sampleBuffer)
        }

        waitingForKeyframe = false
        enqueuedFrameCount &+= 1
    }

    public static func makeH264FormatDescription(sps: Data, pps: Data) throws -> CMVideoFormatDescription {
        var formatDesc: CMFormatDescription?
        let status: OSStatus = sps.withUnsafeBytes { spsRaw in
            pps.withUnsafeBytes { ppsRaw in
                guard let spsPtr = spsRaw.bindMemory(to: UInt8.self).baseAddress,
                      let ppsPtr = ppsRaw.bindMemory(to: UInt8.self).baseAddress else {
                    return kCMFormatDescriptionError_InvalidParameter
                }
                let pointers: [UnsafePointer<UInt8>] = [spsPtr, ppsPtr]
                let sizes: [Int] = [sps.count, pps.count]
                return CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: kCFAllocatorDefault,
                    parameterSetCount: 2,
                    parameterSetPointers: pointers,
                    parameterSetSizes: sizes,
                    nalUnitHeaderLength: 4,
                    formatDescriptionOut: &formatDesc
                )
            }
        }
        guard status == noErr, let desc = formatDesc else {
            throw LuciolaDecoderError.formatDescriptionFailed(status)
        }
        return desc
    }

    public static func makeHEVCFormatDescription(vps: Data, sps: Data, pps: Data) throws -> CMVideoFormatDescription {
        var formatDesc: CMFormatDescription?
        let status: OSStatus = vps.withUnsafeBytes { vpsRaw in
            sps.withUnsafeBytes { spsRaw in
                pps.withUnsafeBytes { ppsRaw in
                    guard let vpsPtr = vpsRaw.bindMemory(to: UInt8.self).baseAddress,
                          let spsPtr = spsRaw.bindMemory(to: UInt8.self).baseAddress,
                          let ppsPtr = ppsRaw.bindMemory(to: UInt8.self).baseAddress else {
                        return kCMFormatDescriptionError_InvalidParameter
                    }
                    let pointers: [UnsafePointer<UInt8>] = [vpsPtr, spsPtr, ppsPtr]
                    let sizes: [Int] = [vps.count, sps.count, pps.count]
                    return CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        allocator: kCFAllocatorDefault,
                        parameterSetCount: 3,
                        parameterSetPointers: pointers,
                        parameterSetSizes: sizes,
                        nalUnitHeaderLength: 4,
                        extensions: nil,
                        formatDescriptionOut: &formatDesc
                    )
                }
            }
        }
        guard status == noErr, let desc = formatDesc else {
            throw LuciolaDecoderError.formatDescriptionFailed(status)
        }
        return desc
    }

    public static func makeSampleBuffer(
        avccBytes: Data,
        ptsUs: UInt64,
        formatDescription: CMVideoFormatDescription
    ) throws -> CMSampleBuffer {
        var blockBuffer: CMBlockBuffer?
        let length = avccBytes.count

        let allocStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: length,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: length,
            flags: 0,
            blockBufferOut: &blockBuffer
        )
        guard allocStatus == kCMBlockBufferNoErr, let block = blockBuffer else {
            throw LuciolaDecoderError.blockBufferFailed(allocStatus)
        }

        let copyStatus = avccBytes.withUnsafeBytes { rawBuf in
            CMBlockBufferReplaceDataBytes(
                with: rawBuf.baseAddress!,
                blockBuffer: block,
                offsetIntoDestination: 0,
                dataLength: length
            )
        }
        guard copyStatus == kCMBlockBufferNoErr else {
            throw LuciolaDecoderError.blockBufferFailed(copyStatus)
        }

        var timing = CMSampleTimingInfo(
            duration: .invalid,
            presentationTimeStamp: CMTime(value: CMTimeValue(ptsUs), timescale: 1_000_000),
            decodeTimeStamp: .invalid
        )
        var sampleSize = length
        var sampleBuffer: CMSampleBuffer?
        let sampleStatus = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: block,
            formatDescription: formatDescription,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: &sampleSize,
            sampleBufferOut: &sampleBuffer
        )
        guard sampleStatus == noErr, let sample = sampleBuffer else {
            throw LuciolaDecoderError.sampleBufferFailed(sampleStatus)
        }

        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true) {
            let dict = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
            CFDictionarySetValue(
                dict,
                Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                Unmanaged.passUnretained(kCFBooleanTrue).toOpaque()
            )
        }
        return sample
    }
}
