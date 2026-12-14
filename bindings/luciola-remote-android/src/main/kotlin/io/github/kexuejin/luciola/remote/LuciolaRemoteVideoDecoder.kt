package io.github.kexuejin.luciola.remote

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.nio.ByteBuffer

enum class LuciolaVideoCodec(val mimeType: String) {
    H264(MediaFormat.MIMETYPE_VIDEO_AVC),
    HEVC(MediaFormat.MIMETYPE_VIDEO_HEVC),
}

/**
 * Decoded access unit matching `luciola_remote_uniffi::FfiVideoAccessUnit`.
 */
data class LuciolaVideoAccessUnit(
    val displayId: Int,
    val frameId: Int,
    val ptsUs: Long,
    val codec: LuciolaVideoCodec,
    val isKeyframe: Boolean,
    val isChroma444: Boolean,
    val nalBytes: ByteArray,
    val vps: List<ByteArray> = emptyList(),
    val sps: List<ByteArray> = emptyList(),
    val pps: List<ByteArray> = emptyList(),
)

/**
 * Zero-copy hardware H.264 / HEVC decoder using Android `MediaCodec` rendering
 * directly to a `Surface` (`SurfaceView`) with low-latency flags enabled.
 *
 * Designed to be shared by Firefly Android and Tenon Android (`composeApp`).
 */
class LuciolaRemoteVideoDecoder(
    private val surface: Surface,
    private val onRequestKeyframe: (displayId: Int) -> Unit,
    private val onResolutionChange: (width: Int, height: Int) -> Unit = { _, _ -> },
) {
    private var codec: MediaCodec? = null
    private var activeCodecType: LuciolaVideoCodec? = null
    private var lastParamHash: Int = 0
    private var waitingForKeyframe: Boolean = true
    private val bufferInfo = MediaCodec.BufferInfo()

    @Synchronized
    fun reset(requestKeyframeDisplayId: Int? = null) {
        releaseCodec()
        waitingForKeyframe = true
        if (requestKeyframeDisplayId != null) {
            onRequestKeyframe(requestKeyframeDisplayId)
        }
    }

    @Synchronized
    fun decode(unit: LuciolaVideoAccessUnit) {
        if (waitingForKeyframe && !unit.isKeyframe) return

        val paramHash = computeParamHash(unit)
        val needReconfigure = codec == null ||
            activeCodecType != unit.codec ||
            (paramHash != 0 && paramHash != lastParamHash)

        if (needReconfigure) {
            try {
                reconfigure(unit, paramHash)
            } catch (_: Throwable) {
                releaseCodec()
                waitingForKeyframe = true
                onRequestKeyframe(unit.displayId)
                return
            }
        }

        val mc = codec ?: return
        try {
            val inIdx = mc.dequeueInputBuffer(8_000L)
            if (inIdx >= 0) {
                val inputBuf = mc.getInputBuffer(inIdx)
                if (inputBuf != null) {
                    inputBuf.clear()
                    if (inputBuf.remaining() >= unit.nalBytes.size) {
                        inputBuf.put(unit.nalBytes)
                        val flags = if (unit.isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                        mc.queueInputBuffer(inIdx, 0, unit.nalBytes.size, unit.ptsUs, flags)
                        waitingForKeyframe = false
                    } else {
                        mc.queueInputBuffer(inIdx, 0, 0, 0, 0)
                    }
                }
            }

            // Drain all ready frames immediately, rendering straight to Surface (zero CPU copy).
            while (true) {
                val outIdx = mc.dequeueOutputBuffer(bufferInfo, 0L)
                when {
                    outIdx >= 0 -> mc.releaseOutputBuffer(outIdx, true)
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val fmt = mc.outputFormat
                        val w = fmt.getInteger(MediaFormat.KEY_WIDTH)
                        val h = fmt.getInteger(MediaFormat.KEY_HEIGHT)
                        onResolutionChange(w, h)
                    }
                    else -> break
                }
            }
        } catch (_: Throwable) {
            releaseCodec()
            waitingForKeyframe = true
            onRequestKeyframe(unit.displayId)
        }
    }

    @Synchronized
    fun release() {
        releaseCodec()
    }

    private fun reconfigure(unit: LuciolaVideoAccessUnit, paramHash: Int) {
        releaseCodec()
        val format = MediaFormat.createVideoFormat(unit.codec.mimeType, 1920, 1080)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            format.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
        }
        format.setInteger(MediaFormat.KEY_PRIORITY, 0)
        format.setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE.toInt())

        if (unit.codec == LuciolaVideoCodec.H264) {
            unit.sps.firstOrNull()?.let { format.setByteBuffer("csd-0", annexBWrap(it)) }
            unit.pps.firstOrNull()?.let { format.setByteBuffer("csd-1", annexBWrap(it)) }
        } else {
            val combined = buildList {
                addAll(unit.vps)
                addAll(unit.sps)
                addAll(unit.pps)
            }
            if (combined.isNotEmpty()) {
                val total = combined.sumOf { 4 + it.size }
                val bb = ByteBuffer.allocateDirect(total)
                for (nal in combined) {
                    bb.put(0); bb.put(0); bb.put(0); bb.put(1)
                    bb.put(nal)
                }
                bb.flip()
                format.setByteBuffer("csd-0", bb)
            }
        }

        val mc = MediaCodec.createDecoderByType(unit.codec.mimeType)
        mc.configure(format, surface, null, 0)
        mc.start()
        codec = mc
        activeCodecType = unit.codec
        if (paramHash != 0) lastParamHash = paramHash
    }

    private fun annexBWrap(nal: ByteArray): ByteBuffer {
        val bb = ByteBuffer.allocateDirect(4 + nal.size)
        bb.put(0); bb.put(0); bb.put(0); bb.put(1)
        bb.put(nal)
        bb.flip()
        return bb
    }

    private fun computeParamHash(unit: LuciolaVideoAccessUnit): Int {
        if (unit.vps.isEmpty() && unit.sps.isEmpty() && unit.pps.isEmpty()) return 0
        var h = 17
        for (p in unit.vps) h = 31 * h + p.contentHashCode()
        for (p in unit.sps) h = 31 * h + p.contentHashCode()
        for (p in unit.pps) h = 31 * h + p.contentHashCode()
        return h
    }

    private fun releaseCodec() {
        try {
            codec?.stop()
        } catch (_: Throwable) {
        }
        try {
            codec?.release()
        } catch (_: Throwable) {
        }
        codec = null
        activeCodecType = null
    }
}
