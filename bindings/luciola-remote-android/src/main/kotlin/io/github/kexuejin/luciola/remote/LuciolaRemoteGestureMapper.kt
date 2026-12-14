package io.github.kexuejin.luciola.remote

import kotlin.math.hypot
import kotlin.math.roundToInt

enum class LuciolaTouchMode {
    DIRECT,
    TRACKPAD,
    PAN,
}

data class LuciolaNormalizedPoint(val x: Int, val y: Int)

/**
 * Pure-Kotlin viewport zoom/pan & gesture mapper shared by Firefly Android and Tenon KMP.
 */
class LuciolaRemoteGestureMapper(
    var mode: LuciolaTouchMode = LuciolaTouchMode.DIRECT,
) {
    var scale: Float = 1f
        private set
    var tx: Float = 0f
        private set
    var ty: Float = 0f
        private set

    fun resetViewport() {
        scale = 1f
        tx = 0f
        ty = 0f
    }

    fun applyPinch(scaleDelta: Float, anchorX: Float, anchorY: Float, viewportW: Float, viewportH: Float) {
        if (viewportW <= 0f || viewportH <= 0f) return
        val oldScale = scale
        val newScale = (oldScale * scaleDelta).coerceIn(1f, 5f)
        if (newScale <= 1.01f) {
            resetViewport()
            return
        }
        val ratio = newScale / oldScale
        val cx = viewportW * 0.5f
        val cy = viewportH * 0.5f
        val ax = anchorX - cx
        val ay = anchorY - cy
        scale = newScale
        clampAndSet(ax - (ax - tx) * ratio, ay - (ay - ty) * ratio, viewportW, viewportH)
    }

    fun applyPan(dx: Float, dy: Float, viewportW: Float, viewportH: Float) {
        if (scale <= 1.01f) {
            tx = 0f
            ty = 0f
            return
        }
        clampAndSet(tx + dx, ty + dy, viewportW, viewportH)
    }

    fun mapPointToNormalized(
        x: Float,
        y: Float,
        viewportW: Float,
        viewportH: Float,
        contentLeft: Float,
        contentTop: Float,
        contentW: Float,
        contentH: Float,
    ): LuciolaNormalizedPoint? {
        if (contentW <= 0f || contentH <= 0f) return null
        val cx = viewportW * 0.5f
        val cy = viewportH * 0.5f
        val unscaledX = (x - cx - tx) / scale + cx
        val unscaledY = (y - cy - ty) / scale + cy
        val rx = ((unscaledX - contentLeft) / contentW).coerceIn(0f, 1f)
        val ry = ((unscaledY - contentTop) / contentH).coerceIn(0f, 1f)
        return LuciolaNormalizedPoint((rx * 65535f).roundToInt(), (ry * 65535f).roundToInt())
    }

    fun trackpadDelta(rawDx: Float, rawDy: Float): Pair<Short, Short> {
        val speed = hypot(rawDx.toDouble(), rawDy.toDouble())
        val gain = when {
            speed < 4.0 -> 1.0
            speed < 16.0 -> 1.45
            else -> 2.1
        }
        val dx = (rawDx * gain).roundToInt().coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
        val dy = (rawDy * gain).roundToInt().coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
        return dx to dy
    }

    private fun clampAndSet(nx: Float, ny: Float, viewportW: Float, viewportH: Float) {
        val maxX = ((viewportW * (scale - 1f)) * 0.5f).coerceAtLeast(0f)
        val maxY = ((viewportH * (scale - 1f)) * 0.5f).coerceAtLeast(0f)
        tx = nx.coerceIn(-maxX, maxX)
        ty = ny.coerceIn(-maxY, maxY)
    }
}
