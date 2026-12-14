package io.github.kexuejin.luciola.remote

import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.viewinterop.AndroidView
import kotlin.math.min

/**
 * Callbacks emitted by [LuciolaRemoteSurface] for forwarding HID events into
 * `MobileRemoteController` (`luciola-remote-uniffi`).
 */
data class LuciolaRemoteInputCallbacks(
    val onPointerMoveAbs: (x: Int, y: Int) -> Unit = { _, _ -> },
    val onPointerMoveRel: (dx: Short, dy: Short) -> Unit = { _, _ -> },
    val onPointerButton: (button: Int, pressed: Boolean) -> Unit = { _, _ -> },
    val onRequestKeyframe: (displayId: Int) -> Unit = {},
)

/**
 * Jetpack Compose zero-copy remote desktop surface backed by Android `SurfaceView` +
 * `MediaCodec` ([LuciolaRemoteVideoDecoder]) and [LuciolaRemoteGestureMapper].
 *
 * Designed to drop directly into both Firefly Android and Tenon KMP (`composeApp`).
 */
@Composable
fun LuciolaRemoteSurface(
    gestureMapper: LuciolaRemoteGestureMapper,
    interactive: Boolean,
    callbacks: LuciolaRemoteInputCallbacks,
    onDecoderReady: (LuciolaRemoteVideoDecoder?) -> Unit,
    modifier: Modifier = Modifier,
) {
    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var videoWidth by remember { mutableIntStateOf(1920) }
    var videoHeight by remember { mutableIntStateOf(1080) }
    var scaleState by remember { mutableFloatStateOf(gestureMapper.scale) }
    var txState by remember { mutableFloatStateOf(gestureMapper.tx) }
    var tyState by remember { mutableFloatStateOf(gestureMapper.ty) }

    val activeDecoder = remember { mutableStateOf<LuciolaRemoteVideoDecoder?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            activeDecoder.value?.release()
            activeDecoder.value = null
            onDecoderReady(null)
        }
    }

    fun computeContentRect(): FloatArray {
        val vw = viewportSize.width.toFloat().coerceAtLeast(1f)
        val vh = viewportSize.height.toFloat().coerceAtLeast(1f)
        val s = min(vw / videoWidth.coerceAtLeast(1), vh / videoHeight.coerceAtLeast(1))
        val cw = videoWidth * s
        val ch = videoHeight * s
        return floatArrayOf((vw - cw) * 0.5f, (vh - ch) * 0.5f, cw, ch)
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .onSizeChanged { viewportSize = it }
            .pointerInput(interactive, gestureMapper.mode, viewportSize, videoWidth, videoHeight) {
                detectTransformGestures { centroid, pan, zoom, _ ->
                    val vw = viewportSize.width.toFloat()
                    val vh = viewportSize.height.toFloat()
                    if (zoom != 1f) {
                        gestureMapper.applyPinch(zoom, centroid.x, centroid.y, vw, vh)
                        scaleState = gestureMapper.scale
                        txState = gestureMapper.tx
                        tyState = gestureMapper.ty
                    }
                    when (gestureMapper.mode) {
                        LuciolaTouchMode.PAN -> {
                            gestureMapper.applyPan(pan.x, pan.y, vw, vh)
                            txState = gestureMapper.tx
                            tyState = gestureMapper.ty
                        }
                        LuciolaTouchMode.DIRECT -> {
                            if (interactive && zoom == 1f) {
                                val rect = computeContentRect()
                                gestureMapper.mapPointToNormalized(
                                    x = centroid.x,
                                    y = centroid.y,
                                    viewportW = vw,
                                    viewportH = vh,
                                    contentLeft = rect[0],
                                    contentTop = rect[1],
                                    contentW = rect[2],
                                    contentH = rect[3],
                                )?.let { callbacks.onPointerMoveAbs(it.x, it.y) }
                            }
                        }
                        LuciolaTouchMode.TRACKPAD -> {
                            if (interactive && zoom == 1f) {
                                val (dx, dy) = gestureMapper.trackpadDelta(pan.x, pan.y)
                                if (dx != 0.toShort() || dy != 0.toShort()) {
                                    callbacks.onPointerMoveRel(dx, dy)
                                }
                            }
                        }
                    }
                }
            }
            .pointerInput(interactive, gestureMapper.mode, viewportSize, videoWidth, videoHeight) {
                detectTapGestures(
                    onTap = { offset ->
                        if (!interactive || gestureMapper.mode == LuciolaTouchMode.PAN) return@detectTapGestures
                        if (gestureMapper.mode == LuciolaTouchMode.DIRECT) {
                            val rect = computeContentRect()
                            gestureMapper.mapPointToNormalized(
                                x = offset.x,
                                y = offset.y,
                                viewportW = viewportSize.width.toFloat(),
                                viewportH = viewportSize.height.toFloat(),
                                contentLeft = rect[0],
                                contentTop = rect[1],
                                contentW = rect[2],
                                contentH = rect[3],
                            )?.let { callbacks.onPointerMoveAbs(it.x, it.y) }
                        }
                        callbacks.onPointerButton(0, true)
                        callbacks.onPointerButton(0, false)
                    },
                )
            },
    ) {
        AndroidView(
            modifier = Modifier
                .fillMaxSize()
                .graphicsLayer(
                    scaleX = scaleState,
                    scaleY = scaleState,
                    translationX = txState,
                    translationY = tyState,
                ),
            factory = { context ->
                SurfaceView(context).apply {
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(holder: SurfaceHolder) {
                            val decoder = LuciolaRemoteVideoDecoder(
                                surface = holder.surface,
                                onRequestKeyframe = callbacks.onRequestKeyframe,
                                onResolutionChange = { w, h ->
                                    videoWidth = w
                                    videoHeight = h
                                },
                            )
                            activeDecoder.value = decoder
                            onDecoderReady(decoder)
                        }

                        override fun surfaceChanged(
                            holder: SurfaceHolder,
                            format: Int,
                            width: Int,
                            height: Int,
                        ) = Unit

                        override fun surfaceDestroyed(holder: SurfaceHolder) {
                            activeDecoder.value?.release()
                            activeDecoder.value = null
                            onDecoderReady(null)
                        }
                    })
                }
            },
        )
    }
}
