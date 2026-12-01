package io.github.kexuejin.luciola

/**
 * Four-state observable link health model shared across Android, JVM, and iOS.
 *
 * Mirrors `luciola::link::health::LinkHealthState` in Rust core so host apps
 * get consistent heartbeat-age thresholds and reconnect grace periods.
 */
enum class LinkHealthState {
    UNKNOWN,
    CONNECTED,
    ATTENTION,
    DISCONNECTED,
}

object LinkHealthEvaluator {
    const val ATTENTION_AFTER_MS: Long = 12_000L
    const val DISCONNECTED_AFTER_MS: Long = 30_000L
    const val CONNECTING_GRACE_MS: Long = 10_000L

    fun evaluate(
        isStarted: Boolean,
        isConnected: Boolean,
        hasEverConnected: Boolean,
        supportsHeartbeat: Boolean,
        lastBeatAgeMs: Long?,
        startedAgeMs: Long?,
        peerDegraded: Boolean = false,
    ): LinkHealthState {
        if (!isStarted) return LinkHealthState.UNKNOWN
        if (!isConnected) {
            val inGrace = startedAgeMs != null && startedAgeMs < CONNECTING_GRACE_MS
            return if (inGrace) {
                if (hasEverConnected) LinkHealthState.ATTENTION else LinkHealthState.UNKNOWN
            } else {
                LinkHealthState.DISCONNECTED
            }
        }
        if (!supportsHeartbeat) {
            return if (peerDegraded) LinkHealthState.ATTENTION else LinkHealthState.CONNECTED
        }
        if (lastBeatAgeMs == null) return LinkHealthState.ATTENTION
        if (lastBeatAgeMs >= DISCONNECTED_AFTER_MS) return LinkHealthState.DISCONNECTED
        if (lastBeatAgeMs >= ATTENTION_AFTER_MS || peerDegraded) return LinkHealthState.ATTENTION
        return LinkHealthState.CONNECTED
    }
}
