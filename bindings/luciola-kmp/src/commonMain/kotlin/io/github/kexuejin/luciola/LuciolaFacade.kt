package io.github.kexuejin.luciola

import uniffi.luciola_uniffi.DeviceMeta
import uniffi.luciola_uniffi.ErrorInfoDto
import uniffi.luciola_uniffi.LogSink
import uniffi.luciola_uniffi.classifyError
import uniffi.luciola_uniffi.errorCodes
import uniffi.luciola_uniffi.getDeviceMeta
import uniffi.luciola_uniffi.hasActiveOverlayNic
import uniffi.luciola_uniffi.localCandidateAddresses
import uniffi.luciola_uniffi.overlayAddresses
import uniffi.luciola_uniffi.overlayBroadcastAddresses
import uniffi.luciola_uniffi.setLogSink
import uniffi.luciola_uniffi.subnetBroadcastAddresses

/**
 * Thin facade over uniffi top-level helpers so host apps consume the KMP
 * module instead of the generated bindings directly.
 */
fun luciolaDeviceMeta(): DeviceMeta = getDeviceMeta()

fun luciolaLocalCandidates(): List<String> = runCatching { localCandidateAddresses() }.getOrElse { emptyList() }

fun luciolaSubnetBroadcasts(): List<String> = runCatching { subnetBroadcastAddresses() }.getOrElse { emptyList() }

fun luciolaOverlayAddresses(): List<String> = runCatching { overlayAddresses() }.getOrElse { emptyList() }

fun luciolaOverlayBroadcasts(): List<String> = runCatching { overlayBroadcastAddresses() }.getOrElse { emptyList() }

fun luciolaHasActiveOverlayNic(): Boolean = runCatching { hasActiveOverlayNic() }.getOrElse { false }

/** Bridge engine tracing logs to the host: see uniffi `setLogSink` semantics. */
fun luciolaSetLogSink(sink: LogSink?) = setLogSink(sink)

/** Every stable wire code in the shared error contract, in a stable order. */
fun luciolaErrorCodes(): List<String> = errorCodes()

/**
 * Classify either callback shape into one [ErrorInfoDto]:
 * `luciolaClassifyError(code, message)` for `on_error`, or
 * `luciolaClassifyError(detail)` for `on_state("error", detail)`.
 * Legacy tunnel prefixes normalise to their canonical code; unknown text is
 * preserved in `message` with `code = "unknown"`.
 */
fun luciolaClassifyError(codeOrDetail: String, message: String? = null): ErrorInfoDto =
    classifyError(codeOrDetail, message)

/**
 * Race TCP dials across the given addresses (Happy Eyeballs): first connect
 * wins, the rest are cancelled. BLOCKING — call from a worker dispatcher.
 */
fun luciolaRaceConnect(
    addresses: List<String>,
    port: Int,
    attemptTimeoutMs: Long = 1500,
    staggerMs: Long = 40,
): RaceOutcomeUi {
    val out = uniffi.luciola_uniffi.raceConnect(
        addresses,
        port.toUShort(),
        attemptTimeoutMs.toULong(),
        staggerMs.toULong(),
    )
    return RaceOutcomeUi(
        winner = out.winner,
        rttMs = out.rttMs,
        channels = out.channels.map {
            RaceChannelUi(
                address = it.address,
                won = it.status == uniffi.luciola_uniffi.DialStatus.WON,
                cancelled = it.status == uniffi.luciola_uniffi.DialStatus.CANCELLED,
                rttMs = it.rttMs,
            )
        },
    )
}

/** Shared selection policy: first 3 IPv4 candidates plus the first IPv6 GUA. */
fun luciolaRaceCandidates(addresses: List<String>): List<String> =
    uniffi.luciola_uniffi.defaultRaceCandidates(addresses)

/** Parse a canonical pairing URI (`luciola://pair` v1/v2/v3 or plain http). */
fun luciolaParsePairingUri(uri: String): PairingUi? {
    val info = uniffi.luciola_uniffi.parsePairingUri(uri) ?: return null
    return PairingUi(
        name = info.name,
        product = info.product,
        port = info.port.toInt(),
        addrs = info.addrs,
        fingerprint = info.fingerprint,
        publicKey = info.publicKey,
        pin = info.pin,
        psk = info.psk,
    )
}

/** Build the canonical pairing URI (v2). */
fun luciolaBuildPairingUri(
    name: String,
    product: String?,
    port: Int,
    addrs: List<String>,
    fingerprint: String?,
    publicKey: String?,
    pin: String?,
): String = uniffi.luciola_uniffi.buildPairingUri(name, product, port.toUShort(), addrs, fingerprint, publicKey, pin)

/** Build a v3 pairing URI (carrying optional PSK for WAN rendezvous). */
fun luciolaBuildPairingUriV3(
    name: String,
    product: String?,
    port: Int,
    addrs: List<String>,
    fingerprint: String?,
    publicKey: String?,
    pin: String?,
    psk: String?,
): String = uniffi.luciola_uniffi.buildPairingUriV3(name, product, port.toUShort(), addrs, fingerprint, publicKey, pin, psk)

/** Return the built-in default WAN signaling endpoint (`wss://.../ws`). */
fun luciolaDefaultSignalingEndpoint(): String =
    uniffi.luciola_uniffi.defaultSeamlessTransportPolicy().wan.signalingEndpoint
