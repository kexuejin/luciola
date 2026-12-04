package io.github.kexuejin.luciola

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Handler
import android.os.Looper
import android.util.Log
import uniffi.luciola_uniffi.LuciolaNode
import uniffi.luciola_uniffi.NodeConfigDto
import uniffi.luciola_uniffi.NodeEventListener
import uniffi.luciola_uniffi.NodePeerSnapshotDto
import uniffi.luciola_uniffi.NodeRouteKind
import uniffi.luciola_uniffi.NodeStream
import uniffi.luciola_uniffi.NodeTransportPolicyDto
import uniffi.luciola_uniffi.TrustLevel
import uniffi.luciola_uniffi.defaultSeamlessTransportPolicy
import uniffi.luciola_uniffi.hasActiveOverlayNic
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * Overlay-aware Android VPN bypass helper.
 *
 * Proxy apps (Clash, Sing-box, Shadowrocket-style TUN) install a default
 * `TRANSPORT_VPN` interface with fake-IP (`198.18.0.0/15`) that swallows LAN
 * broadcasts and private-IP TCP dials unless the process binds to the physical
 * Wi-Fi/Ethernet network.
 *
 * Overlay VPNs (ZeroTier, Tailscale, WireGuard), however, ALSO present as
 * `TRANSPORT_VPN` on Android. Binding the whole process to Wi-Fi when an
 * overlay NIC is active breaks all `tun0` overlay routes. [shouldBypassVpn]
 * distinguishes the two so overlay traffic stays intact while proxy TUNs are
 * bypassed cleanly.
 */
class AndroidNetworkGuard(
    context: Context,
    private val isOverlayEnabled: () -> Boolean = { true },
    private val hasOverlayNic: () -> Boolean = { runCatching { hasActiveOverlayNic() }.getOrElse { false } },
) : AutoCloseable {

    private val appContext = context.applicationContext
    private val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val lock = Any()

    private var started = false
    private var vpnActive = false
    private var physicalNetwork: Network? = null
    private var currentlyBound: Network? = null
    private val wanDialCount = AtomicInteger(0)

    private val vpnCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(lock) { vpnActive = true }
            reevaluateNow()
        }

        override fun onLost(network: Network) {
            synchronized(lock) { vpnActive = isAnyVpnActive() }
            reevaluateNow()
        }
    }

    private val physicalCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(lock) { physicalNetwork = pickBestPhysicalNetwork() ?: network }
            reevaluateNow()
        }

        override fun onLost(network: Network) {
            synchronized(lock) { physicalNetwork = pickBestPhysicalNetwork() }
            reevaluateNow()
        }
    }

    fun start() {
        synchronized(lock) {
            if (started) return
            started = true
            vpnActive = isAnyVpnActive()
            physicalNetwork = pickBestPhysicalNetwork()
        }

        runCatching {
            val vpnReq = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(vpnReq, vpnCallback)
        }.onFailure { Log.w(TAG, "failed to register VPN watcher", it) }

        runCatching {
            val physReq = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(physReq, physicalCallback)
        }.onFailure { Log.w(TAG, "failed to register physical NIC watcher", it) }

        reevaluateNow()
    }

    /**
     * Temporarily release any physical LAN process binding while concurrent WAN
     * dials run, so WAN signaling/STUN/Relay traffic uses the system default
     * network (including proxy TUNs) without offline peers serializing behind
     * a blocking lock.
     */
    fun <T> withWanNetwork(block: () -> T): T {
        val enteredVpnEscape = synchronized(lock) {
            if (!vpnActive) {
                false
            } else {
                if (wanDialCount.incrementAndGet() == 1) {
                    currentlyBound = null
                    runCatching { cm.bindProcessToNetwork(null) }
                }
                true
            }
        }
        return try {
            block()
        } finally {
            if (enteredVpnEscape) {
                val restore = synchronized(lock) {
                    wanDialCount.decrementAndGet() == 0
                }
                if (restore) {
                    reevaluateNow()
                }
            }
        }
    }

    fun reevaluateNow() {
        val target: Network? = synchronized(lock) {
            if (wanDialCount.get() > 0) return
            val bypass = shouldBypassVpn(
                vpnActive = vpnActive,
                overlayEnabled = isOverlayEnabled(),
                overlayNicPresent = hasOverlayNic(),
            )
            val desired = if (bypass) physicalNetwork else null
            if (desired == currentlyBound) return
            currentlyBound = desired
            desired
        }
        runCatching {
            cm.bindProcessToNetwork(target)
            Log.i(
                TAG,
                if (target != null) "bound process to physical LAN network to bypass proxy TUN"
                else "released process network binding (overlay VPN active or no proxy VPN)",
            )
        }.onFailure { Log.w(TAG, "bindProcessToNetwork failed", it) }
    }

    override fun close() {
        synchronized(lock) {
            if (!started) return
            started = false
            currentlyBound = null
        }
        runCatching { cm.unregisterNetworkCallback(vpnCallback) }
        runCatching { cm.unregisterNetworkCallback(physicalCallback) }
        runCatching { cm.bindProcessToNetwork(null) }
    }

    private fun isAnyVpnActive(): Boolean = runCatching {
        cm.allNetworks.any { net ->
            cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }.getOrElse { false }

    private fun pickBestPhysicalNetwork(): Network? = runCatching {
        val candidates = cm.allNetworks.filter { net ->
            val caps = cm.getNetworkCapabilities(net) ?: return@filter false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        }
        candidates.firstOrNull { net ->
            cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true
        } ?: candidates.firstOrNull()
    }.getOrNull()

    companion object {
        private const val TAG = "LuciolaNetGuard"

        /**
         * Pure decision rule: bypass `TRANSPORT_VPN` onto the physical NIC only
         * when a VPN is active AND we are NOT running an active Overlay VPN
         * (ZeroTier / Tailscale / WireGuard) with overlay discovery enabled.
         */
        fun shouldBypassVpn(
            vpnActive: Boolean,
            overlayEnabled: Boolean,
            overlayNicPresent: Boolean,
        ): Boolean = vpnActive && !(overlayEnabled && overlayNicPresent)

        /**
         * Read the active Android system HTTP proxy (`http://host:port`), if
         * configured on the default network or JVM proxy properties.
         */
        fun defaultSystemHttpProxy(context: Context): String? {
            val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE)
                as? ConnectivityManager
            val proxyInfo = runCatching { cm?.defaultProxy }.getOrNull()
            val host = proxyInfo?.host?.takeIf { it.isNotBlank() }
                ?: System.getProperty("https.proxyHost")?.takeIf { it.isNotBlank() }
                ?: System.getProperty("http.proxyHost")?.takeIf { it.isNotBlank() }
                ?: return null
            val port = proxyInfo?.port?.takeIf { it > 0 }
                ?: System.getProperty("https.proxyPort")?.toIntOrNull()?.takeIf { it > 0 }
                ?: System.getProperty("http.proxyPort")?.toIntOrNull()?.takeIf { it > 0 }
                ?: return null
            return "http://$host:$port"
        }
    }
}

/**
 * Batteries-included Android entry point over UniFFI [LuciolaNode].
 *
 * Wires the Wi-Fi `MulticastLock`, [AndroidNetworkGuard] (overlay-safe proxy
 * TUN bypass), [AndroidNetworkMonitor] (Wi-Fi/cellular/VPN reconnect triggers),
 * and the Rust `LuciolaNode` (LAN + Overlay + automatic WAN mailbox wakeup)
 * together so host apps only need one object.
 */
class AndroidLuciolaNode(
    context: Context,
    product: String,
    deviceName: String,
    dataDir: File = File(context.applicationContext.filesDir, "luciola"),
    identitySeed: ByteArray? = null,
    discoveryPort: UShort = 17878u,
    tcpPort: UShort = 0u,
    initialPolicy: NodeTransportPolicyDto = defaultSeamlessTransportPolicy(),
    private val onPeerChanged: (NodePeerSnapshotDto) -> Unit,
    private val onMessage: (fingerprint: String, route: NodeRouteKind, payload: ByteArray) -> Unit,
    private val onStreamOpened: ((NodeStream) -> Unit)? = null,
    private val onHealthChanged: ((code: String, detail: String) -> Unit)? = null,
) : AutoCloseable {

    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val multicastLock: WifiManager.MulticastLock
    @Volatile
    private var overlayEnabled: Boolean = initialPolicy.enableOverlay
    private val networkGuard = AndroidNetworkGuard(
        context = appContext,
        isOverlayEnabled = { overlayEnabled },
    )
    private val networkMonitor = AndroidNetworkMonitor(appContext)
    private val node: LuciolaNode

    val fingerprint: String get() = node.fingerprint()
    val publicKey: ByteArray get() = node.publicKey()
    val tcpPortBound: UShort get() = node.tcpPort()

    init {
        dataDir.mkdirs()
        val wifi = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        multicastLock = wifi.createMulticastLock("luciola-node").apply {
            setReferenceCounted(false)
            acquire()
        }
        networkGuard.start()
        val effectivePolicy = if (initialPolicy.wan.proxy == null) {
            initialPolicy.copy(
                wan = initialPolicy.wan.copy(
                    proxy = AndroidNetworkGuard.defaultSystemHttpProxy(appContext),
                ),
            )
        } else {
            initialPolicy
        }
        node = LuciolaNode.start(
            config = NodeConfigDto(
                product = product,
                deviceName = deviceName,
                dataDir = dataDir.absolutePath,
                identitySeed = identitySeed,
                discoveryPort = discoveryPort,
                tcpPort = tcpPort,
                transport = effectivePolicy,
            ),
            listener = object : NodeEventListener {
                override fun onPeerChanged(peer: NodePeerSnapshotDto) {
                    mainHandler.post { onPeerChanged(peer) }
                }

                override fun onMessage(fingerprint: String, route: NodeRouteKind, payload: ByteArray) {
                    mainHandler.post { onMessage(fingerprint, route, payload) }
                }

                override fun onStreamOpened(stream: NodeStream) {
                    // Delivered on the background callback thread so callers can dispatch
                    // blocking stream reads onto an IO worker without blocking the main looper.
                    onStreamOpened?.invoke(stream) ?: stream.shutdown()
                }

                override fun onHealthChanged(code: String, detail: String) {
                    mainHandler.post { onHealthChanged?.invoke(code, detail) }
                }
            },
        )
        networkMonitor.onChange {
            networkGuard.reevaluateNow()
            node.notifyNetworkChanged()
        }
    }

    fun setTrust(name: String, publicKey: ByteArray, level: TrustLevel): String =
        node.setTrust(name, publicKey, level)

    fun revokeTrust(fingerprint: String): Boolean = node.revokeTrust(fingerprint)

    fun addPeerAddresses(
        fingerprint: String,
        lanAddrs: List<String>,
        overlayAddrs: List<String>,
        tcpPort: UShort,
    ) = node.addPeerAddresses(fingerprint, lanAddrs, overlayAddrs, tcpPort)

    fun updateTransportPolicy(policy: NodeTransportPolicyDto) {
        overlayEnabled = policy.enableOverlay
        networkGuard.reevaluateNow()
        val effectivePolicy = if (policy.wan.proxy == null) {
            policy.copy(
                wan = policy.wan.copy(
                    proxy = AndroidNetworkGuard.defaultSystemHttpProxy(appContext),
                ),
            )
        } else {
            policy
        }
        node.updateTransportPolicy(effectivePolicy)
    }

    fun notifyNetworkChanged() {
        networkGuard.reevaluateNow()
        node.notifyNetworkChanged()
    }

    fun connectPeer(fingerprint: String): NodeRouteKind =
        networkGuard.withWanNetwork { node.connectPeer(fingerprint) }

    fun send(fingerprint: String, payload: ByteArray): NodeRouteKind =
        networkGuard.withWanNetwork { node.send(fingerprint, payload) }

    fun openStream(fingerprint: String, label: String): NodeStream =
        networkGuard.withWanNetwork { node.openStream(fingerprint, label) }

    fun peerRoute(fingerprint: String): NodeRouteKind = node.peerRoute(fingerprint)

    fun peers(): List<NodePeerSnapshotDto> = node.peers()

    override fun close() {
        node.shutdown()
        networkGuard.close()
        if (multicastLock.isHeld) {
            multicastLock.release()
        }
    }
}
