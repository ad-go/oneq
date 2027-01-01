package ro.u1q.oneq.oneq_app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * The oneq node as an Android foreground service: it owns the whole life cycle (login, VPN interface, engine, retry
 * after failures) so the node keeps running when the app is closed, shows a status-bar notification, and can start
 * at boot or as the system's always-on VPN. With an exit node the default route goes through the interface, so the
 * core protects its own sockets (relay, UDP to peers) through this service.
 */
class OneqVpnService : VpnService() {
    companion object {
        const val ACTION_START = "ro.1q.oneq.START"   // extras: config (JSON), persist (Boolean)
        const val ACTION_STOP = "ro.1q.oneq.STOP"
        const val ACTION_BOOT = "ro.1q.oneq.BOOT"     // start with the saved config, if any
        const val ACTION_RELAYS = "ro.1q.oneq.RELAYS" // extras: relays (the new order); reconnects the running node
        const val ACTION_ROUTING = "ro.1q.oneq.ROUTING" // extras: exit_node, accept_routes; reconnects when they differ
        private const val EXIT_DNS = "1.1.1.1"
        private const val CHANNEL = "oneq-status"
        private const val NOTIFICATION_ID = 1
        private const val LOGIN_CHANNEL = "oneq-admin-login"
        private const val LOGIN_NOTIFICATION_ID = 2

        @Volatile var running = false
        @Volatile var lastError = ""
    }

    @Volatile private var stopping = false
    private var worker: Thread? = null
    @Volatile private var config = ""
    @Volatile private var reconfigure = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                shutdown()
                return START_NOT_STICKY
            }
            ACTION_RELAYS -> {
                val relays = intent.getStringArrayListExtra("relays")
                if (running && relays != null && relays.isNotEmpty()) {
                    config = JSONObject(config).put("relays", JSONArray(relays as List<String>)).toString()
                    if (ConfigStore.exists(this)) ConfigStore.save(this, config)
                    reconfigure = true
                } else if (!running) {
                    stopSelf()
                    return START_NOT_STICKY
                }
            }
            ACTION_ROUTING -> {
                if (!running) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                val exit = intent.getStringExtra("exit_node") ?: ""
                val accept = intent.getBooleanExtra("accept_routes", false)
                val c = JSONObject(config)
                if (c.optString("exit_node") != exit || c.optBoolean("accept_routes") != accept) {
                    if (exit.isEmpty()) c.remove("exit_node") else c.put("exit_node", exit)
                    config = c.put("accept_routes", accept).toString()
                    if (ConfigStore.exists(this)) ConfigStore.save(this, config)
                    reconfigure = true
                }
            }
            ACTION_START -> {
                val cfg = intent.getStringExtra("config") ?: return START_NOT_STICKY
                if (intent.getBooleanExtra("persist", false)) ConfigStore.save(this, cfg) else ConfigStore.clear(this)
                begin(cfg)
            }
            else -> {
                // ACTION_BOOT, or the system's always-on VPN (an intent without our extras)
                val cfg = ConfigStore.load(this)
                if (cfg == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                begin(cfg)
            }
        }
        return START_STICKY
    }

    private fun begin(cfg: String) {
        startForegroundCompat(notification("Starting…"))
        if (running) return
        running = true
        stopping = false
        lastError = ""
        config = cfg
        worker = Thread({ loop() }, "oneq-node").also { it.start() }
    }

    private fun loop() {
        ConfigStore.provideStorageKey(this)
        NativeCore.setProtector(this)
        var wait = 5000L
        while (!stopping) {
            reconfigure = false
            val cfg = config
            if (NativeCore.prepare(cfg) != 0) {
                lastError = NativeCore.lastError()
                notify("Offline: $lastError")
                if (!sleep(wait)) break
                wait = minOf(wait * 2, 60000L)
                continue
            }
            wait = 5000L
            lastError = ""
            val st = JSONObject(NativeCore.status())
            val nets = routeNets(st)
            val pfd = buildInterface(st.getString("ip"), st.getInt("prefix"), st.getInt("mtu"), nets)
            if (pfd == null) {
                lastError = "The system refused to create the VPN interface (permission revoked?)."
                NativeCore.stop()
                break
            }
            if (NativeCore.run(pfd.detachFd()) != 0) {
                lastError = NativeCore.lastError()
                NativeCore.stop()
                if (!sleep(wait)) break
                continue
            }
            // supervise: leave when asked to stop, when the engine reports an error or when the routed networks change
            var rerouted = false
            val socks = JSONObject(cfg)
            while (!stopping) {
                if (reconfigure) {
                    rerouted = true // start over with the new settings, without the retry pause
                    break
                }
                val s = try { JSONObject(NativeCore.status()) } catch (e: Exception) { null }
                if (s != null) {
                    val peers = s.optJSONArray("peers")
                    var up = 0
                    for (i in 0 until (peers?.length() ?: 0)) if (peers!!.getJSONObject(i).optBoolean("session")) up++
                    if (s.optString("state") == "error") {
                        lastError = s.optString("message")
                        break
                    }
                    notify("${s.optString("ip")} · $up peer${if (up == 1) "" else "s"} connected${hotspotProxy(socks)}")
                    askForLogin(s.optJSONArray("approvals"))
                    // the VPN interface only carries the networks it was built with: build it again when the list changes
                    if (routeNets(s) != nets) {
                        rerouted = true
                        break
                    }
                }
                if (!sleep(3000)) break
            }
            askForLogin(null)
            NativeCore.hotspotProxy("")
            NativeCore.stop()
            if (rerouted) continue
            if (!stopping && !sleep(wait)) break
        }
        NativeCore.stop()
        NativeCore.setProtector(null)
        running = false
        if (stopping) stopSelfDelayed()
    }

    /**
     * The address of this phone on its own Wi-Fi hotspot, or null when the hotspot is off. There is no public API for
     * it: it is a Wi-Fi interface with a private address that is not a network the phone is connected to.
     */
    private fun hotspotAddress(): Pair<String, Int>? = try {
        val cm = getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        val connected = cm.allNetworks
            .filter { cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true }
            .mapNotNull { cm.getLinkProperties(it)?.interfaceName }
            .toSet()
        NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            .filter { it.isUp && !it.isLoopback && it.name !in connected && Regex("(swlan|softap|ap|wlan)\\d+").matches(it.name) }
            .flatMap { it.interfaceAddresses }
            .firstOrNull { it.address is Inet4Address && it.address.isSiteLocalAddress }
            ?.let { Pair(it.address.hostAddress!!, it.networkPrefixLength.toInt()) }
    } catch (e: Exception) { null }

    /** Keeps the SOCKS5 server on the hotspot address in step with the hotspot; returns what to add to the notification. */
    private fun hotspotProxy(cfg: JSONObject): String {
        val password = cfg.optString("socks_password")
        val at = if (password.isEmpty()) null else hotspotAddress()
        if (at == null) {
            NativeCore.hotspotProxy("")
            return ""
        }
        val error = NativeCore.hotspotProxy(
            JSONObject().put("bind", "${at.first}:1080").put("prefix", at.second)
                .put("user", cfg.optString("socks_user")).put("password", password).toString()
        )
        return if (error.isEmpty()) " · SOCKS5 ${at.first}:1080" else " · SOCKS5 failed: $error"
    }

    private fun sleep(ms: Long): Boolean {
        var left = ms
        while (left > 0 && !stopping) {
            Thread.sleep(minOf(left, 250))
            left -= 250
        }
        return !stopping
    }

    /** The networks routed through gateway members (accept_routes), as sorted "a.b.c.d/len" strings. */
    private fun routeNets(st: JSONObject): List<String> {
        val a = st.optJSONArray("route_nets") ?: return emptyList()
        return (0 until a.length()).map { a.getString(it) }.sorted()
    }

    /** Returns true when a local (non-loopback, non-VPN) interface has an address inside `cidr` ("n.n.n.n/p").
     *  Such a route is skipped in buildInterface: the network is already reachable directly and adding it to the
     *  VPN would shadow the direct path and create routing loops. */
    private fun isLocalRoute(cidr: String): Boolean = try {
        val (netStr, prefixStr) = cidr.split("/")
        val prefix = prefixStr.toInt()
        if (prefix < 8) return false // the halves of the default route (exit node) are never "the local network"
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
        val routeBytes = (InetAddress.getByName(netStr) as? Inet4Address)?.address ?: return false
        val routeNet = routeBytes.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xff) } and mask
        NetworkInterface.getNetworkInterfaces()?.toList()?.any { iface ->
            !iface.isLoopback && iface.isUp &&
            !iface.name.startsWith("tun") && !iface.name.startsWith("vpn") &&
            iface.interfaceAddresses.any { ia ->
                val a = ia.address as? Inet4Address ?: return@any false
                val addrInt = a.address.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xff) }
                addrInt and mask == routeNet
            }
        } ?: false
    } catch (e: Exception) { false }

    private fun buildInterface(ip: String, prefix: Int, mtu: Int, routed: List<String>): ParcelFileDescriptor? = try {
        val addr = InetAddress.getByName(ip).address
        val mask = if (prefix == 0) 0 else (-1 shl (32 - prefix))
        val net = ByteArray(4) { i -> (addr[i].toInt() and (mask ushr (24 - 8 * i)) and 0xff).toByte() }
        val b = Builder()
            .setSession("oneq")
            .addAddress(ip, prefix)
            .addRoute(InetAddress.getByAddress(net).hostAddress!!, prefix)
            .setMtu(mtu)
        for (r in routed) {
            if (!isLocalRoute(r)) {
                val (n, p) = r.split("/")
                b.addRoute(n, p.toInt())
            }
        }
        // the Wi-Fi router's DNS server is out of reach once everything goes through the exit node
        if ("0.0.0.0/1" in routed) b.addDnsServer(EXIT_DNS)
        b.establish()
    } catch (e: Exception) {
        null
    }

    private fun shutdown() {
        stopping = true
        NativeCore.stop()
        stopSelfDelayed()
    }

    private fun stopSelfDelayed() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    // ------------------------------------------------------------------ notification
    private fun notification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "Connection status", NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(
            this, 1, Intent(this, OneqVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else Notification.Builder(this)
        return b.setSmallIcon(R.drawable.ic_stat_oneq)
            .setContentTitle("oneq")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
            .build()
    }

    private var loginKeys = emptySet<String>()

    /** A heads-up notification for admin logins waiting for a confirmation; the answer is given in the app. */
    private fun askForLogin(requests: JSONArray?) {
        val keys = (0 until (requests?.length() ?: 0)).map { requests!!.getJSONObject(it).optString("key") }.toSet()
        if (keys == loginKeys) return
        val added = keys - loginKeys
        loginKeys = keys
        val nm = getSystemService(NotificationManager::class.java)
        if (keys.isEmpty()) {
            nm.cancel(LOGIN_NOTIFICATION_ID)
            return
        }
        if (added.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(LOGIN_CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(LOGIN_CHANNEL, "Admin login confirmation", NotificationManager.IMPORTANCE_HIGH))
        }
        val open = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, LOGIN_CHANNEL) else Notification.Builder(this)
        nm.notify(
            LOGIN_NOTIFICATION_ID,
            b.setSmallIcon(R.drawable.ic_stat_oneq)
                .setContentTitle("Confirm admin login")
                .setContentText("A login to the relay admin page waits for your answer.")
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
        )
    }

    private var lastText = ""
    private fun notify(text: String) {
        if (text == lastText) return
        lastText = text
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(text))
    }

    private fun startForegroundCompat(n: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION_ID, n)
        }
    }

    override fun onRevoke() {
        // another VPN took over, or the user switched this one off in the system settings
        lastError = "The VPN was revoked by the system."
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopping = true
        super.onDestroy()
    }
}
