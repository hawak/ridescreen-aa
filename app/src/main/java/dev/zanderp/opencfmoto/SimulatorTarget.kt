package dev.zanderp.opencfmoto

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Debug builds only: link to a PC running `scripts/fake_voge_dash.py` instead of a real dash.
 *
 * When an IP is set, Connect skips the bike QR / BLE / Wi‑Fi join entirely: the phone stays on the
 * normal Wi‑Fi it shares with the PC, opens its usual 10920‑10922 servers on its Wi‑Fi address and
 * sends MDNS_RESPOND to <ip>:10930. The simulator answers and dials back exactly like the dash.
 * Release builds always see "off" ([ip] returns null), whatever is stored.
 */
object SimulatorTarget {
    private const val PREFS = "debug_simulator"
    private const val KEY_IP = "ip"

    /** The simulator's IPv4 text, or null when off (always null in release builds). */
    fun ip(ctx: Context): String? {
        if (!BuildConfig.DEBUG) return null
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_IP, null)?.trim()?.takeIf { it.isNotEmpty() }
    }

    fun set(ctx: Context, ip: String?) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_IP, ip?.trim()?.takeIf { it.isNotEmpty() })
            .apply()
    }

    /** True for a dotted IPv4 literal (no DNS lookups on the main thread). */
    fun isValidIp(text: String): Boolean {
        val parts = text.trim().split('.')
        return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true && p.isNotEmpty() }
    }

    /** The simulator address when on and valid. */
    fun target(ctx: Context): Inet4Address? {
        val s = ip(ctx) ?: return null
        if (!isValidIp(s)) return null
        return try { InetAddress.getByName(s) as? Inet4Address } catch (_: Exception) { null }
    }

    /** True when [addr] is the simulator (the prober then skips NSD / scans and only uses :10930). */
    fun isTarget(ctx: Context, addr: Inet4Address?): Boolean =
        addr != null && target(ctx)?.let { it == addr } == true

    /**
     * A stand-in Voge QR for Connect, so the simulator works without a scanned bike and never
     * touches the saved one. Profile selection is refined by the simulator's CLIENT_INFO anyway.
     */
    fun fakeQr(ctx: Context): QrData? {
        if (target(ctx) == null) return null
        return QrData(
            ssid = "SIM-VOGE", pwd = "", auth = null, mac = null, name = "Voge simulator",
            action = 1, modelId = null, sn = null, channel = "37504",
        )
    }

    /** The phone's IPv4 on its ordinary Wi‑Fi (the network shared with the PC). */
    fun phoneWifiIp(ctx: Context): Inet4Address? {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        try {
            for (n in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
                cm.getLinkProperties(n)?.linkAddresses
                    ?.map { it.address }
                    ?.filterIsInstance<Inet4Address>()
                    ?.firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                    ?.let { return it }
            }
        } catch (_: Exception) {}
        // Fallback: wlan* interface.
        try {
            for (nic in NetworkInterface.getNetworkInterfaces()) {
                if (!nic.isUp || nic.isLoopback || !nic.name.startsWith("wlan")) continue
                for (a in nic.inetAddresses) if (a is Inet4Address && !a.isLoopbackAddress) return a
            }
        } catch (_: Exception) {}
        return null
    }
}
