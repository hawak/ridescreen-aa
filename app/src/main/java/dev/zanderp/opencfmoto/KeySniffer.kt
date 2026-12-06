// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of RideScreen AA (fork of OpenCfMoto). Free software under the GNU AGPL v3 or later.
package dev.zanderp.opencfmoto

import android.content.Context
import android.database.ContentObserver
import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import android.view.KeyEvent
import java.io.File
import java.io.FileWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors

/**
 * "Voge key sniffer" — diagnostic only. Records, with a timestamp, everything that reaches the app
 * on every path a dash could use for its handlebar keys, including what the normal handlers drop:
 *  - KEY      media KeyEvents delivered to our MediaSession (AVRCP over classic Bluetooth)
 *  - MEDIA-CB MediaSession transport callbacks (play/pause/next… without a raw key)
 *  - VOL      STREAM_MUSIC volume changes (AVRCP absolute volume = the ▲/▼ of many dashes)
 *  - PXC-CTRL Carbit/EasyConn control frames on Wi-Fi :10922 (cmd + payload hex)
 *  - PXC-MEDIA Carbit media-plane requests on Wi-Fi (cmdType + body hex)
 *  - YUNMO    frames from Yunmo SoftAP dashes (:8200)
 *  - BLE-*    advertisements, GATT tables, reads and notifications ([KeySnifferBle] and the
 *             existing BLE links: CarbitBleNet, EcBtpTimeLink, BleWakeUp)
 *  - APP-KEY  any KeyEvent that reaches the sniffer screen while it is in front
 *
 * It never changes what the app does with a message: callers record and then carry on as before.
 * Periodic noise (video frame pulls, heartbeats, video acks) is counted and summarised every 5 s
 * instead of one line each, so a key press can't drown in 30 lines a second.
 */
object KeySniffer {
    private const val PREFS = "key_sniffer"
    private const val KEY_ON = "on"
    private const val TAG = "VogeSniffer"
    private const val MAX_LINES = 400
    private const val MAX_FILE_BYTES = 4L * 1024 * 1024
    private const val NOISE_SUMMARY_MS = 5_000L
    const val FILE_NAME = "voge_keys.log"

    /** Read by the hooks on hot paths: keep it a plain volatile flag. */
    @Volatile var on: Boolean = false
        private set

    private var appCtx: Context? = null
    private val ts = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
    private val lines = ArrayDeque<String>()
    private val listeners = CopyOnWriteArrayList<(String) -> Unit>()
    private val io = Executors.newSingleThreadExecutor { r -> Thread(r, "key-sniffer-io").apply { isDaemon = true } }
    private val noise = LinkedHashMap<String, Int>()
    private var lastNoiseFlush = 0L
    private val main = Handler(Looper.getMainLooper())
    private var volumeObserver: ContentObserver? = null
    private var volumeReceiver: android.content.BroadcastReceiver? = null
    private var lastVolume = -1

    /** Number of events recorded since the sniffer was switched on (noise excluded). */
    @Volatile var eventCount = 0L
        private set
    @Volatile var lastEventAt = 0L
        private set
    @Volatile var lastEventSource = ""
        private set

    fun init(ctx: Context) {
        appCtx = ctx.applicationContext
        if (prefs(ctx).getBoolean(KEY_ON, false)) enable(ctx, announce = "app start")
    }

    fun setEnabled(ctx: Context, enabled: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_ON, enabled).apply()
        if (enabled) enable(ctx, announce = "switched on") else disable(ctx)
    }

    fun isEnabled(ctx: Context): Boolean = prefs(ctx).getBoolean(KEY_ON, false)

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun enable(ctx: Context, announce: String) {
        appCtx = ctx.applicationContext
        if (on) return
        on = true
        eventCount = 0
        record("INFO", "sniffer ON ($announce) — app ${BuildConfig.VERSION_NAME} git=${BuildConfig.GIT_HASH} " +
            "phone=${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} android=${android.os.Build.VERSION.RELEASE}", count = false)
        main.post { startVolumeObserver() }
        LogBus.log("[SNIFF] Voge key sniffer ON — log: ${logFile(ctx).absolutePath}")
    }

    private fun disable(ctx: Context) {
        if (!on) return
        KeySnifferBle.stop()
        flushNoise(force = true)
        record("INFO", "sniffer OFF", count = false)
        on = false
        main.post { stopVolumeObserver(ctx) }
        LogBus.log("[SNIFF] Voge key sniffer OFF")
    }

    // ── recording ────────────────────────────────────────────────────────────────────────────────

    fun record(source: String, msg: String, count: Boolean = true) {
        if (!on) return
        val line: String
        synchronized(this) {
            line = "${ts.format(Date())} [$source] $msg"
            lines.addLast(line)
            while (lines.size > MAX_LINES) lines.removeFirst()
            if (count) { eventCount++; lastEventAt = System.currentTimeMillis(); lastEventSource = source }
        }
        Log.i(TAG, line)
        append(line)
        for (l in listeners) runCatching { l(line) }
        flushNoise(force = false)
    }

    /** Counts a periodic message (heartbeat, frame pull…) instead of logging it. */
    fun noise(key: String) {
        if (!on) return
        synchronized(this) { noise[key] = (noise[key] ?: 0) + 1 }
        flushNoise(force = false)
    }

    private fun flushNoise(force: Boolean) {
        val summary: String
        synchronized(this) {
            val now = System.currentTimeMillis()
            if (lastNoiseFlush == 0L) lastNoiseFlush = now
            if (!force && now - lastNoiseFlush < NOISE_SUMMARY_MS) return
            lastNoiseFlush = now
            if (noise.isEmpty()) return
            summary = noise.entries.joinToString(", ") { "${it.key}×${it.value}" }
            noise.clear()
        }
        record("NOISE", "last ${NOISE_SUMMARY_MS / 1000}s: $summary", count = false)
    }

    fun snapshot(): List<String> = synchronized(this) { lines.toList() }

    fun clearScreen() = synchronized(this) { lines.clear() }

    fun addListener(l: (String) -> Unit) { listeners += l }
    fun removeListener(l: (String) -> Unit) { listeners -= l }

    // ── typed helpers used by the hooks ──────────────────────────────────────────────────────────

    fun hex(b: ByteArray?, max: Int = 512): String {
        if (b == null) return "null"
        if (b.isEmpty()) return "(empty)"
        val n = minOf(max, b.size)
        val sb = StringBuilder(n * 3)
        for (i in 0 until n) { if (i > 0) sb.append(' '); sb.append("%02x".format(b[i].toInt() and 0xFF)) }
        if (b.size > n) sb.append(" …(+${b.size - n}B)")
        return sb.toString()
    }

    /** Printable text of a payload, if it is text (JSON etc.); empty otherwise. */
    private fun text(b: ByteArray): String {
        if (b.isEmpty()) return ""
        val s = String(b, Charsets.UTF_8)
        return if (s.all { it == '\n' || it == '\r' || it == '\t' || !it.isISOControl() } && !s.contains('�'))
            " text=\"${s.take(300)}\"" else ""
    }

    fun mediaKey(ke: KeyEvent) {
        if (!on) return
        val action = when (ke.action) { KeyEvent.ACTION_DOWN -> "DOWN"; KeyEvent.ACTION_UP -> "UP"; else -> "action=${ke.action}" }
        record("KEY", "${KeyEvent.keyCodeToString(ke.keyCode)} code=${ke.keyCode} $action repeat=${ke.repeatCount} " +
            "scan=${ke.scanCode} device=${ke.deviceId} source=0x${ke.source.toString(16)}")
    }

    fun appKey(ke: KeyEvent) {
        if (!on) return
        val action = when (ke.action) { KeyEvent.ACTION_DOWN -> "DOWN"; KeyEvent.ACTION_UP -> "UP"; else -> "action=${ke.action}" }
        val dev = runCatching { ke.device?.name }.getOrNull() ?: "?"
        record("APP-KEY", "${KeyEvent.keyCodeToString(ke.keyCode)} code=${ke.keyCode} $action repeat=${ke.repeatCount} " +
            "scan=${ke.scanCode} device='$dev'")
    }

    /** Exact bytes of the last 0x10350 seen by [pxcCtrl]; DashButtons only gets them as a String. */
    @Volatile private var lastBtnRaw: ByteArray? = null

    fun pxcCtrl(tag: String, frame: PxcFrame) {
        if (!on) return
        if (frame.cmd == PxcFrame.CMD_HEARTBEAT || frame.cmd == PxcFrame.CMD_HEARTBEAT_ACK) { noise("pxc-heartbeat"); return }
        if (frame.cmd == DashButtons.CMD_SEND_BTN_EVENT) lastBtnRaw = frame.payload
        record("PXC-CTRL", "$tag cmd=${frame.cmdHex()} (${PxcFrame.nameOf(frame.cmd)}) len=${frame.payload.size} " +
            "hex=${hex(frame.payload)}${text(frame.payload)}")
    }

    fun pxcMedia(tag: String, cmdType: Int, token: Int, body: ByteArray) {
        if (!on) return
        when (cmdType) {
            114 -> { noise("media-frame-pull(114)"); return }
            64 -> { noise("media-heartbeat(64)"); return }
        }
        val name = when (cmdType) {
            16 -> "REQ_RV_CONFIG_CAPTURE"; 32 -> "TOUCH"; 48 -> "REQ_GET_VERSION"; 96 -> "REQ_CONFIGCAPTUREREXTEND"
            112 -> "REQ_RV_DATA_START"; 128 -> "REQ_START_H264"; else -> "?"
        }
        record("PXC-MEDIA", "$tag cmdType=$cmdType (0x${cmdType.toString(16)} $name) token=$token len=${body.size} " +
            "hex=${hex(body)}${text(body)}")
    }

    /**
     * Called first thing in DashButtons.onFrame, before the JSON parse: the raw 0x10350 body in hex,
     * plus whether the Wi-Fi buttons setting and the AA button mode are on at that moment.
     */
    fun dashButtonFrame(body: String, wifiButtonsOn: Boolean, controlAa: Boolean) {
        if (!on) return
        val fromBody = body.toByteArray(Charsets.UTF_8)
        val exact = lastBtnRaw?.takeIf { String(it, Charsets.UTF_8) == body }
        lastBtnRaw = null
        val bytes = exact ?: fromBody
        record("BTN-0x10350", "len=${bytes.size} hex=${hex(bytes)}${text(bytes)} " +
            "(${if (exact != null) "exact frame bytes" else "re-encoded from text"}) " +
            "wifiButtons=${if (wifiButtonsOn) "ON" else "off"} controlAa=${if (controlAa) "ON" else "off"}")
    }

    fun yunmo(cmd: Int, payload: ByteArray) {
        if (!on) return
        val mode = if (payload.isNotEmpty()) payload[0].toInt() and 0xFF else -1
        if (cmd == YunmoFrame.CMD_DISPLAY && mode == 0 && payload.size >= 5) { noise("yunmo-video-ack"); return }
        record("YUNMO", "cmd=0x${cmd.toString(16)} ($cmd) len=${payload.size} hex=${hex(payload)}${text(payload)}")
    }

    fun ble(source: String, service: java.util.UUID?, characteristic: java.util.UUID?, value: ByteArray?, extra: String = "") {
        if (!on) return
        record("BLE-$source", "svc=${service ?: "?"} char=${characteristic ?: "?"} len=${value?.size ?: 0} " +
            "hex=${hex(value)}${value?.let { text(it) } ?: ""}$extra")
    }

    // ── volume (AVRCP absolute volume shows up as STREAM_MUSIC changes) ──────────────────────────

    private fun startVolumeObserver() {
        val ctx = appCtx ?: return
        if (volumeObserver != null) return
        val audio = ctx.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        lastVolume = runCatching { audio.getStreamVolume(AudioManager.STREAM_MUSIC) }.getOrDefault(-1)
        // Two sources, one line per change: the settings observer (what MediaButtonBridge uses, but
        // Android persists volume to Settings late) and the system's immediate VOLUME_CHANGED broadcast.
        fun check(via: String) {
            val now = runCatching { audio.getStreamVolume(AudioManager.STREAM_MUSIC) }.getOrDefault(-1)
            if (now == lastVolume) return
            record("VOL", "STREAM_MUSIC $lastVolume → $now (${if (now > lastVolume) "UP" else "DOWN"}; via $via; " +
                "includes the app's own re-pin when buttons control AA)")
            lastVolume = now
        }
        val rx = object : android.content.BroadcastReceiver() {
            override fun onReceive(c: Context, i: android.content.Intent) {
                if (i.getIntExtra("android.media.EXTRA_VOLUME_STREAM_TYPE", -1) == AudioManager.STREAM_MUSIC) check("broadcast")
            }
        }
        runCatching {
            androidx.core.content.ContextCompat.registerReceiver(ctx, rx,
                android.content.IntentFilter("android.media.VOLUME_CHANGED_ACTION"),
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED)
            volumeReceiver = rx
        }.onFailure { record("INFO", "volume broadcast receiver failed: $it", count = false) }
        val obs = object : ContentObserver(main) {
            override fun onChange(selfChange: Boolean) = check("settings")
        }
        runCatching {
            ctx.contentResolver.registerContentObserver(Settings.System.CONTENT_URI, true, obs)
            volumeObserver = obs
        }.onFailure { record("INFO", "volume observer failed: $it", count = false) }
    }

    private fun stopVolumeObserver(ctx: Context) {
        volumeObserver?.let { runCatching { ctx.applicationContext.contentResolver.unregisterContentObserver(it) } }
        volumeObserver = null
        volumeReceiver?.let { runCatching { ctx.applicationContext.unregisterReceiver(it) } }
        volumeReceiver = null
    }

    // ── file ─────────────────────────────────────────────────────────────────────────────────────

    fun logFile(ctx: Context): File = File(File(ctx.applicationContext.filesDir, "key_sniffer"), FILE_NAME)

    private fun append(line: String) {
        val ctx = appCtx ?: return
        io.execute {
            runCatching {
                val f = logFile(ctx)
                f.parentFile?.mkdirs()
                if (f.length() > MAX_FILE_BYTES) {
                    val old = File(f.parentFile, "voge_keys.1.log")
                    old.delete(); f.renameTo(old)
                }
                FileWriter(f, true).use { it.append(line).append('\n') }
            }
        }
    }

    /** Runs [then] on the main thread once every pending line is on disk. */
    fun afterPendingWrites(then: () -> Unit) {
        io.execute { main.post(then) }
    }

    fun deleteFile(ctx: Context) {
        io.execute {
            runCatching { logFile(ctx).delete() }
            runCatching { File(logFile(ctx).parentFile, "voge_keys.1.log").delete() }
        }
    }
}
