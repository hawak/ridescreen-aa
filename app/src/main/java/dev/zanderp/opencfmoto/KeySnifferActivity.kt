// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of RideScreen AA (fork of OpenCfMoto). Free software under the GNU AGPL v3 or later.
package dev.zanderp.opencfmoto

import android.Manifest
import android.content.Intent
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.KeyEvent
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch

/**
 * Live view of the Voge key sniffer ([KeySniffer]): the last events as they arrive, a "last event"
 * banner to tell at a glance whether a key press produced anything, the optional BLE listener
 * ([KeySnifferBle]), and Share for the log file. Keeps the screen on while open.
 */
class KeySnifferActivity : AppCompatActivity() {

    private lateinit var logView: TextView
    private lateinit var scroll: ScrollView
    private lateinit var status: TextView
    private lateinit var lastEvent: TextView
    private lateinit var bleButton: MaterialButton
    private lateinit var onSwitch: MaterialSwitch
    private val main = Handler(Looper.getMainLooper())
    private val listener: (String) -> Unit = { line -> main.post { appendLine(line) } }
    private val tick = object : Runnable {
        override fun run() { renderStatus(); main.postDelayed(this, 500) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val dp = resources.displayMetrics.density
        val pad = (12 * dp).toInt()
        val primary = ContextCompat.getColor(this, R.color.text_primary)
        val secondary = ContextCompat.getColor(this, R.color.text_secondary)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad, pad, pad)
            setBackgroundColor(ContextCompat.getColor(this@KeySnifferActivity, R.color.surface))
        }
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val b = insets.getInsets(SafeInsets.BARS)
            v.setPadding(pad + b.left, pad + b.top, pad + b.right, pad + b.bottom)
            insets
        }

        root.addView(TextView(this).apply {
            setText(R.string.sniffer_title); textSize = 20f; setTextColor(primary); setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            setText(R.string.sniffer_intro); textSize = 13f; setTextColor(secondary); setPadding(0, (4 * dp).toInt(), 0, 0)
        })

        onSwitch = MaterialSwitch(this).apply {
            setText(R.string.sniffer_switch); setTextColor(primary)
            isChecked = KeySniffer.isEnabled(this@KeySnifferActivity)
            setOnCheckedChangeListener { _, c -> KeySniffer.setEnabled(this@KeySnifferActivity, c); renderStatus() }
        }
        root.addView(onSwitch)

        lastEvent = TextView(this).apply {
            textSize = 16f; setTypeface(typeface, Typeface.BOLD); setTextColor(primary)
            setPadding(pad, pad, pad, pad)
            setBackgroundResource(R.drawable.hint_pill)
        }
        root.addView(lastEvent, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = (6 * dp).toInt() })

        status = TextView(this).apply { textSize = 12f; setTextColor(secondary); setPadding(0, (6 * dp).toInt(), 0, 0) }
        root.addView(status)

        val row1 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        bleButton = button(R.string.sniffer_ble_start) { toggleBle() }
        row1.addView(bleButton, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        row1.addView(button(R.string.sniffer_mark) { KeySniffer.record("MARK", "----- marker -----", count = false) },
            LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = (6 * dp).toInt() })
        root.addView(row1)

        val row2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row2.addView(button(R.string.sniffer_share) { share() }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        row2.addView(button(R.string.sniffer_clear) { clearLog() },
            LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = (6 * dp).toInt() })
        root.addView(row2)

        logView = TextView(this).apply {
            typeface = Typeface.MONOSPACE; textSize = 10.5f; setTextColor(primary); setTextIsSelectable(true)
        }
        scroll = ScrollView(this).apply { addView(logView) }
        root.addView(scroll, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f).apply { topMargin = (6 * dp).toInt() })

        setContentView(root)
    }

    private fun button(text: Int, onClick: () -> Unit) = MaterialButton(this, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
        setText(text); isAllCaps = false; setOnClickListener { onClick() }
    }

    override fun onStart() {
        super.onStart()
        logView.text = KeySniffer.snapshot().joinToString("\n")
        scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
        KeySniffer.addListener(listener)
        main.post(tick)
    }

    override fun onStop() {
        super.onStop()
        KeySniffer.removeListener(listener)
        main.removeCallbacks(tick)
    }

    /** Any key that reaches this screen is logged too, then handled as usual. */
    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        KeySniffer.appKey(event)
        return super.dispatchKeyEvent(event)
    }

    private fun appendLine(line: String) {
        val atBottom = !scroll.canScrollVertically(1)
        val lineCount = logView.lineCount
        if (lineCount > 450) logView.text = KeySniffer.snapshot().joinToString("\n")
        else logView.append(if (logView.text.isEmpty()) line else "\n$line")
        if (atBottom) scroll.post { scroll.fullScroll(ScrollView.FOCUS_DOWN) }
    }

    private fun renderStatus() {
        val on = KeySniffer.on
        if (onSwitch.isChecked != KeySniffer.isEnabled(this)) onSwitch.isChecked = KeySniffer.isEnabled(this)
        val at = KeySniffer.lastEventAt
        lastEvent.text = when {
            !on -> getString(R.string.sniffer_off)
            at == 0L -> getString(R.string.sniffer_waiting)
            else -> getString(R.string.sniffer_last_event,
                ((System.currentTimeMillis() - at) / 1000.0).let { "%.1f".format(it) }, KeySniffer.lastEventSource, KeySniffer.eventCount)
        }
        bleButton.setText(if (KeySnifferBle.running) R.string.sniffer_ble_stop else R.string.sniffer_ble_start)
        val aa = AaVideoBridge.keySink != null
        val bridge = MediaButtonBridge.instance != null
        status.text = getString(R.string.sniffer_status, KeySnifferBle.state,
            if (bridge) "✓" else "✗", if (aa) "✓" else "✗")
    }

    private fun toggleBle() {
        if (KeySnifferBle.running) { KeySnifferBle.stop(); renderStatus(); return }
        if (!KeySniffer.on) { Toast.makeText(this, R.string.sniffer_turn_on_first, Toast.LENGTH_SHORT).show(); return }
        if (Build.VERSION.SDK_INT >= 31) {
            val need = arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
                .filter { checkSelfPermission(it) != android.content.pm.PackageManager.PERMISSION_GRANTED }
            if (need.isNotEmpty()) { requestPermissions(need.toTypedArray(), REQ_BT); return }
        }
        val err = KeySnifferBle.start(this)
        if (err != null) Toast.makeText(this, err, Toast.LENGTH_LONG).show()
        renderStatus()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_BT && grantResults.isNotEmpty() && grantResults.all { it == android.content.pm.PackageManager.PERMISSION_GRANTED }) toggleBle()
    }

    private fun share() {
        KeySniffer.afterPendingWrites {
            val f = KeySniffer.logFile(this)
            if (!f.exists() || f.length() == 0L) {
                Toast.makeText(this, R.string.sniffer_nothing_to_share, Toast.LENGTH_SHORT).show(); return@afterPendingWrites
            }
            runCatching {
                val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", f)
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_SUBJECT, "RideScreen AA — Voge key sniffer log")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                startActivity(Intent.createChooser(send, getString(R.string.sniffer_share)))
            }.onFailure { Toast.makeText(this, "Share failed: $it", Toast.LENGTH_LONG).show() }
        }
    }

    private fun clearLog() {
        KeySniffer.clearScreen()
        KeySniffer.deleteFile(this)
        logView.text = ""
        KeySniffer.record("INFO", "log cleared", count = false)
    }

    companion object { private const val REQ_BT = 72 }
}
