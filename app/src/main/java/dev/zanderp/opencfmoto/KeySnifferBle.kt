// SPDX-License-Identifier: AGPL-3.0-or-later
// Part of RideScreen AA (fork of OpenCfMoto). Free software under the GNU AGPL v3 or later.
package dev.zanderp.opencfmoto

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.UUID

/**
 * Part of the Voge key sniffer ([KeySniffer]); started only by hand from the sniffer screen.
 *
 * During a ride nothing in the app keeps a BLE link to a Carbit dash ([CarbitBleNet] closes its
 * GATT once the Wi-Fi is set up, [EcBtpTimeLink] only opens bonded devices), so if the dash sends
 * its handlebar keys over BLE nobody hears them. This listener:
 *  1. scans and logs the dash's advertisements (only when their bytes change — some dashes put
 *     button state in the advert itself);
 *  2. connects to the dash ("BLE-VOGE-…", or another dash name), logs the full GATT table;
 *  3. reads every readable characteristic and turns on notify/indicate on every one that has it
 *     (the only writes it makes are those CCCD descriptors — never a characteristic write);
 *  4. logs every notification with service/characteristic UUID and hex;
 *  5. reconnects if the link drops.
 */
@SuppressLint("MissingPermission")
object KeySnifferBle {
    private val CCC: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    private const val RECONNECT_MS = 3_000L

    @Volatile var running = false
        private set
    @Volatile var state: String = "off"
        private set

    private val main = Handler(Looper.getMainLooper())
    private var ctx: Context? = null
    private var scanCb: ScanCallback? = null
    private var gatt: BluetoothGatt? = null
    private var target: BluetoothDevice? = null
    private val advSeen = HashMap<String, String>()
    private val ops = ArrayDeque<() -> Boolean>()

    private fun rec(msg: String) = KeySniffer.record("BLE", msg, count = false)

    /** Null when started; otherwise why it could not start. */
    fun start(context: Context): String? {
        if (running) return null
        val c = context.applicationContext
        if (Build.VERSION.SDK_INT >= 31) {
            val missing = listOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
                .filter { c.checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
            if (missing.isNotEmpty()) return "missing permission: ${missing.joinToString()}"
        }
        val adapter = c.getSystemService(BluetoothManager::class.java)?.adapter ?: return "no Bluetooth adapter"
        if (!adapter.isEnabled) return "Bluetooth is off"
        ctx = c
        running = true
        advSeen.clear()
        rec("listener START — looking for the dash (BLE-VOGE…, or another dash name)")
        startScan()
        return null
    }

    fun stop() {
        if (!running) return
        running = false
        main.removeCallbacksAndMessages(null)
        stopScan()
        gatt?.let { runCatching { it.disconnect() }; runCatching { it.close() } }
        gatt = null
        target = null
        ops.clear()
        state = "off"
        rec("listener STOP")
    }

    private fun isDashName(n: String): Boolean {
        val u = n.uppercase()
        return u.contains("VOGE") || DashClock.nameLooksLikeDash(n)
    }

    private fun startScan() {
        val c = ctx ?: return
        val scanner = c.getSystemService(BluetoothManager::class.java)?.adapter?.bluetoothLeScanner
        if (scanner == null) { rec("no LE scanner"); return }
        val cb = object : ScanCallback() {
            override fun onScanResult(type: Int, r: ScanResult) = onAdvert(r)
            override fun onBatchScanResults(results: MutableList<ScanResult>) { results.forEach(::onAdvert) }
            override fun onScanFailed(errorCode: Int) { rec("scan failed code=$errorCode"); state = "scan failed ($errorCode)" }
        }
        scanCb = cb
        state = "scanning"
        runCatching {
            scanner.startScan(null, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), cb)
        }.onFailure { rec("startScan: $it"); state = "scan error" }
    }

    private fun stopScan() {
        val cb = scanCb ?: return
        scanCb = null
        runCatching { ctx?.getSystemService(BluetoothManager::class.java)?.adapter?.bluetoothLeScanner?.stopScan(cb) }
    }

    private fun onAdvert(r: ScanResult) {
        if (!running) return
        val d = r.device
        val name = r.scanRecord?.deviceName ?: runCatching { d.name }.getOrNull() ?: ""
        if (!isDashName(name)) return
        val raw = r.scanRecord?.bytes?.let { b -> b.copyOf(b.indexOfLast { it.toInt() != 0 } + 1) }
        val key = KeySniffer.hex(raw)
        if (advSeen[d.address] != key) {
            advSeen[d.address] = key
            val uuids = r.scanRecord?.serviceUuids?.joinToString(",") { it.uuid.toString() }.orEmpty()
            val mfr = r.scanRecord?.manufacturerSpecificData?.let { m ->
                (0 until m.size()).joinToString(" ") { i -> "id=0x${m.keyAt(i).toString(16)}:${KeySniffer.hex(m.valueAt(i))}" }
            }.orEmpty()
            val svcData = r.scanRecord?.serviceData?.entries?.joinToString(" ") { "${it.key}:${KeySniffer.hex(it.value)}" }.orEmpty()
            KeySniffer.record("BLE-ADV", "'$name' ${d.address} rssi=${r.rssi} uuids=[$uuids] mfr=[$mfr] svcData=[$svcData] raw=$key")
        }
        if (target == null) {
            target = d
            stopScan()
            main.post { connect(d) }
        }
    }

    private fun connect(d: BluetoothDevice) {
        val c = ctx ?: return
        if (!running) return
        state = "connecting to ${d.address}"
        rec("GATT connect → ${runCatching { d.name }.getOrNull()} ${d.address}")
        gatt = runCatching { d.connectGatt(c, false, callback, BluetoothDevice.TRANSPORT_LE) }.getOrNull()
        if (gatt == null) { rec("connectGatt failed"); scheduleReconnect() }
    }

    private fun scheduleReconnect() {
        if (!running) return
        gatt?.let { runCatching { it.close() } }
        gatt = null
        ops.clear()
        state = "reconnecting"
        main.postDelayed({
            if (!running) return@postDelayed
            val t = target
            if (t != null) connect(t) else startScan()
        }, RECONNECT_MS)
    }

    private fun props(p: Int) = listOf(
        1 to "broadcast", 2 to "read", 4 to "writeNR", 8 to "write", 16 to "notify", 32 to "indicate", 64 to "signedWrite",
    ).filter { p and it.first != 0 }.joinToString("+") { it.second }

    private fun nextOp() {
        while (ops.isNotEmpty()) {
            val op = ops.removeFirst()
            if (op()) return          // started: wait for its callback
        }
        state = "listening (${gatt?.device?.address})"
        rec("all notifications requested — now listening. Press the handlebar keys.")
    }

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            main.post {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    rec("connected (status=$status) — MTU 247, then services")
                    state = "connected"
                    if (!g.requestMtu(247)) g.discoverServices()
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    rec("disconnected (status=$status)")
                    scheduleReconnect()
                }
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            main.post { rec("MTU $mtu (status=$status)"); g.discoverServices() }
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            main.post {
                rec("services discovered (status=$status): ${g.services.size}")
                ops.clear()
                for (s in g.services.orEmpty()) {
                    rec("  service ${s.uuid}")
                    for (ch in s.characteristics.orEmpty()) {
                        rec("    char ${ch.uuid} props=${props(ch.properties)} descriptors=${ch.descriptors.joinToString(",") { it.uuid.toString().substring(4, 8) }}")
                        if (ch.properties and BluetoothGattCharacteristic.PROPERTY_READ != 0) {
                            ops += { g.readCharacteristic(ch) }
                        }
                        val notify = ch.properties and BluetoothGattCharacteristic.PROPERTY_NOTIFY != 0
                        val indicate = ch.properties and BluetoothGattCharacteristic.PROPERTY_INDICATE != 0
                        if (notify || indicate) {
                            ops += {
                                val okLocal = g.setCharacteristicNotification(ch, true)
                                val d = ch.getDescriptor(CCC)
                                if (d == null) {
                                    rec("    ${ch.uuid}: no CCCD (local notify=$okLocal)"); false
                                } else {
                                    val v = if (notify) BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE else BluetoothGattDescriptor.ENABLE_INDICATION_VALUE
                                    if (Build.VERSION.SDK_INT >= 33) g.writeDescriptor(d, v) == BluetoothGatt.GATT_SUCCESS
                                    else @Suppress("DEPRECATION") run { d.value = v; g.writeDescriptor(d) }
                                }
                            }
                        }
                    }
                }
                nextOp()
            }
        }

        override fun onCharacteristicRead(g: BluetoothGatt, ch: BluetoothGattCharacteristic, value: ByteArray, status: Int) {
            KeySniffer.ble("READ", ch.service?.uuid, ch.uuid, value, " status=$status")
            main.post { nextOp() }
        }

        @Deprecated("pre-33")
        override fun onCharacteristicRead(g: BluetoothGatt, ch: BluetoothGattCharacteristic, status: Int) {
            if (Build.VERSION.SDK_INT >= 33) return
            @Suppress("DEPRECATION") KeySniffer.ble("READ", ch.service?.uuid, ch.uuid, ch.value, " status=$status")
            main.post { nextOp() }
        }

        override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, status: Int) {
            rec("notifications on ${d.characteristic.uuid} → status=$status")
            main.post { nextOp() }
        }

        override fun onCharacteristicChanged(g: BluetoothGatt, ch: BluetoothGattCharacteristic, value: ByteArray) {
            KeySniffer.ble("NOTIFY", ch.service?.uuid, ch.uuid, value, " (sniffer link)")
        }

        @Deprecated("pre-33")
        override fun onCharacteristicChanged(g: BluetoothGatt, ch: BluetoothGattCharacteristic) {
            if (Build.VERSION.SDK_INT >= 33) return
            @Suppress("DEPRECATION") KeySniffer.ble("NOTIFY", ch.service?.uuid, ch.uuid, ch.value, " (sniffer link)")
        }
    }
}
