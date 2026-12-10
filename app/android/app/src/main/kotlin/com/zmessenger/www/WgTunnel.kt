package com.zmessenger.www

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.BufferedReader
import java.io.StringReader
import java.util.concurrent.Executors

/**
 * WireGuard exit prototype, the Android half (debug builds; the Dart side
 * gates it, see core/wireguard/wg_flag.dart).
 *
 * Uses the official userspace backend (com.wireguard.android:tunnel,
 * GoBackend + its VpnService). The config Dart sends carries
 * `IncludedApplications = com.zmessenger.www`, which GoBackend turns into
 * `VpnService.Builder.addAllowedApplication`: the tunnel carries Z's own
 * traffic only, never the rest of the device.
 *
 * The config text holds the device's WG private key. It is parsed and
 * handed to the backend; it is never logged, stored or echoed back.
 *
 * Channel `z/wg`:
 *   supported()          -> Boolean
 *   prepare()            -> Boolean  (shows the system VPN consent if needed)
 *   up({config})         -> null     errors: "bad_config" | "not_authorized" | "failed"
 *   down()               -> null
 *   lastHandshake()      -> Long     (epoch ms, 0 if none)
 */
class WgTunnel(private val activity: Activity) {
    companion object {
        const val CHANNEL = "z/wg"
        const val CONSENT_REQUEST = 0x5A57 // "ZW"
        private const val TUNNEL_NAME = "zexit"
    }

    private val backend by lazy { GoBackend(activity.applicationContext) }
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    private var pendingConsent: MethodChannel.Result? = null

    private val tunnel = object : Tunnel {
        override fun getName() = TUNNEL_NAME
        override fun onStateChange(newState: Tunnel.State) {}
    }

    fun handle(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "supported" -> result.success(true)
            "prepare" -> prepare(result)
            "up" -> {
                val text = call.argument<String>("config")
                if (text == null) {
                    result.error("bad_config", "missing", null)
                } else {
                    up(text, result)
                }
            }
            "down" -> background(result) {
                backend.setState(tunnel, Tunnel.State.DOWN, null)
                null
            }
            "lastHandshake" -> background(result) { lastHandshake() }
            else -> result.notImplemented()
        }
    }

    private fun prepare(result: MethodChannel.Result) {
        val intent = VpnService.prepare(activity)
        if (intent == null) {
            result.success(true)
            return
        }
        // One consent dialog at a time; a second caller is told "no".
        pendingConsent?.success(false)
        pendingConsent = result
        try {
            activity.startActivityForResult(intent, CONSENT_REQUEST)
        } catch (e: Exception) {
            pendingConsent = null
            result.success(false)
        }
    }

    /** MainActivity forwards its onActivityResult here. */
    fun onActivityResult(requestCode: Int, resultCode: Int): Boolean {
        if (requestCode != CONSENT_REQUEST) return false
        val r = pendingConsent ?: return true
        pendingConsent = null
        r.success(resultCode == Activity.RESULT_OK)
        return true
    }

    private fun up(text: String, result: MethodChannel.Result) {
        val config = try {
            Config.parse(BufferedReader(StringReader(text)))
        } catch (e: Exception) {
            // No message: the parse error could quote the key line.
            result.error("bad_config", null, null)
            return
        }
        worker.execute {
            try {
                backend.setState(tunnel, Tunnel.State.UP, config)
                main.post { result.success(null) }
            } catch (e: Exception) {
                val code = if (e is com.wireguard.android.backend.BackendException &&
                    e.reason == com.wireguard.android.backend.BackendException.Reason.VPN_NOT_AUTHORIZED
                ) "not_authorized" else "failed"
                main.post { result.error(code, null, null) }
            }
        }
    }

    private fun lastHandshake(): Long {
        if (backend.getState(tunnel) != Tunnel.State.UP) return 0L
        val stats = backend.getStatistics(tunnel)
        var latest = 0L
        for (peer in stats.peers()) {
            val ms = stats.peer(peer)?.latestHandshakeEpochMillis() ?: 0L
            if (ms > latest) latest = ms
        }
        return latest
    }

    private fun background(result: MethodChannel.Result, op: () -> Any?) {
        worker.execute {
            try {
                val v = op()
                main.post { result.success(v) }
            } catch (e: Exception) {
                main.post { result.error("failed", null, null) }
            }
        }
    }

    /** Brings the tunnel down when the activity's engine goes away. */
    fun close() {
        worker.execute {
            try {
                backend.setState(tunnel, Tunnel.State.DOWN, null)
            } catch (e: Exception) {
            }
        }
        worker.shutdown()
    }
}
