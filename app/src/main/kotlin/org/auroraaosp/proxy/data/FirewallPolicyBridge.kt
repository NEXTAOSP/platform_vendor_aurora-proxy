// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.data

import android.content.Context
import android.content.Intent
import android.net.NetworkPolicyManager
import android.provider.Settings
import android.util.Log
import org.auroraaosp.proxy.model.AppFirewallState
import org.auroraaosp.proxy.model.FirewallGlobalState
import org.auroraaosp.proxy.model.TrackerShieldStatus

/**
 * Integrates VoltageOS / CalyxOS system firewall policies (NetworkPolicyManager per-UID
 * transport toggles, default new-app restriction, global cleartext restriction) and
 * VoltageOS Tracker Shield DNS status directly into AuroraProxy.
 *
 * Uses standard AOSP hidden NetworkPolicyManager methods with exact VoltageOS policy bits
 * and safe runtime capability detection so builds stay portable across Android 17 trees.
 */
class FirewallPolicyBridge(private val context: Context) {

    companion object {
        private const val TAG = "AuroraFirewall"

        // VoltageOS / CalyxOS NetworkPolicyManager bitmasks (frameworks/base).
        const val POLICY_REJECT_BACKGROUND = 0x1
        const val POLICY_REJECT_WIFI = 0x8000
        const val POLICY_REJECT_CELLULAR = 0x10000
        const val POLICY_REJECT_VPN = 0x20000
        const val POLICY_REJECT_ALL = 0x40000

        private const val ALL_FIREWALL_BITS =
            POLICY_REJECT_BACKGROUND or
                POLICY_REJECT_WIFI or
                POLICY_REJECT_CELLULAR or
                POLICY_REJECT_VPN or
                POLICY_REJECT_ALL

        // VoltageOS Settings keys (verified in NEXTAOSP/frameworks_base_new).
        const val KEY_DEFAULT_RESTRICT_NEW_APPS = "default_restrict_network_data"
        const val KEY_CLEARTEXT_NETWORK_POLICY = "cleartext_network_policy"

        // StrictMode.NETWORK_POLICY_* values for cleartext_network_policy.
        const val CLEARTEXT_OFF = -1
        const val CLEARTEXT_LOG = 1
        const val CLEARTEXT_REJECT = 2

        private val transportFirewallSupported: Boolean by lazy {
            runCatching {
                val fields = NetworkPolicyManager::class.java.declaredFields
                fields.any { it.name == "POLICY_REJECT_ALL" } &&
                    fields.any { it.name == "POLICY_REJECT_WIFI" }
            }.getOrDefault(false)
        }
    }

    private val npm: NetworkPolicyManager? by lazy {
        runCatching { NetworkPolicyManager.from(context) }.getOrNull()
    }

    fun isTransportFirewallSupported(): Boolean = npm != null && transportFirewallSupported

    /**
     * Reads firewall state for all restricted UIDs in O(5) Binder calls.
     * Any UID absent from the returned map has default unrestricted access.
     */
    fun loadRestrictedUidPolicies(): Map<Int, AppFirewallState> {
        val manager = npm ?: return emptyMap()
        return runCatching {
            val allBlocked = if (transportFirewallSupported) {
                manager.getUidsWithPolicy(POLICY_REJECT_ALL).toSet()
            } else emptySet()
            val wifiBlocked = if (transportFirewallSupported) {
                manager.getUidsWithPolicy(POLICY_REJECT_WIFI).toSet()
            } else emptySet()
            val cellBlocked = if (transportFirewallSupported) {
                manager.getUidsWithPolicy(POLICY_REJECT_CELLULAR).toSet()
            } else emptySet()
            val vpnBlocked = if (transportFirewallSupported) {
                manager.getUidsWithPolicy(POLICY_REJECT_VPN).toSet()
            } else emptySet()
            val bgBlocked = manager.getUidsWithPolicy(POLICY_REJECT_BACKGROUND).toSet()

            val allUids = buildSet {
                addAll(allBlocked)
                addAll(wifiBlocked)
                addAll(cellBlocked)
                addAll(vpnBlocked)
                addAll(bgBlocked)
            }
            buildMap(allUids.size) {
                for (uid in allUids) {
                    put(
                        uid,
                        AppFirewallState(
                            blockAll = uid in allBlocked,
                            blockWifi = uid in wifiBlocked,
                            blockCellular = uid in cellBlocked,
                            blockVpn = uid in vpnBlocked,
                            blockBackground = uid in bgBlocked,
                        ),
                    )
                }
            }
        }.getOrElse { e ->
            Log.w(TAG, "loadRestrictedUidPolicies failed: ${e.message}")
            emptyMap()
        }
    }

    fun readUidPolicy(uid: Int): AppFirewallState {
        val manager = npm ?: return AppFirewallState()
        return runCatching {
            val mask = manager.getUidPolicy(uid)
            AppFirewallState(
                blockAll = transportFirewallSupported && (mask and POLICY_REJECT_ALL) != 0,
                blockWifi = transportFirewallSupported && (mask and POLICY_REJECT_WIFI) != 0,
                blockCellular = transportFirewallSupported && (mask and POLICY_REJECT_CELLULAR) != 0,
                blockVpn = transportFirewallSupported && (mask and POLICY_REJECT_VPN) != 0,
                blockBackground = (mask and POLICY_REJECT_BACKGROUND) != 0,
            )
        }.getOrDefault(AppFirewallState())
    }

    /**
     * Updates only the VoltageOS firewall bits on [uid], preserving all unrelated AOSP policy flags.
     */
    fun updateUidPolicy(uid: Int, state: AppFirewallState): Result<AppFirewallState> = runCatching {
        val manager = npm ?: error("系统网络策略服务不可用")
        val existing = manager.getUidPolicy(uid)
        val preserved = existing and ALL_FIREWALL_BITS.inv()
        var nextBits = 0
        if (state.blockBackground) nextBits = nextBits or POLICY_REJECT_BACKGROUND
        if (transportFirewallSupported) {
            if (state.blockAll) nextBits = nextBits or POLICY_REJECT_ALL
            if (state.blockWifi) nextBits = nextBits or POLICY_REJECT_WIFI
            if (state.blockCellular) nextBits = nextBits or POLICY_REJECT_CELLULAR
            if (state.blockVpn) nextBits = nextBits or POLICY_REJECT_VPN
        }
        manager.setUidPolicy(uid, preserved or nextBits)
        readUidPolicy(uid)
    }

    /**
     * Returns all application UIDs currently blocked on all networks via VoltageOS Firewall.
     * Passed to aurora_proxy_daemon so blocked apps can never bypass the firewall via TPROXY or Fake-IP.
     */
    fun getFullyBlockedAppUids(exemptUids: Set<Int> = emptySet()): List<Int> {
        val manager = npm ?: return emptyList()
        if (!transportFirewallSupported) return emptyList()
        return runCatching {
            manager.getUidsWithPolicy(POLICY_REJECT_ALL)
                .filter { uid ->
                    val appId = uid % 100_000
                    uid >= 0 && appId in 10_000..19_999 && uid !in exemptUids
                }
                .distinct()
                .sorted()
        }.getOrDefault(emptyList())
    }

    fun readGlobalState(): FirewallGlobalState {
        val cr = context.contentResolver
        val restrictNew = runCatching {
            Settings.Secure.getInt(cr, KEY_DEFAULT_RESTRICT_NEW_APPS, 0) == 1
        }.getOrDefault(false)
        val cleartext = runCatching {
            Settings.Global.getInt(cr, KEY_CLEARTEXT_NETWORK_POLICY, CLEARTEXT_OFF)
        }.getOrDefault(CLEARTEXT_OFF)
        val normalizedCleartext = when (cleartext) {
            CLEARTEXT_LOG, CLEARTEXT_REJECT -> cleartext
            else -> CLEARTEXT_OFF
        }
        return FirewallGlobalState(
            supported = isTransportFirewallSupported(),
            restrictNewApps = restrictNew,
            cleartextPolicy = normalizedCleartext,
            trackerShield = readTrackerShieldStatus(),
        )
    }

    fun setRestrictNewApps(enabled: Boolean): Result<Unit> = runCatching {
        val ok = Settings.Secure.putInt(
            context.contentResolver,
            KEY_DEFAULT_RESTRICT_NEW_APPS,
            if (enabled) 1 else 0,
        )
        if (!ok) error("无法写入新装应用联网策略")
    }

    fun setCleartextPolicy(policy: Int): Result<Unit> = runCatching {
        val normalized = when (policy) {
            CLEARTEXT_LOG, CLEARTEXT_REJECT -> policy
            else -> CLEARTEXT_OFF
        }
        val ok = Settings.Global.putInt(
            context.contentResolver,
            KEY_CLEARTEXT_NETWORK_POLICY,
            normalized,
        )
        if (!ok) error("无法写入全局明文流量策略")
    }

    /**
     * Reads VoltageOS Tracker Shield status reflectively (zero hard build dependency on VoltageOS-only API).
     */
    fun readTrackerShieldStatus(): TrackerShieldStatus = runCatching {
        val cls = Class.forName("android.app.trackershield.TrackerShieldManager")
        val instance = cls.getMethod("getInstance").invoke(null) ?: return TrackerShieldStatus()
        val effective = cls.getMethod("getEffectiveState").invoke(instance)
        val totals = cls.getMethod("getTotals", Int::class.javaPrimitiveType).invoke(instance, 7)

        val mode = effective?.javaClass?.getField("mode")?.getInt(effective) ?: 0
        val tableLoaded = effective?.javaClass?.getField("tableLoaded")?.getBoolean(effective) ?: false
        val tableEntries = effective?.javaClass?.getField("tableEntries")?.getInt(effective) ?: 0
        val blocked7d = totals?.javaClass?.getField("blocked")?.getInt(totals) ?: 0
        val observed7d = totals?.javaClass?.getField("observed")?.getInt(totals) ?: 0
        TrackerShieldStatus(
            available = true,
            mode = mode.coerceIn(0, 2),
            tableLoaded = tableLoaded,
            tableEntries = tableEntries,
            blocked7d = blocked7d,
            observed7d = observed7d,
        )
    }.getOrDefault(TrackerShieldStatus())

    fun setTrackerShieldMode(mode: Int): Result<Unit> = runCatching {
        val clamped = mode.coerceIn(0, 2)
        val cls = Class.forName("android.app.trackershield.TrackerShieldManager")
        val instance = cls.getMethod("getInstance").invoke(null)
            ?: error("Tracker Shield 服务不可用")
        cls.getMethod("setMode", Int::class.javaPrimitiveType).invoke(instance, clamped)
    }

    fun buildTrackerShieldDashboardIntent(): Intent {
        val direct = Intent().setClassName(
            "com.android.settings",
            "com.android.settings.Settings\$PrivacyDashboardActivity",
        )
        val pm = context.packageManager
        return if (direct.resolveActivity(pm) != null) {
            direct
        } else {
            Intent(Settings.ACTION_PRIVACY_SETTINGS)
        }.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
}
