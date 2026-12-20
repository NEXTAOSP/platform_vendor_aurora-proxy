// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.model

import org.json.JSONArray
import org.json.JSONObject

data class KernelCaps(
    val reservationInstalled: Boolean = false,
    val hasTProxy: Boolean = false,
    val hasSocketMatch: Boolean = false,
    val hasOwnerMatch: Boolean = false,
    val hasIPv6Tables: Boolean = false,
    val stealthModeReady: Boolean = false,
    val diagnostic: String = "",
) {
    companion object {
        fun fromJson(o: JSONObject?): KernelCaps {
            if (o == null) return KernelCaps()
            return KernelCaps(
                reservationInstalled = o.optBoolean("reservation_installed", false),
                hasTProxy = o.optBoolean("has_tproxy", false),
                hasSocketMatch = o.optBoolean("has_socket_match", false),
                hasOwnerMatch = o.optBoolean("has_owner_match", false),
                hasIPv6Tables = o.optBoolean("has_ipv6_tables", false),
                stealthModeReady = o.optBoolean("stealth_mode_ready", false),
                diagnostic = o.optString("diagnostic", ""),
            )
        }
    }
}

data class StealthInfo(
    val usesVpnService: Boolean = false,
    val createsTunInterface: Boolean = false,
    val setsGlobalHttpProxy: Boolean = false,
    val tproxyFwmark: String = "0x10000000/0x10000000",
) {
    companion object {
        fun fromJson(o: JSONObject?): StealthInfo {
            if (o == null) return StealthInfo()
            return StealthInfo(
                usesVpnService = o.optBoolean("uses_vpn_service", false),
                createsTunInterface = o.optBoolean("creates_tun_interface", false),
                setsGlobalHttpProxy = o.optBoolean("sets_global_http_proxy", false),
                tproxyFwmark = o.optString("tproxy_fwmark", "0x10000000/0x10000000"),
            )
        }
    }
}

data class DaemonStatus(
    val daemonReachable: Boolean = false,
    val state: String = "stopped",
    val profileId: String = "",
    val coreRunning: Boolean = false,
    val corePid: Int = 0,
    val coreUptimeSec: Long = 0L,
    val routingActive: Boolean = false,
    val routeTable: Int = 0,
    val rulePriority: Int = 0,
    val stealth: StealthInfo = StealthInfo(),
    val capabilities: KernelCaps = KernelCaps(),
    val lastError: String = "",
) {
    val isRunning: Boolean get() = state == "running" && coreRunning

    companion object {
        fun fromJson(o: JSONObject): DaemonStatus = DaemonStatus(
            daemonReachable = true,
            state = o.optString("state", "stopped"),
            profileId = o.optString("profile_id", ""),
            coreRunning = o.optBoolean("core_running", false),
            corePid = o.optInt("core_pid", 0),
            coreUptimeSec = o.optLong("core_uptime_sec", 0L),
            routingActive = o.optBoolean("routing_active", false),
            routeTable = o.optInt("route_table", 0),
            rulePriority = o.optInt("rule_priority", 0),
            stealth = StealthInfo.fromJson(o.optJSONObject("stealth")),
            capabilities = KernelCaps.fromJson(o.optJSONObject("capabilities")),
            lastError = o.optString("last_error", ""),
        )
    }
}

data class ProfileItem(
    val id: String,
    val name: String,
    val url: String = "",
    val isSubscription: Boolean = false,
    val autoUpdateHours: Int = 24,
    val lastUpdatedMs: Long = 0L,
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val expireEpochSec: Long = 0L,
    val proxyCount: Int = 0,
    val groupCount: Int = 0,
    val ruleCount: Int = 0,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("url", url)
        put("is_subscription", isSubscription)
        put("auto_update_hours", autoUpdateHours)
        put("last_updated_ms", lastUpdatedMs)
        put("upload_bytes", uploadBytes)
        put("download_bytes", downloadBytes)
        put("total_bytes", totalBytes)
        put("expire_epoch_sec", expireEpochSec)
        put("proxy_count", proxyCount)
        put("group_count", groupCount)
        put("rule_count", ruleCount)
    }

    companion object {
        fun fromJson(o: JSONObject): ProfileItem = ProfileItem(
            id = o.getString("id"),
            name = o.optString("name", "未命名配置"),
            url = o.optString("url", ""),
            isSubscription = o.optBoolean("is_subscription", false),
            autoUpdateHours = o.optInt("auto_update_hours", 24),
            lastUpdatedMs = o.optLong("last_updated_ms", 0L),
            uploadBytes = o.optLong("upload_bytes", 0L),
            downloadBytes = o.optLong("download_bytes", 0L),
            totalBytes = o.optLong("total_bytes", 0L),
            expireEpochSec = o.optLong("expire_epoch_sec", 0L),
            proxyCount = o.optInt("proxy_count", 0),
            groupCount = o.optInt("group_count", 0),
            ruleCount = o.optInt("rule_count", 0),
        )
    }
}

data class DnsSettings(
    val enable: Boolean = true,
    val enhancedMode: String = "fake-ip", // fake-ip | redir-host
    val ipv6: Boolean = true,
    val respectRules: Boolean = false,
    val defaultNameserver: List<String> = listOf("223.5.5.5", "119.29.29.29", "8.8.8.8"),
    val nameserver: List<String> = listOf("https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"),
    val fallback: List<String> = listOf("https://1.1.1.1/dns-query", "https://dns.google/dns-query"),
    val fakeIpFilter: List<String> = listOf("*.lan", "*.local", "+.ntp.org", "+.pool.ntp.org", "time.*.com"),
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("enable", enable)
        put("enhanced_mode", enhancedMode)
        put("ipv6", ipv6)
        put("respect_rules", respectRules)
        put("default_nameserver", JSONArray(defaultNameserver))
        put("nameserver", JSONArray(nameserver))
        put("fallback", JSONArray(fallback))
        put("fake_ip_filter", JSONArray(fakeIpFilter))
    }

    companion object {
        fun fromJson(o: JSONObject?): DnsSettings {
            if (o == null) return DnsSettings()
            return DnsSettings(
                enable = o.optBoolean("enable", true),
                enhancedMode = o.optString("enhanced_mode", "fake-ip"),
                ipv6 = o.optBoolean("ipv6", true),
                respectRules = o.optBoolean("respect_rules", false),
                defaultNameserver = o.optJSONArray("default_nameserver").toStringList().ifEmpty {
                    listOf("223.5.5.5", "119.29.29.29", "8.8.8.8")
                },
                nameserver = o.optJSONArray("nameserver").toStringList().ifEmpty {
                    listOf("https://dns.alidns.com/dns-query", "https://doh.pub/dns-query")
                },
                fallback = o.optJSONArray("fallback").toStringList(),
                fakeIpFilter = o.optJSONArray("fake_ip_filter").toStringList(),
            )
        }
    }
}

data class SnifferSettings(
    val enable: Boolean = true,
    val forceDnsMapping: Boolean = true,
    val parsePureIp: Boolean = true,
    val sniffHttp: Boolean = true,
    val sniffTls: Boolean = true,
    val sniffQuic: Boolean = true,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("enable", enable)
        put("force_dns_mapping", forceDnsMapping)
        put("parse_pure_ip", parsePureIp)
        put("sniff_http", sniffHttp)
        put("sniff_tls", sniffTls)
        put("sniff_quic", sniffQuic)
    }

    companion object {
        fun fromJson(o: JSONObject?): SnifferSettings {
            if (o == null) return SnifferSettings()
            return SnifferSettings(
                enable = o.optBoolean("enable", true),
                forceDnsMapping = o.optBoolean("force_dns_mapping", true),
                parsePureIp = o.optBoolean("parse_pure_ip", true),
                sniffHttp = o.optBoolean("sniff_http", true),
                sniffTls = o.optBoolean("sniff_tls", true),
                sniffQuic = o.optBoolean("sniff_quic", true),
            )
        }
    }
}

data class FlClashSettings(
    val mode: String = "rule", // rule | global | direct
    val ipv6: Boolean = true,
    val logLevel: String = "info", // silent | error | warning | info | debug
    val unifiedDelay: Boolean = true,
    val tcpConcurrent: Boolean = true,
    val findProcessMode: String = "strict", // off | strict | always
    val allowLan: Boolean = false,
    val mixedPort: Int = 7890,
    val geodataMode: Boolean = false,
    val autoStartOnBoot: Boolean = false,
    val bypassLan: Boolean = true,
    val customBypassCidrs: List<String> = emptyList(),
    val testUrl: String = "https://www.gstatic.com/generate_204",
    val dns: DnsSettings = DnsSettings(),
    val sniffer: SnifferSettings = SnifferSettings(),
    val prependRules: List<String> = emptyList(),
    val appendRules: List<String> = emptyList(),
    val disabledRules: List<String> = emptyList(),
    val yamlMerge: String = "",
) {
    fun toDaemonOverrideJson(): JSONObject = JSONObject().apply {
        put("mode", mode)
        put("ipv6", ipv6)
        put("log_level", logLevel)
        put("unified_delay", unifiedDelay)
        put("tcp_concurrent", tcpConcurrent)
        put("find_process_mode", findProcessMode)
        put("allow_lan", allowLan)
        if (allowLan) put("mixed_port", mixedPort)
        put("geodata_mode", geodataMode)
        put("dns", dns.toJson())
        put("sniffer", sniffer.toJson())
        if (prependRules.isNotEmpty()) put("prepend_rules", JSONArray(prependRules))
        if (appendRules.isNotEmpty()) put("append_rules", JSONArray(appendRules))
        if (disabledRules.isNotEmpty()) put("disabled_rules", JSONArray(disabledRules))
        if (yamlMerge.isNotBlank()) put("yaml_merge", yamlMerge)
    }

    fun toJson(): JSONObject = toDaemonOverrideJson().apply {
        put("mixed_port", mixedPort)
        put("auto_start_on_boot", autoStartOnBoot)
        put("bypass_lan", bypassLan)
        put("custom_bypass_cidrs", JSONArray(customBypassCidrs))
        put("test_url", testUrl)
    }

    companion object {
        fun fromJson(o: JSONObject?): FlClashSettings {
            if (o == null) return FlClashSettings()
            return FlClashSettings(
                mode = o.optString("mode", "rule"),
                ipv6 = o.optBoolean("ipv6", true),
                logLevel = o.optString("log_level", "info"),
                unifiedDelay = o.optBoolean("unified_delay", true),
                tcpConcurrent = o.optBoolean("tcp_concurrent", true),
                findProcessMode = o.optString("find_process_mode", "strict"),
                allowLan = o.optBoolean("allow_lan", false),
                mixedPort = o.optInt("mixed_port", 7890),
                geodataMode = o.optBoolean("geodata_mode", false),
                autoStartOnBoot = o.optBoolean("auto_start_on_boot", false),
                bypassLan = o.optBoolean("bypass_lan", true),
                customBypassCidrs = o.optJSONArray("custom_bypass_cidrs").toStringList(),
                testUrl = o.optString("test_url", "https://www.gstatic.com/generate_204"),
                dns = DnsSettings.fromJson(o.optJSONObject("dns")),
                sniffer = SnifferSettings.fromJson(o.optJSONObject("sniffer")),
                prependRules = o.optJSONArray("prepend_rules").toStringList(),
                appendRules = o.optJSONArray("append_rules").toStringList(),
                disabledRules = o.optJSONArray("disabled_rules").toStringList(),
                yamlMerge = o.optString("yaml_merge", ""),
            )
        }
    }
}

data class AppPolicyConfig(
    val mode: String = "default-proxy", // default-proxy (黑名单/全局) | default-direct (白名单)
    val packageActions: Map<String, String> = emptyMap(), // packageName -> "proxy" | "direct" | "block"
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("version", 1)
        put("mode", mode)
        val arr = JSONArray()
        packageActions.toSortedMap().forEach { (pkg, action) ->
            arr.put(JSONObject().put("package", pkg).put("action", action))
        }
        put("packages", arr)
    }

    companion object {
        fun fromJson(o: JSONObject?): AppPolicyConfig {
            if (o == null) return AppPolicyConfig()
            val mode = o.optString("mode", "default-proxy").let {
                if (it == "default-direct" || it == "default-proxy") it else "default-proxy"
            }
            val map = linkedMapOf<String, String>()
            val arr = o.optJSONArray("packages")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    val pkg = item.optString("package", "")
                    val act = item.optString("action", "")
                    if (pkg.isNotBlank() && act in setOf("proxy", "direct", "block")) {
                        map[pkg] = act
                    }
                }
            }
            return AppPolicyConfig(mode, map)
        }
    }
}

data class AppFirewallState(
    val blockAll: Boolean = false,
    val blockWifi: Boolean = false,
    val blockCellular: Boolean = false,
    val blockVpn: Boolean = false,
    val blockBackground: Boolean = false,
) {
    val hasAnyRestriction: Boolean
        get() = blockAll || blockWifi || blockCellular || blockVpn || blockBackground

    val isVpnLockdown: Boolean
        get() = !blockAll && blockWifi && blockCellular && !blockVpn
}

data class TrackerShieldStatus(
    val available: Boolean = false,
    val mode: Int = 0, // 0 = off, 1 = observe, 2 = block
    val tableLoaded: Boolean = false,
    val tableEntries: Int = 0,
    val blocked7d: Int = 0,
    val observed7d: Int = 0,
) {
    val modeLabel: String
        get() = when (mode) {
            1 -> "仅观察"
            2 -> "主动拦截"
            else -> "已关闭"
        }
}

data class FirewallGlobalState(
    val supported: Boolean = false,
    val restrictNewApps: Boolean = false,
    val cleartextPolicy: Int = -1, // -1 = off, 1 = log, 2 = reject
    val trackerShield: TrackerShieldStatus = TrackerShieldStatus(),
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    val isExempt: Boolean,
    val sharedPackages: List<String> = emptyList(),
)

data class ProxyNodeInfo(
    val name: String,
    val type: String,
    val udp: Boolean = false,
    val delayMs: Int? = null, // null = untested, -1 = timeout/failed, >0 = ms
)

data class ProxyGroupInfo(
    val name: String,
    val type: String,
    val now: String,
    val all: List<String>,
)

data class ConnectionItem(
    val id: String,
    val host: String,
    val destinationIp: String,
    val destinationPort: String,
    val network: String,
    val type: String,
    val rule: String,
    val rulePayload: String,
    val chains: List<String>,
    val upload: Long,
    val download: Long,
    val start: String,
    val process: String,
)

data class RuleItem(
    val type: String,
    val payload: String,
    val proxy: String,
)

data class ProviderItem(
    val name: String,
    val vehicleType: String,
    val updatedAt: String,
    val count: Int,
    val kind: String, // "proxy" | "rule"
)

data class LogLine(
    val timestamp: Long,
    val level: String,
    val payload: String,
)

data class TrafficSample(
    val upBytesPerSec: Long,
    val downBytesPerSec: Long,
)

data class WebDavConfig(
    val url: String = "",
    val username: String = "",
    val password: String = "",
    val fileName: String = "aurora-proxy-backup.json",
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("url", url)
        put("username", username)
        put("password", password)
        put("file_name", fileName)
    }

    companion object {
        fun fromJson(o: JSONObject?): WebDavConfig {
            if (o == null) return WebDavConfig()
            return WebDavConfig(
                url = o.optString("url", ""),
                username = o.optString("username", ""),
                password = o.optString("password", ""),
                fileName = o.optString("file_name", "aurora-proxy-backup.json"),
            )
        }
    }
}

data class ZeroTierNetworkItem(
    val networkId: String, // 16-hex ZeroTier Network ID
    val name: String = "",
    val allowGlobal: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("network_id", networkId)
        put("name", name)
        put("allow_global", allowGlobal)
    }

    companion object {
        fun fromJson(o: JSONObject): ZeroTierNetworkItem = ZeroTierNetworkItem(
            networkId = o.optString("network_id", "").lowercase(),
            name = o.optString("name", ""),
            allowGlobal = o.optBoolean("allow_global", false),
        )
    }
}

data class ZeroTierSettings(
    val networks: List<ZeroTierNetworkItem> = emptyList(),
    val activeNetworkId: String = "",
    val autoBypassInProxy: Boolean = true,
    val autoConnectOnBoot: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("active_network_id", activeNetworkId)
        put("auto_bypass_in_proxy", autoBypassInProxy)
        put("auto_connect_on_boot", autoConnectOnBoot)
        put("networks", JSONArray().apply { networks.forEach { put(it.toJson()) } })
    }

    companion object {
        fun fromJson(o: JSONObject?): ZeroTierSettings {
            if (o == null) return ZeroTierSettings()
            val arr = o.optJSONArray("networks") ?: JSONArray()
            val list = buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let {
                        val item = ZeroTierNetworkItem.fromJson(it)
                        if (item.networkId.length == 16) add(item)
                    }
                }
            }
            return ZeroTierSettings(
                networks = list,
                activeNetworkId = o.optString("active_network_id", list.firstOrNull()?.networkId.orEmpty()),
                autoBypassInProxy = o.optBoolean("auto_bypass_in_proxy", true),
                autoConnectOnBoot = o.optBoolean("auto_connect_on_boot", false),
            )
        }
    }
}

data class ZeroTierRuntimeStatus(
    val serviceAvailable: Boolean = false,
    val stateCode: Int = 0, // 0=IDLE, 1=CONNECTING, 2=ONLINE, 3=RETRYING, 4=FAILED
    val lastError: Int = 0,
    val nodeIdHex: String = "",
    val activeNetworkId: String = "",
    val interfaceUp: Boolean = false,
    val ipv4Addresses: List<String> = emptyList(),
    val ipv6Addresses: List<String> = emptyList(),
    val macAddress: String = "",
    val mtu: Int = 0,
    val bypassCidrs: List<String> = emptyList(),
    val diagnostic: String = "",
) {
    val isOnline: Boolean get() = stateCode == 2
    val isActive: Boolean get() = stateCode == 1 || stateCode == 2 || stateCode == 3
    val stateLabel: String
        get() = when (stateCode) {
            1 -> "正在连接"
            2 -> "已在线"
            3 -> "重试中"
            4 -> "连接失败 (错误码 $lastError)"
            else -> "未连接"
        }
}

internal fun JSONArray?.toStringList(): List<String> {
    if (this == null) return emptyList()
    return buildList(length()) {
        for (i in 0 until length()) {
            val v = optString(i, "")
            if (v.isNotBlank()) add(v)
        }
    }
}
