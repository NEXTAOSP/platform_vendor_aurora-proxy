// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.data

import android.net.InetAddresses
import android.os.ServiceManager
import android.os.SystemProperties
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.nio.charset.StandardCharsets
import java.util.Arrays
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.auroraaosp.interconnect.system.IZeroTierSystem
import org.auroraaosp.proxy.model.ZeroTierRuntimeStatus

/**
 * Controls AuroraAOSP's native system-level ZeroTier daemon (aurora_zerotier_system)
 * running on the stealth system TAP interface aurorazt0 (no VpnService / no TRANSPORT_VPN).
 */
class ZeroTierClient {

    companion object {
        private const val SERVICE_NAME = "aurora_zerotier"
        private const val INTERFACE_NAME = "aurorazt0"
        private val HEX_16 = Regex("^[0-9a-fA-F]{16}$")

        fun isValidNetworkId(id: String): Boolean = HEX_16.matches(id.trim())
    }

    private fun service(): IZeroTierSystem? = runCatching {
        val binder = ServiceManager.checkService(SERVICE_NAME) ?: return null
        IZeroTierSystem.Stub.asInterface(binder)
    }.getOrNull()

    suspend fun getStatus(activeNetworkId: String): ZeroTierRuntimeStatus = withContext(Dispatchers.IO) {
        val svc = service()
        if (svc == null) {
            val propEnabled = SystemProperties.getBoolean("ro.aurora.zerotier.system", false)
            return@withContext ZeroTierRuntimeStatus(
                serviceAvailable = false,
                activeNetworkId = activeNetworkId,
                diagnostic = if (propEnabled) "aurora_zerotier_system 服务尚未就绪或 SELinux 未放行" else "当前设备未启用系统 ZeroTier 服务",
            )
        }
        runCatching {
            val state = svc.state
            val lastErr = if (state == IZeroTierSystem.FAILED) 1 else 0
            val nodeIdRaw = svc.nodeId
            val nodeHex = if (nodeIdRaw != 0L) {
                java.lang.Long.toUnsignedString(nodeIdRaw, 16).padStart(10, '0')
            } else ""

            val nic = inspectInterface()
            ZeroTierRuntimeStatus(
                serviceAvailable = true,
                stateCode = state,
                lastError = lastErr,
                nodeIdHex = nodeHex,
                activeNetworkId = activeNetworkId,
                interfaceUp = nic.up,
                ipv4Addresses = nic.ipv4,
                ipv6Addresses = nic.ipv6,
                macAddress = nic.mac,
                mtu = nic.mtu,
                bypassCidrs = nic.cidrs,
            )
        }.getOrElse { e ->
            ZeroTierRuntimeStatus(
                serviceAvailable = false,
                activeNetworkId = activeNetworkId,
                diagnostic = e.message ?: "读取 ZeroTier 状态失败",
            )
        }
    }

    suspend fun start(
        networkIdHex: String,
        allowGlobal: Boolean,
        restoredNodeIdHex: String = "",
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val clean = networkIdHex.trim().lowercase()
            require(isValidNetworkId(clean)) { "ZeroTier Network ID 必须是 16 位十六进制字符" }
            val svc = service() ?: error("系统 ZeroTier 服务不可用")
            val nwid = java.lang.Long.parseUnsignedLong(clean, 16)
            val restoreId = if (restoredNodeIdHex.isNotBlank()) {
                java.lang.Long.parseUnsignedLong(restoredNodeIdHex.trim(), 16)
            } else 0L
            svc.start(nwid, allowGlobal, restoreId)
        }
    }

    suspend fun stop(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val svc = service() ?: error("系统 ZeroTier 服务不可用")
            svc.stop()
        }
    }

    suspend fun checkRouteAndReachability(ipText: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val trimmed = ipText.trim()
            val addr = InetAddresses.parseNumericAddress(trimmed)
            val svc = service() ?: error("系统 ZeroTier 服务不可用")
            val hasRoute = svc.hasRoute(addr.address)
            if (!hasRoute) {
                return@runCatching "无 ZeroTier 路由：$trimmed 不在当前 aurorazt0 托管网段内"
            }
            val startMs = System.currentTimeMillis()
            val reachable = runCatching { addr.isReachable(3_000) }.getOrDefault(false)
            val elapsed = System.currentTimeMillis() - startMs
            if (reachable) "路由有效且可达 ($trimmed · ${elapsed} ms)"
            else "ZeroTier 路由已下发 ($trimmed)，ICMP 探测未响应（对端可能禁 ping）"
        }
    }

    suspend fun readIdentity(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val svc = service() ?: error("系统 ZeroTier 服务不可用")
            val raw = svc.readIdentity()
            if (raw == null || raw.isEmpty()) error("系统尚未生成 ZeroTier 节点身份（请先连接一次网络）")
            try {
                String(raw, StandardCharsets.US_ASCII)
            } finally {
                Arrays.fill(raw, 0.toByte())
            }
        }
    }

    suspend fun installIdentity(secretText: String, replaceExisting: Boolean): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val clean = secretText.trim()
            require(clean.isNotEmpty()) { "身份密钥不能为空" }
            val svc = service() ?: error("系统 ZeroTier 服务不可用")
            val bytes = clean.toByteArray(StandardCharsets.US_ASCII)
            try {
                val nodeId = svc.installIdentity(bytes, replaceExisting)
                if (nodeId == 0L) error("身份密钥校验失败")
                java.lang.Long.toUnsignedString(nodeId, 16).padStart(10, '0')
            } finally {
                Arrays.fill(bytes, 0.toByte())
            }
        }
    }

    fun currentBypassCidrs(): List<String> = inspectInterface().cidrs

    private data class NicInfo(
        val up: Boolean = false,
        val ipv4: List<String> = emptyList(),
        val ipv6: List<String> = emptyList(),
        val mac: String = "",
        val mtu: Int = 0,
        val cidrs: List<String> = emptyList(),
    )

    private fun inspectInterface(): NicInfo = runCatching {
        val nic = NetworkInterface.getByName(INTERFACE_NAME) ?: return NicInfo()
        val v4 = mutableListOf<String>()
        val v6 = mutableListOf<String>()
        val cidrs = mutableListOf<String>()
        for (ifAddr in nic.interfaceAddresses) {
            val addr = ifAddr.address ?: continue
            if (addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isAnyLocalAddress) continue
            val host = addr.hostAddress?.substringBefore('%') ?: continue
            val prefix = ifAddr.networkPrefixLength.toInt()
            val maxBits = addr.address.size * 8
            if (prefix !in 1..maxBits) continue
            when (addr) {
                is Inet4Address -> {
                    v4 += "$host/$prefix"
                    maskCidr(addr, prefix).takeIf { it.isNotBlank() }?.let { cidrs += it }
                }
                is Inet6Address -> {
                    v6 += "$host/$prefix"
                    maskCidr(addr, prefix).takeIf { it.isNotBlank() }?.let { cidrs += it }
                }
            }
        }
        val mac = nic.hardwareAddress?.joinToString(":") { b -> String.format("%02x", b) }.orEmpty()
        NicInfo(
            up = nic.isUp,
            ipv4 = v4,
            ipv6 = v6,
            mac = mac,
            mtu = nic.mtu,
            cidrs = cidrs.distinct(),
        )
    }.getOrDefault(NicInfo())

    private fun maskCidr(addr: InetAddress, prefixLen: Int): String {
        val bytes = addr.address.clone()
        val bits = prefixLen.coerceIn(0, bytes.size * 8)
        val fullBytes = bits / 8
        val remBits = bits % 8
        if (fullBytes < bytes.size) {
            if (remBits > 0) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                bytes[fullBytes] = (bytes[fullBytes].toInt() and mask).toByte()
                for (i in fullBytes + 1 until bytes.size) bytes[i] = 0
            } else {
                for (i in fullBytes until bytes.size) bytes[i] = 0
            }
        }
        val netAddr = InetAddress.getByAddress(bytes).hostAddress?.substringBefore('%') ?: return ""
        return "$netAddr/$bits"
    }
}
