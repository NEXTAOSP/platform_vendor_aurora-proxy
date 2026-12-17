// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.data

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Base64
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import org.auroraaosp.proxy.model.*
import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure Android LocalSocket HTTP/1.1 + WebSocket client talking exclusively to
 * init-managed /dev/socket/aurora_proxy (protected by SELinux aurora_proxy_socket).
 */
class DaemonClient(private val socketName: String = "aurora_proxy") {

    data class HttpResponse(val code: Int, val body: String)

    private fun openSocket(timeoutMs: Int = 10_000): LocalSocket {
        val sock = LocalSocket()
        sock.connect(LocalSocketAddress(socketName, LocalSocketAddress.Namespace.RESERVED))
        sock.soTimeout = timeoutMs
        return sock
    }

    suspend fun request(
        method: String,
        path: String,
        jsonBody: String? = null,
        timeoutMs: Int = 15_000,
    ): HttpResponse = withContext(Dispatchers.IO) {
        val bodyBytes = jsonBody?.toByteArray(StandardCharsets.UTF_8) ?: ByteArray(0)
        openSocket(timeoutMs).use { sock ->
            val out = sock.outputStream
            val header = buildString {
                append("$method $path HTTP/1.1\r\n")
                append("Host: aurora-proxy.local\r\n")
                append("Connection: close\r\n")
                if (bodyBytes.isNotEmpty()) {
                    append("Content-Type: application/json\r\n")
                    append("Content-Length: ${bodyBytes.size}\r\n")
                }
                append("\r\n")
            }
            out.write(header.toByteArray(StandardCharsets.US_ASCII))
            if (bodyBytes.isNotEmpty()) out.write(bodyBytes)
            out.flush()

            val input = BufferedInputStream(sock.inputStream)
            val statusLine = readLineAscii(input) ?: throw EOFException("Empty response from daemon")
            val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 500
            var contentLength = -1
            var chunked = false
            while (true) {
                val line = readLineAscii(input) ?: break
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val key = line.substring(0, colon).trim().lowercase()
                    val value = line.substring(colon + 1).trim()
                    when (key) {
                        "content-length" -> contentLength = value.toIntOrNull() ?: -1
                        "transfer-encoding" -> if (value.lowercase().contains("chunked")) chunked = true
                    }
                }
            }
            val raw = when {
                chunked -> readChunkedBody(input)
                contentLength >= 0 -> readExact(input, contentLength)
                else -> input.readBytes()
            }
            HttpResponse(code, String(raw, StandardCharsets.UTF_8))
        }
    }

    suspend fun getStatus(): DaemonStatus = runCatching {
        val resp = request("GET", "/v1/status", timeoutMs = 5_000)
        if (resp.code in 200..299) DaemonStatus.fromJson(JSONObject(resp.body))
        else DaemonStatus(daemonReachable = true, lastError = extractError(resp.body))
    }.getOrElse {
        DaemonStatus(daemonReachable = false, lastError = it.message ?: "守护进程未连接")
    }

    suspend fun start(payload: JSONObject): Result<DaemonStatus> = runCatching {
        val resp = request("POST", "/v1/start", payload.toString(), timeoutMs = 65_000)
        if (resp.code in 200..299) DaemonStatus.fromJson(JSONObject(resp.body))
        else error(extractError(resp.body))
    }

    suspend fun refreshRouting(payload: JSONObject): Result<DaemonStatus> = runCatching {
        val resp = request("POST", "/v1/routing/refresh", payload.toString(), timeoutMs = 20_000)
        if (resp.code in 200..299) DaemonStatus.fromJson(JSONObject(resp.body))
        else error(extractError(resp.body))
    }

    suspend fun stop(): Result<DaemonStatus> = runCatching {
        val resp = request("POST", "/v1/stop", "{}", timeoutMs = 40_000)
        if (resp.code in 200..299) DaemonStatus.fromJson(JSONObject(resp.body))
        else error(extractError(resp.body))
    }

    suspend fun reload(payload: JSONObject): Result<Unit> = runCatching {
        val resp = request("POST", "/v1/reload", payload.toString(), timeoutMs = 20_000)
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun recover(): Result<Unit> = runCatching {
        val resp = request("POST", "/v1/recover", "{}", timeoutMs = 30_000)
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun inspectProfile(yaml: String, subscription: Boolean): Result<JSONObject> = runCatching {
        val body = JSONObject().put("profile_yaml", yaml).put("subscription", subscription)
        val resp = request("POST", "/v1/profile/inspect", body.toString(), timeoutMs = 20_000)
        val json = runCatching { JSONObject(resp.body) }.getOrElse { JSONObject().put("error", resp.body) }
        if (resp.code in 200..299 && json.optBoolean("valid", false)) json
        else error(json.optString("error", "配置校验失败"))
    }

    fun parseOfflineProxies(inspectJson: JSONObject): Pair<List<ProxyGroupInfo>, Map<String, ProxyNodeInfo>> {
        val groups = mutableListOf<ProxyGroupInfo>()
        val nodes = linkedMapOf<String, ProxyNodeInfo>()
        val groupArr = inspectJson.optJSONArray("group_details")
        if (groupArr != null) {
            for (i in 0 until groupArr.length()) {
                val g = groupArr.optJSONObject(i) ?: continue
                val name = g.optString("name", "")
                if (name.isBlank() || name == "GLOBAL") continue
                val all = g.optJSONArray("all")?.toStringList().orEmpty()
                if (all.isNotEmpty()) {
                    groups += ProxyGroupInfo(
                        name = name,
                        type = g.optString("type", "Selector"),
                        now = all.firstOrNull().orEmpty(),
                        all = all,
                    )
                }
            }
        }
        val nodeArr = inspectJson.optJSONArray("nodes")
        if (nodeArr != null) {
            for (i in 0 until nodeArr.length()) {
                val n = nodeArr.optJSONObject(i) ?: continue
                val name = n.optString("name", "")
                if (name.isBlank()) continue
                nodes[name] = ProxyNodeInfo(
                    name = name,
                    type = n.optString("type", ""),
                    udp = n.optBoolean("udp", false),
                    delayMs = null,
                )
            }
        }
        return groups to nodes
    }

    suspend fun compilePreview(yaml: String, subscription: Boolean, overrides: JSONObject): Result<String> = runCatching {
        val body = JSONObject()
            .put("profile_yaml", yaml)
            .put("subscription", subscription)
            .put("overrides", overrides)
            .put("validate", true)
        val resp = request("POST", "/v1/profile/compile", body.toString(), timeoutMs = 20_000)
        if (resp.code in 200..299) JSONObject(resp.body).optString("compiled_yaml", "")
        else error(extractError(resp.body))
    }

    // --- Mihomo / FlClash Core Runtime APIs (proxied over /v1/core/*) ---

    suspend fun getProxies(): Result<Pair<List<ProxyGroupInfo>, Map<String, ProxyNodeInfo>>> = runCatching {
        val resp = request("GET", "/v1/core/proxies")
        if (resp.code !in 200..299) error(extractError(resp.body))
        val root = JSONObject(resp.body).optJSONObject("proxies") ?: JSONObject()
        val groups = mutableListOf<ProxyGroupInfo>()
        val nodes = linkedMapOf<String, ProxyNodeInfo>()
        val keys = root.keys()
        while (keys.hasNext()) {
            val name = keys.next()
            val item = root.optJSONObject(name) ?: continue
            val type = item.optString("type", "")
            val allArr = item.optJSONArray("all")
            if (allArr != null && allArr.length() > 0) {
                if (name != "GLOBAL") {
                    groups += ProxyGroupInfo(
                        name = name,
                        type = type,
                        now = item.optString("now", ""),
                        all = allArr.toStringList(),
                    )
                }
            }
            val history = item.optJSONArray("history")
            val lastDelay = if (history != null && history.length() > 0) {
                val d = history.optJSONObject(history.length() - 1)?.optInt("delay", 0) ?: 0
                if (d > 0) d else -1
            } else null
            nodes[name] = ProxyNodeInfo(
                name = name,
                type = type,
                udp = item.optBoolean("udp", false),
                delayMs = lastDelay,
            )
        }
        // Append GLOBAL at the end if present
        root.optJSONObject("GLOBAL")?.let { g ->
            val allArr = g.optJSONArray("all")
            if (allArr != null && allArr.length() > 0) {
                groups += ProxyGroupInfo("GLOBAL", g.optString("type", "Selector"), g.optString("now", ""), allArr.toStringList())
            }
        }
        groups to nodes
    }

    suspend fun selectProxy(groupName: String, proxyName: String): Result<Unit> = runCatching {
        val encoded = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val body = JSONObject().put("name", proxyName).toString()
        val resp = request("PUT", "/v1/core/proxies/$encoded", body)
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun testProxyDelay(proxyName: String, testUrl: String, timeoutMs: Int = 5000): Int {
        val encoded = URLEncoder.encode(proxyName, "UTF-8").replace("+", "%20")
        val encodedUrl = URLEncoder.encode(testUrl, "UTF-8")
        return runCatching {
            val resp = request("GET", "/v1/core/proxies/$encoded/delay?timeout=$timeoutMs&url=$encodedUrl", timeoutMs = timeoutMs + 2000)
            if (resp.code in 200..299) JSONObject(resp.body).optInt("delay", -1).let { if (it > 0) it else -1 }
            else -1
        }.getOrDefault(-1)
    }

    suspend fun testGroupDelay(groupName: String, testUrl: String, timeoutMs: Int = 5000): Map<String, Int> {
        val encoded = URLEncoder.encode(groupName, "UTF-8").replace("+", "%20")
        val encodedUrl = URLEncoder.encode(testUrl, "UTF-8")
        return runCatching {
            val resp = request("GET", "/v1/core/group/$encoded/delay?timeout=$timeoutMs&url=$encodedUrl", timeoutMs = timeoutMs + 5000)
            if (resp.code !in 200..299) return emptyMap()
            val obj = JSONObject(resp.body)
            buildMap {
                val it = obj.keys()
                while (it.hasNext()) {
                    val k = it.next()
                    put(k, obj.optInt(k, -1))
                }
            }
        }.getOrDefault(emptyMap())
    }

    suspend fun patchCoreConfig(patch: JSONObject): Result<Unit> = runCatching {
        val resp = request("PATCH", "/v1/core/configs", patch.toString())
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun getConnections(): Result<Triple<Long, Long, List<ConnectionItem>>> = runCatching {
        val resp = request("GET", "/v1/core/connections")
        if (resp.code !in 200..299) error(extractError(resp.body))
        val root = JSONObject(resp.body)
        val totalUp = root.optLong("uploadTotal", 0L)
        val totalDown = root.optLong("downloadTotal", 0L)
        val arr = root.optJSONArray("connections") ?: JSONArray()
        val list = buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val c = arr.optJSONObject(i) ?: continue
                val meta = c.optJSONObject("metadata") ?: JSONObject()
                add(
                    ConnectionItem(
                        id = c.optString("id", ""),
                        host = meta.optString("host", "").ifBlank { meta.optString("destinationIP", "") },
                        destinationIp = meta.optString("destinationIP", ""),
                        destinationPort = meta.optString("destinationPort", ""),
                        network = meta.optString("network", ""),
                        type = meta.optString("type", ""),
                        rule = c.optString("rule", ""),
                        rulePayload = c.optString("rulePayload", ""),
                        chains = c.optJSONArray("chains").toStringList(),
                        upload = c.optLong("upload", 0L),
                        download = c.optLong("download", 0L),
                        start = c.optString("start", ""),
                        process = meta.optString("process", ""),
                    )
                )
            }
        }
        Triple(totalUp, totalDown, list)
    }

    suspend fun closeConnection(id: String): Result<Unit> = runCatching {
        val resp = request("DELETE", "/v1/core/connections/$id")
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun closeAllConnections(): Result<Unit> = runCatching {
        val resp = request("DELETE", "/v1/core/connections")
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun getRules(): Result<List<RuleItem>> = runCatching {
        val resp = request("GET", "/v1/core/rules")
        if (resp.code !in 200..299) error(extractError(resp.body))
        val arr = JSONObject(resp.body).optJSONArray("rules") ?: JSONArray()
        buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val r = arr.optJSONObject(i) ?: continue
                add(RuleItem(r.optString("type", ""), r.optString("payload", ""), r.optString("proxy", "")))
            }
        }
    }

    suspend fun getProviders(): Result<List<ProviderItem>> = runCatching {
        val result = mutableListOf<ProviderItem>()
        runCatching {
            val resp = request("GET", "/v1/core/providers/proxies")
            if (resp.code in 200..299) {
                val obj = JSONObject(resp.body).optJSONObject("providers") ?: JSONObject()
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val name = keys.next()
                    val p = obj.optJSONObject(name) ?: continue
                    val vehicle = p.optString("vehicleType", "")
                    if (vehicle == "Compatible") continue
                    result += ProviderItem(
                        name = name,
                        vehicleType = vehicle,
                        updatedAt = p.optString("updatedAt", ""),
                        count = p.optJSONArray("proxies")?.length() ?: 0,
                        kind = "proxy",
                    )
                }
            }
        }
        runCatching {
            val resp = request("GET", "/v1/core/providers/rules")
            if (resp.code in 200..299) {
                val obj = JSONObject(resp.body).optJSONObject("providers") ?: JSONObject()
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val name = keys.next()
                    val p = obj.optJSONObject(name) ?: continue
                    result += ProviderItem(
                        name = name,
                        vehicleType = p.optString("vehicleType", ""),
                        updatedAt = p.optString("updatedAt", ""),
                        count = p.optInt("ruleCount", 0),
                        kind = "rule",
                    )
                }
            }
        }
        result
    }

    suspend fun updateProvider(kind: String, name: String): Result<Unit> = runCatching {
        val encoded = URLEncoder.encode(name, "UTF-8").replace("+", "%20")
        val path = if (kind == "rule") "/v1/core/providers/rules/$encoded" else "/v1/core/providers/proxies/$encoded"
        val resp = request("PUT", path, "", timeoutMs = 30_000)
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun upgradeGeo(): Result<Unit> = runCatching {
        val resp = request("POST", "/v1/core/upgrade/geo", "{}", timeoutMs = 60_000)
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    suspend fun flushFakeIp(): Result<Unit> = runCatching {
        val resp = request("POST", "/v1/core/cache/fakeip/flush", "{}")
        if (resp.code !in 200..299) error(extractError(resp.body))
    }

    /**
     * Streams JSON text messages from Mihomo WebSocket endpoints (/v1/core/traffic,
     * /v1/core/memory, /v1/core/logs?level=info) over LocalSocket.
     */
    fun streamWebSocket(path: String): Flow<String> = flow {
        val sock = openSocket(timeoutMs = 10_000)
        val closeHandle = currentCoroutineContext().job.invokeOnCompletion {
            runCatching { sock.close() }
        }
        try {
            val keyBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
            val handshake = buildString {
                append("GET $path HTTP/1.1\r\n")
                append("Host: aurora-proxy.local\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: $wsKey\r\n")
                append("Sec-WebSocket-Version: 13\r\n")
                append("\r\n")
            }
            sock.outputStream.write(handshake.toByteArray(StandardCharsets.US_ASCII))
            sock.outputStream.flush()

            val input = BufferedInputStream(sock.inputStream)
            val status = readLineAscii(input) ?: return@flow
            if (!status.contains("101")) return@flow
            while (true) {
                val line = readLineAscii(input) ?: return@flow
                if (line.isEmpty()) break
            }

            sock.soTimeout = 0
            while (currentCoroutineContext().isActive) {
                val frame = readWsTextFrame(input) ?: break
                emit(frame)
            }
        } finally {
            closeHandle.dispose()
            runCatching { sock.close() }
        }
    }.flowOn(Dispatchers.IO)

    private fun readWsTextFrame(input: InputStream): String? {
        var messageBuffer: ByteArrayOutputStream? = null
        while (true) {
            val b0 = input.read()
            if (b0 < 0) return null
            val b1 = input.read()
            if (b1 < 0) return null
            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var length = (b1 and 0x7F).toLong()
            if (length == 126L) {
                val h = input.read()
                val l = input.read()
                if (h < 0 || l < 0) return null
                length = ((h shl 8) or l).toLong()
            } else if (length == 127L) {
                length = 0L
                for (i in 0 until 8) {
                    val b = input.read()
                    if (b < 0) return null
                    length = (length shl 8) or b.toLong()
                }
            }
            val mask = if (masked) readExact(input, 4) else null
            if (length > 2 * 1024 * 1024) return null
            val payload = readExact(input, length.toInt())
            if (mask != null) {
                for (i in payload.indices) {
                    payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
                }
            }
            when (opcode) {
                0x8 -> return null // Close
                0x9, 0xA -> continue // Ping / Pong
                0x1, 0x2 -> {
                    if (fin) {
                        return String(payload, StandardCharsets.UTF_8)
                    }
                    messageBuffer = ByteArrayOutputStream().apply { write(payload) }
                }
                0x0 -> {
                    val buf = messageBuffer ?: continue
                    if (buf.size() + payload.size > 2 * 1024 * 1024) return null
                    buf.write(payload)
                    if (fin) {
                        return String(buf.toByteArray(), StandardCharsets.UTF_8)
                    }
                }
            }
        }
    }

    private fun readLineAscii(input: InputStream): String? {
        val buf = ByteArrayOutputStream()
        var prev = -1
        while (true) {
            val c = input.read()
            if (c < 0) {
                return if (buf.size() == 0) null else buf.toString(StandardCharsets.US_ASCII.name())
            }
            if (c == '\n'.code) {
                val bytes = buf.toByteArray()
                val len = if (prev == '\r'.code && bytes.isNotEmpty()) bytes.size - 1 else bytes.size
                return String(bytes, 0, len, StandardCharsets.US_ASCII)
            }
            buf.write(c)
            prev = c
        }
    }

    private fun readChunkedBody(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val sizeLine = readLineAscii(input)?.trim() ?: break
            val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
            if (size == 0) {
                readLineAscii(input)
                break
            }
            out.write(readExact(input, size))
            readLineAscii(input)
        }
        return out.toByteArray()
    }

    private fun readExact(input: InputStream, count: Int): ByteArray {
        val buf = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val n = input.read(buf, offset, count - offset)
            if (n < 0) throw EOFException("Unexpected EOF reading $count bytes")
            offset += n
        }
        return buf
    }

    private fun extractError(body: String): String {
        return runCatching {
            val o = JSONObject(body)
            o.optString("error").ifBlank { o.optString("message", body) }
        }.getOrDefault(body.ifBlank { "未知错误" })
    }
}
