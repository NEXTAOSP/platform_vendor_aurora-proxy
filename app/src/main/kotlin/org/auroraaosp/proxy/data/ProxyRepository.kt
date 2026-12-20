// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.data

import android.content.Context
import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.auroraaosp.proxy.model.*
import org.json.JSONArray
import org.json.JSONObject

class ProxyRepository(private val context: Context) {

    companion object {
        private val stateLock = Any()
        private val PROFILE_ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,64}$")
        private const val MAX_REDIRECTS = 5
        private const val MAX_SUBSCRIPTION_BYTES = 16 * 1024 * 1024
    }

    private val rootDir = File(context.filesDir, "aurora-proxy").apply { mkdirs() }
    private val profilesDir = File(rootDir, "profiles").apply { mkdirs() }
    private val stateFile = File(rootDir, "state.json")

    data class StartPayloadResult(
        val payload: JSONObject,
        val warnings: List<String>,
    )

    data class PersistedState(
        val profiles: List<ProfileItem> = emptyList(),
        val activeProfileId: String = "",
        val settings: FlClashSettings = FlClashSettings(),
        val appPolicy: AppPolicyConfig = AppPolicyConfig(),
        val webDav: WebDavConfig = WebDavConfig(),
        val zeroTier: ZeroTierSettings = ZeroTierSettings(),
    )

    data class SubscriptionFetchResult(
        val content: String,
        val suggestedName: String?,
        val uploadBytes: Long = 0L,
        val downloadBytes: Long = 0L,
        val totalBytes: Long = 0L,
        val expireEpochSec: Long = 0L,
    )

    fun loadState(): PersistedState = synchronized(stateLock) {
        loadStateLocked()
    }

    private fun loadStateLocked(): PersistedState {
        if (!stateFile.exists()) return PersistedState()
        return runCatching {
            val root = JSONObject(stateFile.readText())
            val profilesArr = root.optJSONArray("profiles") ?: JSONArray()
            val profiles = buildList(profilesArr.length()) {
                for (i in 0 until profilesArr.length()) {
                    profilesArr.optJSONObject(i)?.let { add(ProfileItem.fromJson(it)) }
                }
            }
            PersistedState(
                profiles = profiles,
                activeProfileId = root.optString("active_profile_id", profiles.firstOrNull()?.id.orEmpty()),
                settings = FlClashSettings.fromJson(root.optJSONObject("settings")),
                appPolicy = AppPolicyConfig.fromJson(root.optJSONObject("app_policy")),
                webDav = WebDavConfig.fromJson(root.optJSONObject("webdav")),
                zeroTier = ZeroTierSettings.fromJson(root.optJSONObject("zerotier")),
            )
        }.getOrDefault(PersistedState())
    }

    fun saveState(state: PersistedState) = synchronized(stateLock) {
        saveStateLocked(state)
    }

    fun updateState(transform: (PersistedState) -> PersistedState): PersistedState = synchronized(stateLock) {
        val updated = transform(loadStateLocked())
        saveStateLocked(updated)
        updated
    }

    private fun saveStateLocked(state: PersistedState) {
        val root = JSONObject().apply {
            put("version", 1)
            put("active_profile_id", state.activeProfileId)
            put("profiles", JSONArray().apply { state.profiles.forEach { put(it.toJson()) } })
            put("settings", state.settings.toJson())
            put("app_policy", state.appPolicy.toJson())
            put("webdav", state.webDav.toJson())
            put("zerotier", state.zeroTier.toJson())
        }
        val tmp = File.createTempFile("state-", ".tmp", rootDir)
        try {
            tmp.writeText(root.toString(2))
            if (!tmp.renameTo(stateFile)) {
                tmp.copyTo(stateFile, overwrite = true)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }

    fun profileFile(id: String): File {
        require(PROFILE_ID_REGEX.matches(id)) { "非法的配置 ID：$id" }
        val file = File(profilesDir, "$id.yaml")
        val canonicalParent = file.canonicalFile.parentFile
        val expectedParent = profilesDir.canonicalFile
        require(canonicalParent == expectedParent) { "非法的配置路径：$id" }
        return file
    }

    fun readProfileContent(id: String): String {
        val f = profileFile(id)
        return if (f.exists()) f.readText() else ""
    }

    fun writeProfileContent(id: String, content: String) {
        val target = profileFile(id)
        val tmp = File.createTempFile("profile-", ".tmp", profilesDir)
        try {
            tmp.writeText(content)
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
        } catch (t: Throwable) {
            tmp.delete()
            throw t
        }
    }

    fun deleteProfileContent(id: String) {
        profileFile(id).delete()
    }

    fun newProfileId(): String = UUID.randomUUID().toString().substring(0, 8)

    suspend fun fetchSubscription(urlStr: String): Result<SubscriptionFetchResult> = withContext(Dispatchers.IO) {
        runCatching {
            var currentUrl = URL(urlStr)
            var redirects = 0
            while (true) {
                val protocol = currentUrl.protocol.lowercase()
                require(protocol == "http" || protocol == "https") { "不支持的订阅协议：$protocol" }
                val conn = (currentUrl.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15_000
                    readTimeout = 20_000
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "clash-verge/v2.0.0 FlClash/0.8 AuroraProxy/1.0")
                }
                try {
                    val code = conn.responseCode
                    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                        val location = conn.getHeaderField("Location")
                            ?: error("订阅重定向缺少 Location 头 (HTTP $code)")
                        redirects++
                        if (redirects > MAX_REDIRECTS) error("订阅重定向次数过多（超过 $MAX_REDIRECTS 次）")
                        currentUrl = URL(currentUrl, location)
                        continue
                    }
                    if (code !in 200..299) error("订阅下载失败：HTTP $code")
                    if (conn.contentLengthLong > MAX_SUBSCRIPTION_BYTES) {
                        error("订阅文件过大（超过 16 MB）")
                    }
                    val bodyBytes = conn.inputStream.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(16 * 1024)
                        var totalRead = 0
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            totalRead += n
                            if (totalRead > MAX_SUBSCRIPTION_BYTES) {
                                error("订阅文件过大（超过 16 MB）")
                            }
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    }
                    val body = String(bodyBytes, StandardCharsets.UTF_8)
                    if (body.isBlank()) error("订阅内容为空")

                    var upload = 0L
                    var download = 0L
                    var total = 0L
                    var expire = 0L
                    conn.getHeaderField("Subscription-Userinfo")?.let { hdr ->
                        hdr.split(';').forEach { part ->
                            val kv = part.trim().split('=', limit = 2)
                            if (kv.size == 2) {
                                val v = kv[1].trim().toLongOrNull() ?: 0L
                                when (kv[0].trim().lowercase()) {
                                    "upload" -> upload = v
                                    "download" -> download = v
                                    "total" -> total = v
                                    "expire" -> expire = v
                                }
                            }
                        }
                    }
                    val cd = conn.getHeaderField("Content-Disposition")
                    val suggestedName = cd?.let {
                        Regex("filename\\*?=(?:UTF-8'')?\"?([^\";]+)\"?", RegexOption.IGNORE_CASE)
                            .find(it)?.groupValues?.getOrNull(1)
                            ?.let { raw -> runCatching { java.net.URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw) }
                            ?.removeSuffix(".yaml")?.removeSuffix(".yml")
                    }
                    return@runCatching SubscriptionFetchResult(body, suggestedName, upload, download, total, expire)
                } finally {
                    conn.disconnect()
                }
            }
            @Suppress("UNREACHABLE_CODE")
            error("订阅请求意外终止")
        }
    }

    fun exportBackupJson(state: PersistedState): String {
        val bundle = JSONObject().apply {
            put("version", 1)
            put("exported_at", System.currentTimeMillis())
            put("active_profile_id", state.activeProfileId)
            put("settings", state.settings.toJson())
            put("app_policy", state.appPolicy.toJson())
            put("zerotier", state.zeroTier.toJson())
            put("profiles", JSONArray().apply { state.profiles.forEach { put(it.toJson()) } })
            val contents = JSONObject()
            state.profiles.forEach { p ->
                contents.put(p.id, readProfileContent(p.id))
            }
            put("profile_contents", contents)
        }
        return bundle.toString(2)
    }

    fun importBackupJson(raw: String): Result<PersistedState> = runCatching {
        val bundle = JSONObject(raw)
        val profilesArr = bundle.optJSONArray("profiles") ?: JSONArray()
        val profiles = buildList(profilesArr.length()) {
            for (i in 0 until profilesArr.length()) {
                profilesArr.optJSONObject(i)?.let { add(ProfileItem.fromJson(it)) }
            }
        }
        val contents = bundle.optJSONObject("profile_contents") ?: JSONObject()
        profiles.forEach { p ->
            // Validate every profile ID before writing anything or persisting state.
            profileFile(p.id)
        }
        profiles.forEach { p ->
            val yaml = contents.optString(p.id, "")
            if (yaml.isNotBlank()) writeProfileContent(p.id, yaml)
        }
        val current = loadState()
        val restored = PersistedState(
            profiles = profiles,
            activeProfileId = bundle.optString("active_profile_id", profiles.firstOrNull()?.id.orEmpty()),
            settings = FlClashSettings.fromJson(bundle.optJSONObject("settings")),
            appPolicy = AppPolicyConfig.fromJson(bundle.optJSONObject("app_policy")),
            webDav = current.webDav,
            zeroTier = bundle.optJSONObject("zerotier")?.let { ZeroTierSettings.fromJson(it) } ?: current.zeroTier,
        )
        saveState(restored)
        restored
    }

    suspend fun uploadWebDavBackup(config: WebDavConfig, state: PersistedState): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (config.url.isBlank()) error("请先填写 WebDAV 地址")
            val targetUrl = config.url.trimEnd('/') + "/" + config.fileName.trimStart('/')
            val payload = exportBackupJson(state).toByteArray(StandardCharsets.UTF_8)
            val conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "PUT"
                doOutput = true
                connectTimeout = 15_000
                readTimeout = 20_000
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                if (config.username.isNotBlank()) {
                    val token = Base64.encodeToString("${config.username}:${config.password}".toByteArray(), Base64.NO_WRAP)
                    setRequestProperty("Authorization", "Basic $token")
                }
            }
            try {
                conn.outputStream.use { it.write(payload) }
                if (conn.responseCode !in 200..299) error("WebDAV 上传失败：HTTP ${conn.responseCode}")
            } finally {
                conn.disconnect()
            }
        }
    }

    suspend fun downloadWebDavBackup(config: WebDavConfig): Result<PersistedState> = withContext(Dispatchers.IO) {
        runCatching {
            if (config.url.isBlank()) error("请先填写 WebDAV 地址")
            val targetUrl = config.url.trimEnd('/') + "/" + config.fileName.trimStart('/')
            val conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 15_000
                readTimeout = 20_000
                if (config.username.isNotBlank()) {
                    val token = Base64.encodeToString("${config.username}:${config.password}".toByteArray(), Base64.NO_WRAP)
                    setRequestProperty("Authorization", "Basic $token")
                }
            }
            try {
                if (conn.responseCode !in 200..299) error("WebDAV 下载失败：HTTP ${conn.responseCode}")
                val raw = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                importBackupJson(raw).getOrThrow()
            } finally {
                conn.disconnect()
            }
        }
    }

    suspend fun checkExternalIp(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val conn = (URL("https://api.ip.sb/geoip").openConnection() as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 8_000
                setRequestProperty("User-Agent", "AuroraProxy/1.0")
            }
            try {
                if (conn.responseCode !in 200..299) error("HTTP ${conn.responseCode}")
                val obj = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
                val ip = obj.optString("ip", "")
                val country = obj.optString("country", "")
                val org = obj.optString("organization", obj.optString("isp", ""))
                listOf(ip, country, org).filter { it.isNotBlank() }.joinToString(" · ")
            } finally {
                conn.disconnect()
            }
        }
    }

    fun buildStartRequestPayload(
        state: PersistedState,
        resolver: PackageUidResolver,
    ): Result<StartPayloadResult> = runCatching {
        val active = state.profiles.find { it.id == state.activeProfileId }
            ?: state.profiles.firstOrNull()
            ?: error("请先导入并选择一个代理配置")
        val yaml = readProfileContent(active.id)
        if (yaml.isBlank()) error("当前配置内容为空")

        val resolved = resolver.resolveForDaemon(state.appPolicy)
        val firewallBlockedUids = FirewallPolicyBridge(context)
            .getFullyBlockedAppUids(resolved.exemptUids.toSet())
        val bypass = mutableListOf<String>()
        if (state.settings.bypassLan) {
            bypass += listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
        }
        if (state.zeroTier.autoBypassInProxy) {
            bypass += ZeroTierClient().currentBypassCidrs()
        }
        bypass += state.settings.customBypassCidrs

        val payload = JSONObject().apply {
            put("profile_id", active.id)
            put("profile_yaml", yaml)
            put("subscription", active.isSubscription)
            put("overrides", state.settings.toDaemonOverrideJson())
            put("policy", resolved.policyJson)
            put("application_uids", JSONArray(resolved.applicationUids))
            put("exempt_uids", JSONArray(resolved.exemptUids))
            put("firewall_blocked_uids", JSONArray(firewallBlockedUids))
            put("bypass_networks", JSONArray(bypass.distinct()))
        }
        StartPayloadResult(payload = payload, warnings = resolved.warnings)
    }
}
