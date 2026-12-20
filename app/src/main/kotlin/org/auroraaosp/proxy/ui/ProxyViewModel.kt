// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.ui

import android.app.Application
import android.util.Log
import android.os.Build
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import java.io.IOException
import java.security.cert.CertificateException
import javax.net.ssl.SSLException
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.auroraaosp.proxy.data.DaemonClient
import org.auroraaosp.proxy.data.FirewallPolicyBridge
import org.auroraaosp.proxy.data.PackageUidResolver
import org.auroraaosp.proxy.data.ProxyRepository
import org.auroraaosp.proxy.account.*
import org.auroraaosp.proxy.data.ZeroTierClient
import org.auroraaosp.proxy.service.ProfileSync
import org.auroraaosp.proxy.model.*
import org.json.JSONObject
import org.prismengine.runtime.PackSnapshot
import org.prismengine.runtime.PrismThemePublication

data class ProxyUiState(
    val themeSnapshot: PackSnapshot = PackSnapshot(),
    val status: DaemonStatus = DaemonStatus(),
    val busy: Boolean = false,
    val toast: String? = null,
    // Persisted state
    val profiles: List<ProfileItem> = emptyList(),
    val activeProfileId: String = "",
    val settings: FlClashSettings = FlClashSettings(),
    val appPolicy: AppPolicyConfig = AppPolicyConfig(),
    val webDav: WebDavConfig = WebDavConfig(),
    // Runtime core state
    val groups: List<ProxyGroupInfo> = emptyList(),
    val nodes: Map<String, ProxyNodeInfo> = emptyMap(),
    val selectedGroupName: String = "",
    val testingGroup: Boolean = false,
    val trafficHistory: List<TrafficSample> = List(36) { TrafficSample(0L, 0L) },
    val totalUpload: Long = 0L,
    val totalDownload: Long = 0L,
    val memoryBytes: Long = 0L,
    val connections: List<ConnectionItem> = emptyList(),
    val rules: List<RuleItem> = emptyList(),
    val providers: List<ProviderItem> = emptyList(),
    val logs: List<LogLine> = emptyList(),
    val externalIpInfo: String = "",
    val checkingIp: Boolean = false,
    // Installed apps & VoltageOS system firewall state
    val installedApps: List<InstalledAppInfo> = emptyList(),
    val loadingApps: Boolean = false,
    val firewallStates: Map<Int, AppFirewallState> = emptyMap(),
    val firewallGlobal: FirewallGlobalState = FirewallGlobalState(),
    val focusUid: Int? = null,
    val openAppsSectionNonce: Int = 0,
    // ZeroTier system node
    val zeroTier: ZeroTierSettings = ZeroTierSettings(),
    val zeroTierStatus: ZeroTierRuntimeStatus = ZeroTierRuntimeStatus(),
    val zeroTierProbeResult: String = "",
    val account: ZeroTierAccountState = ZeroTierAccountState(),
)

class ProxyViewModel(private val app: Application) : AndroidViewModel(app) {

    private val daemon = DaemonClient()
    private val repo = ProxyRepository(app)
    private val resolver = PackageUidResolver(app)
    private val firewall = FirewallPolicyBridge(app)
    private val zeroTierClient = ZeroTierClient()
    private val accountStore = AccountStore(app)
    private val accountClient = ZeroTierAccountClient(zeroTierClient)

    private val _state = MutableStateFlow(ProxyUiState())
    val state = _state.asStateFlow()

    private var streamJobs: List<Job> = emptyList()
    private var pollJob: Job? = null
    private var inForeground: Boolean = false

    init {
        // 1. Observe system Prism theme pack (defaults to BaselineMd3eArchetype when null).
        viewModelScope.launch {
            PrismThemePublication.observe(app).collect { snap ->
                _state.update { it.copy(themeSnapshot = snap) }
            }
        }
        // 2. Load local persisted profiles, overrides, app policy, installed apps, and firewall state.
        viewModelScope.launch {
            val persisted = withContext(Dispatchers.IO) { repo.loadState() }
            _state.update {
                it.copy(
                    profiles = persisted.profiles,
                    activeProfileId = persisted.activeProfileId,
                    settings = persisted.settings,
                    appPolicy = persisted.appPolicy,
                    webDav = persisted.webDav,
                    zeroTier = persisted.zeroTier,
                )
            }
            val syncPrefs = app.getSharedPreferences("profile_sync", Context.MODE_PRIVATE)
            val backgroundSyncError = syncPrefs.getString("last_error", "").orEmpty()
            if (backgroundSyncError.isNotBlank()) {
                showToast("后台订阅同步失败：\n$backgroundSyncError")
                syncPrefs.edit().remove("last_error").apply()
            }
            refreshInstalledApps()
            refreshFirewallState()
            refreshDaemonStatus(syncRuntime = true)
            refreshZeroTierStatus()
            _state.update { it.copy(account = accountStore.snapshot()) }
            restoreAccountConfigQuietly()
        }
    }

    fun requestOpenFirewallSection(uid: Int?) {
        _state.update {
            it.copy(
                focusUid = uid,
                openAppsSectionNonce = it.openAppsSectionNonce + 1,
            )
        }
        refreshFirewallState()
    }

    fun clearFocusUid() {
        _state.update { it.copy(focusUid = null) }
    }

    fun refreshFirewallState() {
        viewModelScope.launch {
            val (uidPolicies, global) = withContext(Dispatchers.IO) {
                firewall.loadRestrictedUidPolicies() to firewall.readGlobalState()
            }
            _state.update {
                it.copy(
                    firewallStates = uidPolicies,
                    firewallGlobal = global,
                )
            }
        }
    }

    fun updateAppFirewall(uid: Int, transform: (AppFirewallState) -> AppFirewallState) {
        viewModelScope.launch {
            val prev = _state.value.firewallStates[uid] ?: AppFirewallState()
            val desired = transform(prev)
            val result = withContext(Dispatchers.IO) { firewall.updateUidPolicy(uid, desired) }
            result.onSuccess { actual ->
                _state.update { s ->
                    val nextMap = s.firewallStates.toMutableMap()
                    if (actual.hasAnyRestriction) nextMap[uid] = actual else nextMap.remove(uid)
                    s.copy(firewallStates = nextMap)
                }
                if (prev.blockAll != actual.blockAll && _state.value.status.isRunning) {
                    refreshDaemonRoutingQuietly()
                }
            }.onFailure { e ->
                showToast("更新系统防火墙策略失败：${e.message}")
            }
        }
    }

    fun setRestrictNewApps(enabled: Boolean) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { firewall.setRestrictNewApps(enabled) }
            res.onSuccess {
                _state.update { it.copy(firewallGlobal = it.firewallGlobal.copy(restrictNewApps = enabled)) }
                showToast(if (enabled) "新装应用将默认禁止联网" else "新装应用将默认允许联网")
            }.onFailure { e ->
                showToast("设置失败：${e.message}")
            }
        }
    }

    fun setCleartextPolicy(policy: Int) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { firewall.setCleartextPolicy(policy) }
            res.onSuccess {
                _state.update { it.copy(firewallGlobal = it.firewallGlobal.copy(cleartextPolicy = policy)) }
                val label = when (policy) {
                    FirewallPolicyBridge.CLEARTEXT_LOG -> "仅记录明文流量"
                    FirewallPolicyBridge.CLEARTEXT_REJECT -> "已阻断全局非 TLS 明文流量"
                    else -> "已关闭全局明文流量限制"
                }
                showToast(label)
            }.onFailure { e ->
                showToast("设置失败：${e.message}")
            }
        }
    }

    fun setTrackerShieldMode(mode: Int) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { firewall.setTrackerShieldMode(mode) }
            res.onSuccess {
                val refreshed = withContext(Dispatchers.IO) { firewall.readTrackerShieldStatus() }
                _state.update { it.copy(firewallGlobal = it.firewallGlobal.copy(trackerShield = refreshed)) }
                showToast("Tracker Shield 已切换为：${refreshed.modeLabel}")
            }.onFailure { e ->
                showToast("切换 Tracker Shield 失败：${e.message}")
            }
        }
    }

    fun openTrackerShieldDashboard() {
        runCatching {
            app.startActivity(firewall.buildTrackerShieldDashboardIntent())
        }.onFailure { e ->
            showToast("无法打开追踪器防护面板：${e.message}")
        }
    }

    fun onForegroundChanged(foreground: Boolean) {
        if (inForeground == foreground) return
        inForeground = foreground
        if (foreground) {
            pollJob?.cancel()
            pollJob = viewModelScope.launch {
                while (isActive && inForeground) {
                    delay(2_500)
                    refreshDaemonStatus(syncRuntime = false)
                    refreshZeroTierStatus()
                    if (_state.value.status.isRunning) {
                        refreshConnectionsQuiet()
                    }
                }
            }
            refreshFirewallState()
            refreshDaemonStatus(syncRuntime = true)
            refreshZeroTierStatus()
        } else {
            pollJob?.cancel()
            pollJob = null
            stopCoreStreams(resetUi = false)
        }
    }

    fun clearToast() {
        _state.update { it.copy(toast = null) }
    }

    private fun showToast(msg: String) {
        _state.update { it.copy(toast = msg) }
    }

    private fun persistCurrent() {
        val s = _state.value
        val persisted = ProxyRepository.PersistedState(
            profiles = s.profiles,
            activeProfileId = s.activeProfileId,
            settings = s.settings,
            appPolicy = s.appPolicy,
            webDav = s.webDav,
            zeroTier = s.zeroTier,
        )
        viewModelScope.launch(Dispatchers.IO) { repo.saveState(persisted) }
    }

    fun refreshInstalledApps() {
        viewModelScope.launch {
            _state.update { it.copy(loadingApps = true) }
            val list = withContext(Dispatchers.IO) { resolver.listInstalledApps() }
            _state.update { it.copy(installedApps = list, loadingApps = false) }
        }
    }

    fun refreshDaemonStatus(syncRuntime: Boolean = true) {
        viewModelScope.launch {
            val status = daemon.getStatus()
            val wasRunning = _state.value.status.isRunning
            _state.update { it.copy(status = status) }
            if (status.isRunning && (!wasRunning || syncRuntime || (inForeground && streamJobs.isEmpty()))) {
                if (inForeground) {
                    startCoreStreams()
                }
                refreshProxies()
                refreshRulesAndProviders()
                refreshConnectionsQuiet()
            } else if (!status.isRunning) {
                if (wasRunning) {
                    stopCoreStreams(resetUi = false)
                }
                if (_state.value.groups.isEmpty() || wasRunning) {
                    loadOfflineProxies()
                }
            }
        }
    }

    private fun launchReconnectingStream(path: String, onMessage: (String) -> Unit): Job {
        return viewModelScope.launch {
            var backoffMs = 1_000L
            while (isActive && inForeground && _state.value.status.isRunning) {
                var receivedAny = false
                daemon.streamWebSocket(path)
                    .catch { /* socket closed or interrupted; reconnect with backoff */ }
                    .collect { msg ->
                        receivedAny = true
                        backoffMs = 1_000L
                        onMessage(msg)
                    }
                if (!isActive || !inForeground || !_state.value.status.isRunning) break
                if (receivedAny) {
                    delay(1_000L)
                } else {
                    delay(backoffMs)
                    backoffMs = (backoffMs * 2).coerceAtMost(15_000L)
                }
            }
        }
    }

    private fun startCoreStreams() {
        if (!inForeground) return
        stopCoreStreams(resetUi = false)
        val trafficJob = launchReconnectingStream("/v1/core/traffic") { msg ->
            runCatching {
                val o = JSONObject(msg)
                val sample = TrafficSample(o.optLong("up", 0L), o.optLong("down", 0L))
                _state.update { s ->
                    val next = (s.trafficHistory + sample).takeLast(48)
                    s.copy(trafficHistory = next)
                }
            }
        }
        val memoryJob = launchReconnectingStream("/v1/core/memory") { msg ->
            runCatching {
                val mem = JSONObject(msg).optLong("inuse", 0L)
                _state.update { it.copy(memoryBytes = mem) }
            }
        }
        val logLevel = _state.value.settings.logLevel.ifBlank { "info" }
        val logsJob = launchReconnectingStream("/v1/core/logs?level=$logLevel") { msg ->
            runCatching {
                val o = JSONObject(msg)
                val entry = LogLine(
                    timestamp = System.currentTimeMillis(),
                    level = o.optString("type", "info"),
                    payload = o.optString("payload", msg),
                )
                _state.update { s ->
                    s.copy(logs = (s.logs + entry).takeLast(400))
                }
            }
        }
        streamJobs = listOf(trafficJob, memoryJob, logsJob)
    }

    private fun stopCoreStreams(resetUi: Boolean = true) {
        streamJobs.forEach { it.cancel() }
        streamJobs = emptyList()
        if (resetUi) {
            _state.update {
                it.copy(
                    trafficHistory = List(36) { TrafficSample(0L, 0L) },
                    memoryBytes = 0L,
                    connections = emptyList(),
                )
            }
        }
    }

    private fun formatToastWithWarnings(base: String, warnings: List<String>): String {
        if (warnings.isEmpty()) return base
        val suffix = warnings.take(2).joinToString("；")
        return "$base（提示：$suffix）"
    }

    fun toggleProxy() {
        viewModelScope.launch {
            if (_state.value.busy) return@launch
            _state.update { it.copy(busy = true) }
            try {
                if (_state.value.status.isRunning) {
                    daemon.stop()
                        .onSuccess { st ->
                            stopCoreStreams(resetUi = true)
                            _state.update { it.copy(status = st, toast = "系统透明代理已关闭") }
                        }
                        .onFailure { e -> showToast("关闭失败：${e.message}") }
                } else {
                    val persisted = currentPersisted()
                    val payload = withContext(Dispatchers.IO) {
                        repo.buildStartRequestPayload(persisted, resolver)
                    }
                    payload.onFailure { e -> showToast(e.message ?: "无法构建启动参数") }
                        .onSuccess { res ->
                            daemon.start(res.payload)
                                .onSuccess { st ->
                                    _state.update {
                                        it.copy(
                                            status = st,
                                            toast = formatToastWithWarnings("无感透明代理已启动", res.warnings),
                                        )
                                    }
                                    if (inForeground) startCoreStreams()
                                    refreshProxies()
                                    refreshRulesAndProviders()
                                }
                                .onFailure { e -> showToast("启动失败：${e.message}") }
                        }
                }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun switchMode(mode: String) {
        updateSettings(reloadCore = false) { it.copy(mode = mode) }
        if (_state.value.status.isRunning) {
            viewModelScope.launch {
                daemon.patchCoreConfig(JSONObject().put("mode", mode))
                    .onSuccess { showToast("已切换模式：$mode") }
                    .onFailure { e -> showToast("切换失败：${e.message}") }
            }
        }
    }

    fun refreshProxies() {
        viewModelScope.launch {
            daemon.getProxies()
                .onSuccess { (groups, nodes) ->
                    _state.update { s ->
                        val chosen = s.selectedGroupName.takeIf { name -> groups.any { it.name == name } }
                            ?: groups.firstOrNull()?.name.orEmpty()
                        s.copy(groups = groups, nodes = nodes, selectedGroupName = chosen)
                    }
                }
                .onFailure {
                    if (!_state.value.status.isRunning) {
                        loadOfflineProxies()
                    }
                }
        }
    }

    fun loadOfflineProxies() {
        val activeId = _state.value.activeProfileId
        if (activeId.isBlank()) return
        val profile = _state.value.profiles.find { it.id == activeId }
        viewModelScope.launch {
            val yaml = withContext(Dispatchers.IO) { repo.readProfileContent(activeId) }
            if (yaml.isBlank()) return@launch
            daemon.inspectProfile(yaml, profile?.isSubscription == true)
                .onSuccess { json ->
                    val (groups, nodes) = daemon.parseOfflineProxies(json)
                    if (groups.isNotEmpty() || nodes.isNotEmpty()) {
                        _state.update { s ->
                            val chosen = s.selectedGroupName.takeIf { name -> groups.any { it.name == name } }
                                ?: groups.firstOrNull()?.name.orEmpty()
                            s.copy(groups = groups, nodes = nodes, selectedGroupName = chosen)
                        }
                    }
                }
        }
    }

    fun selectGroupTab(groupName: String) {
        _state.update { it.copy(selectedGroupName = groupName) }
    }

    fun selectProxyNode(groupName: String, nodeName: String) {
        viewModelScope.launch {
            daemon.selectProxy(groupName, nodeName)
                .onSuccess {
                    refreshProxies()
                    showToast("$groupName -> $nodeName")
                }
                .onFailure { e -> showToast("切换节点失败：${e.message}") }
        }
    }

    fun testGroupDelay(groupName: String) {
        if (_state.value.testingGroup) return
        viewModelScope.launch {
            _state.update { it.copy(testingGroup = true) }
            try {
                val url = _state.value.settings.testUrl
                val delays = daemon.testGroupDelay(groupName, url)
                _state.update { s ->
                    val updated = s.nodes.toMutableMap()
                    delays.forEach { (name, ms) ->
                        updated[name]?.let { n -> updated[name] = n.copy(delayMs = if (ms > 0) ms else -1) }
                    }
                    s.copy(nodes = updated)
                }
                refreshProxies()
            } finally {
                _state.update { it.copy(testingGroup = false) }
            }
        }
    }

    fun testSingleNodeDelay(nodeName: String) {
        viewModelScope.launch {
            val ms = daemon.testProxyDelay(nodeName, _state.value.settings.testUrl)
            _state.update { s ->
                val updated = s.nodes.toMutableMap()
                updated[nodeName]?.let { n -> updated[nodeName] = n.copy(delayMs = ms) }
                s.copy(nodes = updated)
            }
        }
    }

    fun importSubscriptionUrl(name: String, url: String) {
        val trimmedUrl = url.trim()
        if (trimmedUrl.isBlank()) {
            showToast("请输入有效的订阅链接")
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val fetched = repo.fetchSubscription(trimmedUrl).getOrElse {
                    showToast(it.message ?: "订阅下载失败")
                    return@launch
                }
                val id = repo.newProfileId()
                val summary = daemon.inspectProfile(fetched.content, false).getOrNull()
                withContext(Dispatchers.IO) { repo.writeProfileContent(id, fetched.content) }
                val finalName = name.trim().ifBlank { fetched.suggestedName ?: "订阅 $id" }
                val item = ProfileItem(
                    id = id,
                    name = finalName,
                    url = trimmedUrl,
                    isSubscription = false,
                    lastUpdatedMs = System.currentTimeMillis(),
                    uploadBytes = fetched.uploadBytes,
                    downloadBytes = fetched.downloadBytes,
                    totalBytes = fetched.totalBytes,
                    expireEpochSec = fetched.expireEpochSec,
                    proxyCount = summary?.optInt("proxy_count", 0) ?: 0,
                    groupCount = summary?.optInt("group_count", 0) ?: 0,
                    ruleCount = summary?.optInt("rule_count", 0) ?: 0,
                )
                _state.update { s ->
                    s.copy(
                        profiles = s.profiles + item,
                        activeProfileId = s.activeProfileId.ifBlank { id },
                        toast = "已导入配置：$finalName",
                    )
                }
                persistCurrent()
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun importRawProfile(name: String, rawContent: String) {
        if (rawContent.isBlank()) {
            showToast("配置内容为空")
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val id = repo.newProfileId()
                val summary = daemon.inspectProfile(rawContent, false).getOrNull()
                withContext(Dispatchers.IO) { repo.writeProfileContent(id, rawContent) }
                val finalName = name.trim().ifBlank { "本地配置 $id" }
                val item = ProfileItem(
                    id = id,
                    name = finalName,
                    lastUpdatedMs = System.currentTimeMillis(),
                    proxyCount = summary?.optInt("proxy_count", 0) ?: 0,
                    groupCount = summary?.optInt("group_count", 0) ?: 0,
                    ruleCount = summary?.optInt("rule_count", 0) ?: 0,
                )
                _state.update { s ->
                    s.copy(
                        profiles = s.profiles + item,
                        activeProfileId = s.activeProfileId.ifBlank { id },
                        toast = "已导入配置：$finalName",
                    )
                }
                persistCurrent()
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun importFromClipboard() {
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val text = cm?.primaryClip?.getItemAt(0)?.coerceToText(app)?.toString()?.trim().orEmpty()
        if (text.isBlank()) {
            showToast("剪贴板为空")
            return
        }
        if (text.startsWith("http://") || text.startsWith("https://")) {
            importSubscriptionUrl("", text)
        } else {
            importRawProfile("剪贴板配置", text)
        }
    }

    fun refreshProfile(id: String) {
        val item = _state.value.profiles.find { it.id == id } ?: return
        if (item.url.isBlank()) {
            showToast("本地配置无订阅链接")
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val fetched = repo.fetchSubscription(item.url).getOrElse {
                    showToast(it.message ?: "更新失败")
                    return@launch
                }
                val overrides = _state.value.settings.toDaemonOverrideJson()
                // Validate before replacing the last known-good profile. A failed sync must
                // never stop the running core or destroy the user's working configuration.
                val validated = daemon.compilePreview(fetched.content, false, overrides).getOrElse {
                    showToast("同步失败，已保留旧配置：${it.message}")
                    return@launch
                }
                val oldContent = withContext(Dispatchers.IO) { repo.readProfileContent(id) }
                val oldCompiled = daemon.compilePreview(oldContent, false, overrides).getOrNull()
                val unchanged = oldCompiled != null && oldCompiled.trim() == validated.trim()
                val summary = daemon.inspectProfile(fetched.content, false).getOrNull()
                if (!unchanged) {
                    withContext(Dispatchers.IO) { repo.writeProfileContent(id, fetched.content) }
                    if (_state.value.status.isRunning && _state.value.activeProfileId == id) {
                        val req = JSONObject()
                            .put("profile_yaml", fetched.content)
                            .put("subscription", false)
                            .put("overrides", overrides)
                        val reload = daemon.reload(req)
                        if (reload.isFailure) {
                            withContext(Dispatchers.IO) { repo.writeProfileContent(id, oldContent) }
                            showToast("热重载失败，已保留旧配置：${reload.exceptionOrNull()?.message}")
                            return@launch
                        }
                    }
                }
                _state.update { s ->
                    s.copy(
                        profiles = s.profiles.map { p ->
                            if (p.id == id) p.copy(
                                lastUpdatedMs = System.currentTimeMillis(),
                                uploadBytes = fetched.uploadBytes,
                                downloadBytes = fetched.downloadBytes,
                                totalBytes = fetched.totalBytes,
                                expireEpochSec = fetched.expireEpochSec,
                                proxyCount = summary?.optInt("proxy_count", p.proxyCount) ?: p.proxyCount,
                                groupCount = summary?.optInt("group_count", p.groupCount) ?: p.groupCount,
                                ruleCount = summary?.optInt("rule_count", p.ruleCount) ?: p.ruleCount,
                            ) else p
                        },
                        toast = if (unchanged) "配置未变化，已跳过重载" else "已更新订阅：${item.name}",
                    )
                }
                persistCurrent()
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun syncAllProfiles() {
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val result = withContext(Dispatchers.IO) { ProfileSync.run(app) }
                val persisted = withContext(Dispatchers.IO) { repo.loadState() }
                val toastMsg = if (result.errors.isEmpty()) {
                    "已同步 ${result.updated} 个配置"
                } else {
                    "同步完成 ${result.updated} 个；失败 ${result.errors.size} 个（已保留旧配置）：${result.errors.first()}"
                }
                _state.update { s ->
                    s.copy(
                        profiles = persisted.profiles,
                        activeProfileId = persisted.activeProfileId,
                        toast = toastMsg,
                    )
                }
                if (_state.value.status.isRunning) {
                    refreshProxies()
                    refreshRulesAndProviders()
                }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun selectProfile(id: String) {
        _state.update { it.copy(activeProfileId = id) }
        persistCurrent()
        if (_state.value.status.isRunning) {
            reloadRunningCore()
        }
    }

    fun deleteProfile(id: String) {
        val wasActive = _state.value.activeProfileId == id
        val wasRunning = _state.value.status.isRunning
        var nextActive = ""
        _state.update { s ->
            val remaining = s.profiles.filterNot { it.id == id }
            nextActive = if (s.activeProfileId == id) remaining.firstOrNull()?.id.orEmpty() else s.activeProfileId
            s.copy(profiles = remaining, activeProfileId = nextActive, toast = "已删除配置")
        }
        persistCurrent()
        viewModelScope.launch {
            withContext(Dispatchers.IO) { repo.deleteProfileContent(id) }
            if (wasActive && wasRunning) {
                if (nextActive.isBlank()) {
                    daemon.stop()
                        .onSuccess { st ->
                            stopCoreStreams(resetUi = true)
                            _state.update { it.copy(status = st, toast = "已删除当前配置并停止代理") }
                        }
                        .onFailure { e -> showToast("已删除配置，但停止代理失败：${e.message}") }
                } else {
                    reloadRunningCore()
                }
            }
        }
    }

    suspend fun readProfileText(id: String): String = withContext(Dispatchers.IO) {
        repo.readProfileContent(id)
    }

    fun saveProfileText(id: String, content: String) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val overrides = _state.value.settings.toDaemonOverrideJson()
                val validated = daemon.compilePreview(content, false, overrides)
                if (validated.isFailure) {
                    showToast("配置校验失败，未保存：${validated.exceptionOrNull()?.message}")
                    return@launch
                }
                val oldContent = withContext(Dispatchers.IO) { repo.readProfileContent(id) }
                withContext(Dispatchers.IO) { repo.writeProfileContent(id, content) }
                if (_state.value.status.isRunning && _state.value.activeProfileId == id) {
                    val req = JSONObject()
                        .put("profile_yaml", content)
                        .put("subscription", false)
                        .put("overrides", overrides)
                    val reload = daemon.reload(req)
                    if (reload.isFailure) {
                        withContext(Dispatchers.IO) { repo.writeProfileContent(id, oldContent) }
                        showToast("热重载失败，已恢复旧配置：${reload.exceptionOrNull()?.message}")
                        return@launch
                    }
                    refreshProxies()
                    refreshRulesAndProviders()
                }
                val summary = daemon.inspectProfile(content, false).getOrNull()
                if (summary != null) {
                    _state.update { s ->
                        s.copy(
                            profiles = s.profiles.map { p ->
                                if (p.id == id) p.copy(
                                    proxyCount = summary.optInt("proxy_count", p.proxyCount),
                                    groupCount = summary.optInt("group_count", p.groupCount),
                                    ruleCount = summary.optInt("rule_count", p.ruleCount),
                                ) else p
                            },
                        )
                    }
                    persistCurrent()
                }
                showToast("配置已保存")
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun previewCompiledProfile(onResult: (String) -> Unit) {
        val activeId = _state.value.activeProfileId
        if (activeId.isBlank()) {
            showToast("请先选择配置")
            return
        }
        viewModelScope.launch {
            val raw = withContext(Dispatchers.IO) { repo.readProfileContent(activeId) }
            daemon.compilePreview(raw, false, _state.value.settings.toDaemonOverrideJson())
                .onSuccess { onResult(it) }
                .onFailure { showToast("编译预览失败：${it.message}") }
        }
    }

    fun updateSettings(reloadCore: Boolean = true, transform: (FlClashSettings) -> FlClashSettings) {
        var bypassChanged = false
        var dnsEnableChanged = false
        _state.update { s ->
            val next = transform(s.settings)
            bypassChanged = next.bypassLan != s.settings.bypassLan ||
                next.customBypassCidrs != s.settings.customBypassCidrs
            dnsEnableChanged = next.dns.enable != s.settings.dns.enable
            s.copy(settings = next)
        }
        persistCurrent()
        if (_state.value.status.isRunning) {
            if (dnsEnableChanged) {
                reloadRunningCore(refreshRoutingAfter = true)
            } else if (bypassChanged) {
                refreshDaemonRoutingQuietly()
            } else if (reloadCore) {
                reloadRunningCore()
            }
        }
    }

    fun setAppPolicyMode(mode: String) {
        _state.update { it.copy(appPolicy = it.appPolicy.copy(mode = mode)) }
        persistCurrent()
    }

    fun setAppAction(packageName: String, action: String?) {
        _state.update { s ->
            val next = s.appPolicy.packageActions.toMutableMap()
            if (action == null) next.remove(packageName) else next[packageName] = action
            s.copy(appPolicy = s.appPolicy.copy(packageActions = next))
        }
        persistCurrent()
    }

    fun applyAppPolicyNow() {
        if (!_state.value.status.isRunning) {
            showToast("分应用策略已保存，将在启动代理时生效")
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                val payload = withContext(Dispatchers.IO) {
                    repo.buildStartRequestPayload(currentPersisted(), resolver)
                }
                payload.onSuccess { res ->
                    daemon.refreshRouting(res.payload)
                        .onSuccess { st ->
                            _state.update {
                                it.copy(
                                    status = st,
                                    toast = formatToastWithWarnings("分应用透明路由已刷新生效", res.warnings),
                                )
                            }
                        }
                        .onFailure { showToast("应用策略失败：${it.message}") }
                }.onFailure { showToast(it.message ?: "策略解析失败") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    private fun refreshDaemonRoutingQuietly() {
        if (!_state.value.status.isRunning) return
        viewModelScope.launch {
            val payload = withContext(Dispatchers.IO) {
                repo.buildStartRequestPayload(currentPersisted(), resolver)
            }
            payload.onSuccess { res ->
                daemon.refreshRouting(res.payload).onSuccess { st ->
                    _state.update { it.copy(status = st) }
                }
            }
        }
    }

    private fun reloadRunningCore(refreshRoutingAfter: Boolean = false) {
        val activeId = _state.value.activeProfileId
        if (activeId.isBlank()) return
        viewModelScope.launch {
            val raw = withContext(Dispatchers.IO) { repo.readProfileContent(activeId) }
            val req = JSONObject()
                .put("profile_yaml", raw)
                .put("subscription", false)
                .put("overrides", _state.value.settings.toDaemonOverrideJson())
            daemon.reload(req)
                .onSuccess {
                    if (refreshRoutingAfter) {
                        refreshDaemonRoutingQuietly()
                    }
                    refreshProxies()
                    refreshRulesAndProviders()
                    showToast("核心配置已热重载")
                }
                .onFailure { showToast("热重载失败：${it.message}") }
        }
    }

    fun refreshConnectionsQuiet() {
        viewModelScope.launch {
            daemon.getConnections().onSuccess { (up, down, list) ->
                _state.update { it.copy(totalUpload = up, totalDownload = down, connections = list) }
            }
        }
    }

    fun closeConnection(id: String) {
        viewModelScope.launch {
            daemon.closeConnection(id).onSuccess { refreshConnectionsQuiet() }
        }
    }

    fun closeAllConnections() {
        viewModelScope.launch {
            daemon.closeAllConnections()
                .onSuccess {
                    refreshConnectionsQuiet()
                    showToast("已断开全部活跃连接")
                }
        }
    }

    fun clearLogs() {
        _state.update { it.copy(logs = emptyList()) }
    }

    fun refreshRulesAndProviders() {
        viewModelScope.launch {
            daemon.getRules().onSuccess { rules -> _state.update { it.copy(rules = rules) } }
            daemon.getProviders().onSuccess { provs -> _state.update { it.copy(providers = provs) } }
        }
    }

    fun updateProvider(item: ProviderItem) {
        viewModelScope.launch {
            daemon.updateProvider(item.kind, item.name)
                .onSuccess {
                    refreshRulesAndProviders()
                    refreshProxies()
                    showToast("已更新提供者：${item.name}")
                }
                .onFailure { showToast("更新失败：${it.message}") }
        }
    }

    fun upgradeGeo() {
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                daemon.upgradeGeo()
                    .onSuccess { showToast("GeoIP / GeoSite 资源已更新") }
                    .onFailure { showToast("Geo 更新失败：${it.message}") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun flushFakeIp() {
        viewModelScope.launch {
            daemon.flushFakeIp()
                .onSuccess { showToast("Fake-IP 缓存已清空") }
                .onFailure { showToast("清空失败：${it.message}") }
        }
    }

    fun checkExternalIp() {
        viewModelScope.launch {
            _state.update { it.copy(checkingIp = true) }
            repo.checkExternalIp()
                .onSuccess { info -> _state.update { it.copy(externalIpInfo = info, checkingIp = false) } }
                .onFailure { e -> _state.update { it.copy(externalIpInfo = "检测失败：${e.message}", checkingIp = false) } }
        }
    }

    fun recoverRouting() {
        viewModelScope.launch {
            daemon.recover()
                .onSuccess {
                    refreshDaemonStatus(syncRuntime = false)
                    showToast("已完成路由租约恢复与清理")
                }
                .onFailure { showToast("恢复失败：${it.message}") }
        }
    }

    fun updateWebDav(transform: (WebDavConfig) -> WebDavConfig) {
        _state.update { it.copy(webDav = transform(it.webDav)) }
        persistCurrent()
    }

    suspend fun exportBackupJson(): String = withContext(Dispatchers.IO) {
        repo.exportBackupJson(currentPersisted())
    }

    fun importBackupJson(raw: String) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { repo.importBackupJson(raw) }
            res.onSuccess { restored ->
                _state.update {
                    it.copy(
                        profiles = restored.profiles,
                        activeProfileId = restored.activeProfileId,
                        settings = restored.settings,
                        appPolicy = restored.appPolicy,
                        zeroTier = restored.zeroTier,
                        toast = "已恢复本地备份（${restored.profiles.size} 个配置）",
                    )
                }
            }.onFailure { showToast("恢复失败：${it.message}") }
        }
    }

    fun uploadWebDavBackup() {
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                repo.uploadWebDavBackup(_state.value.webDav, currentPersisted())
                    .onSuccess { showToast("已备份到 WebDAV") }
                    .onFailure { showToast(it.message ?: "WebDAV 上传失败") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun downloadWebDavBackup() {
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                repo.downloadWebDavBackup(_state.value.webDav)
                    .onSuccess { restored ->
                        _state.update {
                            it.copy(
                                profiles = restored.profiles,
                                activeProfileId = restored.activeProfileId,
                                settings = restored.settings,
                                appPolicy = restored.appPolicy,
                                zeroTier = restored.zeroTier,
                                toast = "已从 WebDAV 恢复备份",
                            )
                        }
                    }
                    .onFailure { showToast(it.message ?: "WebDAV 恢复失败") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun copyToClipboard(label: String, text: String) {
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText(label, text))
        showToast("已复制 $label")
    }

    // --- ZeroTier system node actions ---

    fun refreshZeroTierStatus() {
        viewModelScope.launch {
            val prevStatus = _state.value.zeroTierStatus
            val activeId = _state.value.zeroTier.activeNetworkId
            val status = zeroTierClient.getStatus(activeId)
            _state.update { it.copy(zeroTierStatus = status) }
            if (prevStatus.serviceAvailable &&
                status.bypassCidrs != prevStatus.bypassCidrs &&
                _state.value.status.isRunning &&
                _state.value.zeroTier.autoBypassInProxy
            ) {
                refreshDaemonRoutingQuietly()
            }
        }
    }

    fun toggleZeroTier() {
        val ztStatus = _state.value.zeroTierStatus
        if (ztStatus.isActive) {
            disconnectZeroTier()
        } else {
            val cfg = _state.value.zeroTier
            val target = cfg.networks.find { it.networkId == cfg.activeNetworkId } ?: cfg.networks.firstOrNull()
            if (target == null) {
                showToast("请先添加一个 16 位 ZeroTier Network ID")
            } else {
                connectZeroTierNetwork(target)
            }
        }
    }

    fun connectZeroTierNetwork(item: ZeroTierNetworkItem) {
        viewModelScope.launch {
            _state.update { s ->
                s.copy(
                    busy = true,
                    zeroTier = s.zeroTier.copy(activeNetworkId = item.networkId),
                )
            }
            persistCurrent()
            try {
                zeroTierClient.start(item.networkId, item.allowGlobal)
                    .onSuccess {
                        showToast("ZeroTier 正在连接 ${item.name.ifBlank { item.networkId }}")
                        refreshZeroTierStatus()
                    }
                    .onFailure { e -> showToast("ZeroTier 连接失败：${e.message}") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun disconnectZeroTier() {
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                zeroTierClient.stop()
                    .onSuccess {
                        showToast("ZeroTier 已断开")
                        refreshZeroTierStatus()
                    }
                    .onFailure { e -> showToast("ZeroTier 断开失败：${e.message}") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }

    fun addZeroTierNetwork(networkId: String, name: String, allowGlobal: Boolean) {
        val clean = networkId.trim().lowercase()
        if (!ZeroTierClient.isValidNetworkId(clean)) {
            showToast("Network ID 必须是 16 位十六进制字符")
            return
        }
        val item = ZeroTierNetworkItem(clean, name.trim(), allowGlobal)
        _state.update { s ->
            val updated = s.zeroTier.networks.filterNot { it.networkId == clean } + item
            s.copy(
                zeroTier = s.zeroTier.copy(
                    networks = updated,
                    activeNetworkId = s.zeroTier.activeNetworkId.ifBlank { clean },
                ),
                toast = "已保存 ZeroTier 网络：$clean",
            )
        }
        persistCurrent()
    }

    fun deleteZeroTierNetwork(networkId: String) {
        _state.update { s ->
            val remaining = s.zeroTier.networks.filterNot { it.networkId == networkId }
            val nextActive = if (s.zeroTier.activeNetworkId == networkId) {
                remaining.firstOrNull()?.networkId.orEmpty()
            } else s.zeroTier.activeNetworkId
            s.copy(
                zeroTier = s.zeroTier.copy(networks = remaining, activeNetworkId = nextActive),
                toast = "已删除 ZeroTier 网络",
            )
        }
        persistCurrent()
    }

    fun toggleZeroTierAllowGlobal(networkId: String, allowGlobal: Boolean) {
        _state.update { s ->
            val updated = s.zeroTier.networks.map {
                if (it.networkId == networkId) it.copy(allowGlobal = allowGlobal) else it
            }
            s.copy(zeroTier = s.zeroTier.copy(networks = updated))
        }
        persistCurrent()
    }

    fun updateZeroTierSettings(transform: (ZeroTierSettings) -> ZeroTierSettings) {
        var autoBypassChanged = false
        _state.update { s ->
            val next = transform(s.zeroTier)
            autoBypassChanged = next.autoBypassInProxy != s.zeroTier.autoBypassInProxy
            s.copy(zeroTier = next)
        }
        persistCurrent()
        if (autoBypassChanged && _state.value.status.isRunning) {
            refreshDaemonRoutingQuietly()
        }
    }

    fun probeZeroTierRoute(ip: String) {
        viewModelScope.launch {
            _state.update { it.copy(zeroTierProbeResult = "正在探测 $ip …") }
            val res = zeroTierClient.checkRouteAndReachability(ip)
            _state.update {
                it.copy(zeroTierProbeResult = res.getOrElse { e -> "探测失败：${e.message}" })
            }
        }
    }

    fun backupZeroTierIdentityToClipboard() {
        viewModelScope.launch {
            zeroTierClient.readIdentity()
                .onSuccess { secret -> copyToClipboard("ZeroTier 节点身份密钥", secret) }
                .onFailure { e -> showToast(e.message ?: "读取身份失败") }
        }
    }

    fun restoreZeroTierIdentity(secret: String, replaceExisting: Boolean) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true) }
            try {
                if (_state.value.zeroTierStatus.isActive) {
                    zeroTierClient.stop()
                }
                zeroTierClient.installIdentity(secret, replaceExisting)
                    .onSuccess { nodeId ->
                        showToast("已导入 ZeroTier 身份（Node ID: $nodeId），重新连接后生效")
                        refreshZeroTierStatus()
                    }
                    .onFailure { e -> showToast("导入身份失败：${e.message}") }
            } finally {
                _state.update { it.copy(busy = false) }
            }
        }
    }


    // --- ZeroTier account server ---

    private fun restoreAccountConfigQuietly() {
        val config = accountStore.config ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val status = zeroTierClient.getStatus(config.networkId)
            val alreadyOnExpected = status.serviceAvailable &&
                (status.stateCode == 2 || status.stateCode == 1) &&
                (config.nodeId.isBlank() || status.nodeIdHex.equals(config.nodeId, ignoreCase = true)) &&
                (_state.value.zeroTier.activeNetworkId.isBlank() ||
                    _state.value.zeroTier.activeNetworkId.equals(config.networkId, ignoreCase = true))
            if (!alreadyOnExpected) {
                runCatching { accountClient.restore(config) }
            }
            refreshZeroTierStatus()
            val snapshot = accountStore.snapshot()
            _state.update { it.copy(account = snapshot) }
        }
    }

    private fun setAccountBusy(busy: Boolean, message: String? = null) {
        _state.update {
            it.copy(account = it.account.copy(busy = busy, message = message ?: it.account.message))
        }
    }

    private fun setAccountMessage(message: String) {
        Log.i("AuroraZTAccount", "account: $message")
        _state.update { it.copy(account = it.account.copy(busy = false, message = message)) }
    }

    private fun syncAccount(message: String = "") {
        _state.update { it.copy(account = accountStore.snapshot(message)) }
    }

    private fun applyAccountConfig(config: AccountZtConfig) {
        _state.update { s ->
            val networks = s.zeroTier.networks.filterNot { it.networkId == config.networkId } +
                ZeroTierNetworkItem(config.networkId, "Aurora 账户网络", config.allowGlobal)
            s.copy(
                zeroTier = s.zeroTier.copy(
                    networks = networks,
                    activeNetworkId = config.networkId,
                ),
            )
        }
        persistCurrent()
        refreshZeroTierStatus()
    }

    fun accountDetectAndJoin() {
        Log.i("AuroraZTAccount", "detect clicked busy=${_state.value.account.busy}")
        if (_state.value.account.busy) return
        setAccountBusy(true, "正在检测设备…")
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val ids = AccountDeviceIds.read(app)
                val publicKey = AccountDeviceKey.publicKeyBase64()
                val api = AccountApiClient(app, accountStore)
                val result = api.lookup(ids, publicKey)
                when (result.optString("status")) {
                    "registered" -> {
                        val config = AccountZtConfig.fromApi(result.getJSONObject("zerotier"))
                        accountStore.saveConfig(config)
                        result.optJSONObject("device")?.optString("id")
                            ?.takeIf { it.isNotBlank() }?.let { accountStore.saveDeviceId(it) }
                        accountClient.restore(config)
                        applyAccountConfig(config)
                        syncAccount("已恢复网络 ${config.networkId}")
                    }
                    "reauth_required" -> setAccountMessage("此设备已注册，但本机密钥已变化；请用账号密码登录恢复")
                    "unregistered" -> setAccountMessage("此设备尚未注册；请创建账号或登录已有账号")
                    else -> setAccountMessage("服务器返回未知状态")
                }
            } catch (failure: Exception) {
                setAccountMessage(accountError(failure))
            }
        }
    }

    fun accountRegister(username: String, password: String, networkId: String) {
        if (_state.value.account.busy) return
        if (username.trim().length !in 2..32) {
            setAccountMessage("用户名需要 2-32 个字符"); return
        }
        if (password.length < 8) {
            setAccountMessage("密码至少需要 8 个字符"); return
        }
        if (!ZeroTierClient.isValidNetworkId(networkId)) {
            setAccountMessage("Network ID 必须是 16 位十六进制"); return
        }
        setAccountBusy(true, "正在加入网络并生成节点身份…")
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val ids = AccountDeviceIds.read(app)
                val publicKey = AccountDeviceKey.publicKeyBase64()
                val config = accountClient.generateConfig(networkId)
                setAccountBusy(true, "正在向服务器注册…")
                val api = AccountApiClient(app, accountStore)
                val result = api.register(
                    username.trim(), password, ids, Build.MODEL.orEmpty(), publicKey, config,
                )
                val account = result.optJSONObject("account")
                val device = result.optJSONObject("device")
                accountStore.saveConfig(config)
                accountStore.saveSession(
                    result.optString("session"),
                    account?.optString("username") ?: username.trim(),
                    account?.optInt("device_count", 1) ?: 1,
                    account?.optInt("max_devices", 10) ?: 10,
                    device?.optString("id").orEmpty(),
                )
                applyAccountConfig(config)
                syncAccount("注册成功，已加入网络 ${config.networkId}")
            } catch (failure: Exception) {
                setAccountMessage(accountError(failure))
            }
        }
    }

    fun accountLogin(username: String, password: String, networkId: String) {
        if (_state.value.account.busy) return
        if (username.trim().length !in 2..32) {
            setAccountMessage("用户名需要 2-32 个字符"); return
        }
        if (password.length < 8) {
            setAccountMessage("密码至少需要 8 个字符"); return
        }
        setAccountBusy(true, "正在登录…")
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val ids = AccountDeviceIds.read(app)
                val publicKey = AccountDeviceKey.publicKeyBase64()
                val api = AccountApiClient(app, accountStore)
                val result = api.login(username.trim(), password, ids, publicKey)
                when (result.optString("status")) {
                    "registered" -> {
                        val config = AccountZtConfig.fromApi(result.getJSONObject("zerotier"))
                        accountClient.restore(config)
                        val account = result.optJSONObject("account")
                        val device = result.optJSONObject("device")
                        accountStore.saveConfig(config)
                        accountStore.saveSession(
                            result.optString("session"),
                            account?.optString("username") ?: username.trim(),
                            account?.optInt("device_count", 1) ?: 1,
                            account?.optInt("max_devices", 10) ?: 10,
                            device?.optString("id").orEmpty(),
                        )
                        applyAccountConfig(config)
                        syncAccount("已恢复并加入网络 ${config.networkId}")
                    }
                    "device_unregistered" -> {
                        if (!ZeroTierClient.isValidNetworkId(networkId)) {
                            setAccountMessage("添加此设备需要 16 位 Network ID"); return@launch
                        }
                        setAccountBusy(true, "正在加入网络…")
                        val config = accountClient.generateConfig(networkId)
                        val session = result.optString("session")
                        val added = api.addDevice(
                            session, ids, Build.MODEL.orEmpty(), publicKey, config,
                        )
                        val account = added.optJSONObject("account")
                        val device = added.optJSONObject("device")
                        accountStore.saveConfig(config)
                        accountStore.saveSession(
                            session,
                            account?.optString("username") ?: username.trim(),
                            account?.optInt("device_count", 1) ?: 1,
                            account?.optInt("max_devices", 10) ?: 10,
                            device?.optString("id").orEmpty(),
                        )
                        applyAccountConfig(config)
                        syncAccount("已添加并加入网络 ${config.networkId}")
                    }
                    "device_limit_reached" -> setAccountMessage("账号已达到 10 台设备上限")
                    else -> setAccountMessage("无法识别服务器返回状态")
                }
            } catch (failure: Exception) {
                setAccountMessage(accountError(failure))
            }
        }
    }

    fun accountRestore() {
        val config = accountStore.config
        if (config == null) {
            setAccountMessage("本地没有账号网络配置；请先检测或登录")
            return
        }
        if (_state.value.account.busy) return
        setAccountBusy(true, "正在恢复 ZeroTier 身份…")
        viewModelScope.launch(Dispatchers.IO) {
            try {
                accountClient.restore(config)
                applyAccountConfig(config)
                syncAccount("已恢复网络 ${config.networkId}")
            } catch (failure: Exception) {
                setAccountMessage(accountError(failure))
            }
        }
    }

    fun accountLogout() {
        val session = accountStore.session
        val config = accountStore.config
        viewModelScope.launch(Dispatchers.IO) {
            if (session.isNotBlank()) runCatching { AccountApiClient(app, accountStore).logout(session) }
            accountStore.clearSessionAndConfig()
            if (config != null) {
                runCatching { zeroTierClient.stop() }
                removeAccountNetwork(config.networkId)
            }
            syncAccount("已退出账号")
        }
    }

    fun accountDeleteDevice() {
        val session = accountStore.session
        val deviceId = accountStore.deviceId
        val config = accountStore.config
        if (session.isBlank() || deviceId.isBlank()) {
            setAccountMessage("没有可删除的设备记录"); return
        }
        if (_state.value.account.busy) return
        setAccountBusy(true, "正在删除设备…")
        viewModelScope.launch(Dispatchers.IO) {
            try {
                AccountApiClient(app, accountStore).deleteDevice(session, deviceId)
                accountStore.clearSessionAndConfig()
                if (config != null) {
                    runCatching { zeroTierClient.stop() }
                    removeAccountNetwork(config.networkId)
                }
                syncAccount("已删除本设备")
            } catch (failure: Exception) {
                setAccountMessage(accountError(failure))
            }
        }
    }

    private fun removeAccountNetwork(networkId: String) {
        _state.update { s ->
            val networks = s.zeroTier.networks.filterNot { it.networkId == networkId }
            s.copy(
                zeroTier = s.zeroTier.copy(
                    networks = networks,
                    activeNetworkId = if (s.zeroTier.activeNetworkId == networkId) "" else s.zeroTier.activeNetworkId,
                ),
            )
        }
        persistCurrent()
        refreshZeroTierStatus()
    }

    private fun accountError(failure: Throwable): String {
        Log.w("AuroraZTAccount", "account failure: ${failure.javaClass.name}: ${failure.message}")
        return when (failure) {
        is AccountIdsException -> if (failure.message == "permission") {
            "需要电话状态权限才能读取 IMEI 和序列号"
        } else {
            "无法读取 IMEI 和序列号"
        }
        is AccountApiException -> when (failure.code) {
            "reauth_required" -> "此设备已注册但本机密钥变化，请用账号密码恢复"
            "unregistered" -> "此设备尚未注册"
            "no_network" -> "请填写 Network ID"
            "no_server" -> "服务器地址无效"
            "tls_mismatch" -> "TLS 证书指纹不匹配"
            "invalid_credentials", "unauthorized" -> "用户名或密码错误"
            "device_conflict" -> "本机识别码已绑定到其他账号"
            "account_exists" -> "用户名已存在，请改用登录"
            "device_limit_reached" -> "账号已达到 10 台设备上限"
            "bad_envelope", "too_large" -> "服务器响应无效"
            else -> if (failure.code.startsWith("http_")) "服务器返回 ${failure.code}" else failure.code
        }
        is SecurityException -> "服务器响应签名校验失败"
        is SSLException, is CertificateException -> "TLS 证书校验失败"
        is IOException -> "网络错误：${failure.message.orEmpty()}"
        else -> failure.message ?: "操作失败"
        }
    }

    private fun currentPersisted(): ProxyRepository.PersistedState {
        val s = _state.value
        return ProxyRepository.PersistedState(
            profiles = s.profiles,
            activeProfileId = s.activeProfileId,
            settings = s.settings,
            appPolicy = s.appPolicy,
            webDav = s.webDav,
            zeroTier = s.zeroTier,
        )
    }

    override fun onCleared() {
        pollJob?.cancel()
        stopCoreStreams()
        super.onCleared()
    }
}
