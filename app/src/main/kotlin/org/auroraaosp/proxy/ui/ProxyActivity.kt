// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.auroraaosp.proxy.model.ProfileItem
import org.auroraaosp.proxy.service.ProfileSyncScheduler
import org.prismengine.core.*
import org.prismengine.runtime.archetype

class ProxyActivity : ComponentActivity() {
    companion object {
        const val ACTION_FIREWALL = "org.auroraaosp.proxy.ACTION_FIREWALL"
    }

    private lateinit var model: ProxyViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ProfileSyncScheduler.schedule(this)
        enableEdgeToEdge()
        model = ViewModelProvider(this)[ProxyViewModel::class.java]
        handleIncomingIntent(intent)
        setContent {
            val state by model.state.collectAsStateWithLifecycle()
            AuroraProxyApp(model, state)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        val uid = intent.getIntExtra(Intent.EXTRA_UID, -1)
        if (intent.action == ACTION_FIREWALL || uid >= 0) {
            model.requestOpenFirewallSection(if (uid >= 0) uid else null)
        }
    }

    override fun onStart() {
        super.onStart()
        model.onForegroundChanged(true)
    }

    override fun onStop() {
        model.onForegroundChanged(false)
        super.onStop()
    }
}

@Composable
private fun AuroraProxyApp(model: ProxyViewModel, state: ProxyUiState) {
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val packageName = context.packageName
    val archetype = remember(state.themeSnapshot.pack, packageName) {
        state.themeSnapshot.archetype(packageName)
    }

    val phonePermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(Unit) {
        if (context.checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            phonePermissionLauncher.launch(Manifest.permission.READ_PHONE_STATE)
        }
    }

    var selectedSection by rememberSaveable { mutableStateOf("dashboard") }
    LaunchedEffect(state.openAppsSectionNonce) {
        if (state.openAppsSectionNonce > 0) {
            selectedSection = "apps"
        }
    }

    var overlay by remember { mutableStateOf<PrismOverlay?>(null) }
    val dismiss: () -> Unit = remember { { overlay = null } }

    // Custom multi-line dialogs (YAML editor / Subscription URL import / ZeroTier)
    var editingProfile by remember { mutableStateOf<Pair<ProfileItem, String>?>(null) }
    var showUrlDialog by remember { mutableStateOf(false) }
    var showAddZeroTierDialog by remember { mutableStateOf(false) }
    var showRestoreZtIdentityDialog by remember { mutableStateOf(false) }

    // File pickers for local YAML import & JSON backup export/import
    val importYamlLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            coroutineScope.launch {
                val text = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
                    }.getOrDefault("")
                }
                if (text.isNotBlank()) model.importRawProfile("导入文件", text)
            }
        }
    }
    val exportBackupLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) {
            coroutineScope.launch {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val json = model.exportBackupJson()
                        context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(json) }
                    }
                }
            }
        }
    }
    val importBackupLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            coroutineScope.launch {
                val text = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
                    }.getOrDefault("")
                }
                if (text.isNotBlank()) model.importBackupJson(text)
            }
        }
    }

    val restrictedAppCount = remember(state.firewallStates) {
        state.firewallStates.values.count { it.hasAnyRestriction }
    }

    // 1. Dashboard Section
    val dashboardSection = PrismSection(
        id = "dashboard",
        title = "仪表盘",
        icon = "◈",
        collections = listOf(
            PrismCollection(
                "hero", null,
                listOf(
                    PrismNode.Custom(NodeLabel("hero", "代理状态")) {
                        DashboardHeroCard(state = state, onToggle = model::toggleProxy)
                    },
                ),
            ),
            PrismCollection(
                "traffic", "实时流量与资源",
                listOf(
                    PrismNode.Custom(NodeLabel("speed-chart", "实时速率")) {
                        TrafficSpeedChartCard(
                            samples = state.trafficHistory,
                            totalUp = state.totalUpload,
                            totalDown = state.totalDownload,
                            memoryBytes = state.memoryBytes,
                        )
                    },
                ),
            ),
            PrismCollection(
                "mode", "出站模式",
                listOf(
                    PrismNode.Custom(NodeLabel("outbound-mode", "出站模式")) {
                        OutboundModeCard(
                            currentMode = state.settings.mode,
                            onSelectMode = model::switchMode,
                        )
                    },
                ),
            ),
            PrismCollection(
                "quick", "快捷操作",
                buildList {
                    add(
                        PrismNode.Action(
                            NodeLabel(
                                "quick-firewall",
                                "系统防火墙与联网控制",
                                buildString {
                                    append("已限制 $restrictedAppCount 个应用")
                                    if (state.firewallGlobal.restrictNewApps) append(" · 新装默认断网")
                                    val ts = state.firewallGlobal.trackerShield
                                    if (ts.available) append(" · Tracker Shield ${ts.modeLabel}")
                                },
                                "⊘",
                            ),
                            invoke = { selectedSection = "apps" },
                            liveTile = LiveTileMeta(TileSpan.Banner),
                        )
                    )
                    add(
                        PrismNode.Toggle(
                            NodeLabel(
                                "quick-zt",
                                "ZeroTier 虚拟组网",
                                buildString {
                                    append(state.zeroTierStatus.stateLabel)
                                    val ip = state.zeroTierStatus.ipv4Addresses.firstOrNull()
                                    if (ip != null) append(" · $ip")
                                    else if (state.zeroTierStatus.nodeIdHex.isNotBlank()) append(" · ${state.zeroTierStatus.nodeIdHex}")
                                },
                                "❖",
                            ),
                            checked = state.zeroTierStatus.isActive,
                            onChange = { model.toggleZeroTier() },
                            onSecondaryDetail = { selectedSection = "apps" },
                            liveTile = LiveTileMeta(TileSpan.Banner),
                        )
                    )
                    add(
                        PrismNode.Action(
                            NodeLabel("ip-check", "网络与出口 IP 检测", state.externalIpInfo.ifBlank { "点击检测当前出口 IP 与归属地" }, "◎"),
                            invoke = { model.checkExternalIp() },
                            enabled = !state.checkingIp,
                            liveTile = LiveTileMeta(TileSpan.Banner),
                        )
                    )
                    state.groups.firstOrNull()?.let { primaryGroup ->
                        add(
                            PrismNode.Action(
                                NodeLabel("quick-group", "当前主策略组：${primaryGroup.name}", "当前节点：${primaryGroup.now}", "⇄"),
                                invoke = { selectedSection = "proxies" },
                                liveTile = LiveTileMeta(TileSpan.Wide),
                            )
                        )
                    }
                    state.toast?.let { msg ->
                        add(
                            PrismNode.Action(
                                NodeLabel("toast", "最近提示", msg, "ℹ"),
                                invoke = { model.clearToast() },
                                liveTile = LiveTileMeta(TileSpan.Banner),
                            )
                        )
                    }
                },
            ),
        ),
    )

    // 2. Proxies Section
    val proxiesSection = PrismSection(
        id = "proxies",
        title = "代理",
        icon = "⇄",
        collections = listOf(
            PrismCollection(
                "proxies-board", "策略组与节点",
                listOf(
                    PrismNode.Custom(NodeLabel("proxies", "节点列表")) {
                        ProxiesBoard(
                            state = state,
                            onSelectGroup = model::selectGroupTab,
                            onSelectNode = model::selectProxyNode,
                            onTestGroup = model::testGroupDelay,
                            onTestNode = model::testSingleNodeDelay,
                            onUpdateProvider = model::updateProvider,
                        )
                    },
                ),
            ),
        ),
    )

    // 3. Profiles & FlClash Overrides Section
    val profilesSection = PrismSection(
        id = "profiles",
        title = "配置",
        icon = "▤",
        collections = listOf(
            PrismCollection(
                "profile-sync", "订阅同步",
                listOf(
                    PrismNode.Action(
                        NodeLabel(
                            "sync-all-profiles",
                            "同步全部订阅",
                            "每小时自动检测一次；同步失败只报错，不会关闭代理或清除现有配置",
                            "↻",
                        ),
                        invoke = model::syncAllProfiles,
                    ),
                ),
            ),
            PrismCollection(
                "profile-list", "已导入订阅与配置",
                listOf(
                    PrismNode.Custom(NodeLabel("profiles", "配置列表")) {
                        ProfilesBoard(
                            profiles = state.profiles,
                            activeProfileId = state.activeProfileId,
                            onSelect = model::selectProfile,
                            onRefresh = model::refreshProfile,
                            onEdit = { item ->
                                coroutineScope.launch {
                                    val text = model.readProfileText(item.id)
                                    editingProfile = item to text
                                }
                            },
                            onDelete = model::deleteProfile,
                        )
                    },
                ),
            ),
            PrismCollection(
                "profile-import", "导入配置",
                listOf(
                    PrismNode.Action(
                        NodeLabel("add-url", "添加订阅链接 (URL)", "支持 Clash YAML 与 V2Ray/Base64 订阅", "＋"),
                        invoke = { showUrlDialog = true },
                    ),
                    PrismNode.Action(
                        NodeLabel("add-clip", "从剪贴板导入", "自动识别订阅链接或 YAML 文本", "↧"),
                        invoke = model::importFromClipboard,
                    ),
                    PrismNode.Action(
                        NodeLabel("add-file", "导入本地 YAML 文件", "从系统文件管理器选择 .yaml / .yml", "◫"),
                        invoke = { importYamlLauncher.launch(arrayOf("*/*")) },
                    ),
                ),
                role = CollectionRole.Commands,
            ),
            PrismCollection(
                "flclash-override", "FlClash 覆写 (Override)",
                listOf(
                    PrismNode.Action(
                        NodeLabel("ov-prepend", "前置规则覆写", "已配置 ${state.settings.prependRules.size} 条（每行一条规则）", "↑"),
                        invoke = {
                            overlay = PrismOverlay.TextInput(
                                "前置规则（换行分隔）",
                                state.settings.prependRules.joinToString("\n"),
                                onSave = { raw ->
                                    val rules = raw.lines().map { it.trim() }.filter { it.isNotBlank() }
                                    model.updateSettings { it.copy(prependRules = rules) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        },
                    ),
                    PrismNode.Action(
                        NodeLabel("ov-append", "后置规则覆写", "已配置 ${state.settings.appendRules.size} 条（插入在 MATCH 之前）", "↓"),
                        invoke = {
                            overlay = PrismOverlay.TextInput(
                                "后置规则（换行分隔）",
                                state.settings.appendRules.joinToString("\n"),
                                onSave = { raw ->
                                    val rules = raw.lines().map { it.trim() }.filter { it.isNotBlank() }
                                    model.updateSettings { it.copy(appendRules = rules) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        },
                    ),
                    PrismNode.Action(
                        NodeLabel("ov-disable", "禁用规则列表", "已禁用 ${state.settings.disabledRules.size} 条规则", "⊘"),
                        invoke = {
                            overlay = PrismOverlay.TextInput(
                                "禁用规则（精确匹配，换行分隔）",
                                state.settings.disabledRules.joinToString("\n"),
                                onSave = { raw ->
                                    val rules = raw.lines().map { it.trim() }.filter { it.isNotBlank() }
                                    model.updateSettings { it.copy(disabledRules = rules) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        },
                    ),
                    PrismNode.Action(
                        NodeLabel("ov-yaml", "YAML 深度合并覆写", if (state.settings.yamlMerge.isBlank()) "未配置" else "已配置 ${state.settings.yamlMerge.lines().size} 行", "≡"),
                        invoke = {
                            overlay = PrismOverlay.TextInput(
                                "YAML Merge 覆写片段",
                                state.settings.yamlMerge,
                                onSave = { raw ->
                                    model.updateSettings { it.copy(yamlMerge = raw) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        },
                    ),
                    PrismNode.Action(
                        NodeLabel("ov-preview", "编译校验并预览生效配置", "验证当前配置 + 覆写后的完整 Mihomo YAML", "◈"),
                        invoke = {
                            model.previewCompiledProfile { compiled ->
                                overlay = PrismOverlay.Dialog("生效配置预览（前 4000 字符）", compiled.take(4000), dismiss)
                            }
                        },
                    ),
                ),
            ),
        ),
    )

    // 4. Per-App Firewall & Proxy & ZeroTier & Connections & Logs Section
    val appsTrafficSection = PrismSection(
        id = "apps",
        title = "防火墙与流量",
        icon = "◎",
        collections = listOf(
            PrismCollection(
                "apps-traffic", null,
                listOf(
                    PrismNode.Custom(NodeLabel("apps-board", "防火墙、分应用、ZeroTier 与流量")) {
                        AppsAndTrafficBoard(
                            state = state,
                            onSetAppPolicyMode = model::setAppPolicyMode,
                            onSetAppAction = model::setAppAction,
                            onUpdateAppFirewall = model::updateAppFirewall,
                            onClearFocusUid = model::clearFocusUid,
                            onApplyAppPolicy = model::applyAppPolicyNow,
                            onCloseConnection = model::closeConnection,
                            onCloseAllConnections = model::closeAllConnections,
                            onClearLogs = model::clearLogs,
                            onToggleZeroTier = model::toggleZeroTier,
                            onConnectZeroTier = model::connectZeroTierNetwork,
                            onDisconnectZeroTier = model::disconnectZeroTier,
                            onAddZeroTierClick = { showAddZeroTierDialog = true },
                            onDeleteZeroTier = model::deleteZeroTierNetwork,
                            onToggleZeroTierAllowGlobal = model::toggleZeroTierAllowGlobal,
                            onProbeZeroTier = model::probeZeroTierRoute,
                            onCopyText = model::copyToClipboard,
                            onBackupZeroTierIdentity = model::backupZeroTierIdentityToClipboard,
                            onRestoreZeroTierIdentityClick = { showRestoreZtIdentityDialog = true },
                            onToggleZeroTierAutoBypass = { enabled -> model.updateZeroTierSettings { it.copy(autoBypassInProxy = enabled) } },
                            onToggleZeroTierAutoBoot = { enabled -> model.updateZeroTierSettings { it.copy(autoConnectOnBoot = enabled) } },
                        )
                    },
                ),
            ),
        ),
    )

    // 5. ZeroTier account server section
    val accountSection = PrismSection(
        id = "account",
        title = "账户",
        icon = "☁",
        collections = listOf(
            PrismCollection(
                "zt-account", "ZeroTier 账户与恢复",
                listOf(
                    PrismNode.Custom(NodeLabel("zt-account-panel", "ZeroTier 账户")) {
                        ZeroTierAccountPanel(
                            state = state,
                            onDetect = model::accountDetectAndJoin,
                            onRegister = model::accountRegister,
                            onLogin = model::accountLogin,
                            onRestore = model::accountRestore,
                            onLogout = model::accountLogout,
                            onDeleteDevice = model::accountDeleteDevice,
                        )
                    },
                ),
            ),
        ),
    )

    // 6. Settings & Tools Section (pure PrismNode collections)
    val settingsSection = PrismSection(
        id = "settings",
        title = "设置",
        icon = "≡",
        collections = buildSettingsCollections(
            state = state,
            model = model,
            dismiss = dismiss,
            showOverlay = { overlay = it },
            onExportBackup = { exportBackupLauncher.launch("aurora-proxy-backup.json") },
            onImportBackup = { importBackupLauncher.launch(arrayOf("application/json", "*/*")) },
        ),
    )

    PrismHost(
        shell = PrismShell(
            title = "Aurora 代理",
            sections = listOf(dashboardSection, proxiesSection, profilesSection, appsTrafficSection, accountSection, settingsSection),
            selectedSection = selectedSection,
            onSelectSection = { selectedSection = it },
            commands = listOf(
                PrismNode.Action(
                    NodeLabel("cmd-toggle", if (state.status.isRunning) "停止代理" else "启动代理", icon = if (state.status.isRunning) "■" else "▶"),
                    invoke = model::toggleProxy,
                    enabled = !state.busy,
                ),
                PrismNode.Action(
                    NodeLabel("cmd-add", "导入订阅", icon = "＋"),
                    invoke = { showUrlDialog = true },
                ),
                PrismNode.Action(
                    NodeLabel("cmd-refresh", "刷新状态", icon = "↻"),
                    invoke = {
                        model.refreshDaemonStatus(syncRuntime = true)
                        model.refreshFirewallState()
                    },
                ),
            ),
            overlay = overlay,
        ),
        archetype = archetype,
    )

    // Subscription URL Import Dialog
    if (showUrlDialog) {
        var nameInput by remember { mutableStateOf("") }
        var urlInput by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showUrlDialog = false },
            title = { Text("添加订阅链接") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = nameInput,
                        onValueChange = { nameInput = it },
                        label = { Text("名称（可选）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        label = { Text("订阅 URL (http/https)") },
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    showUrlDialog = false
                    model.importSubscriptionUrl(nameInput, urlInput)
                }) { Text("导入") }
            },
            dismissButton = {
                TextButton(onClick = { showUrlDialog = false }) { Text("取消") }
            },
        )
    }

    // Multi-line YAML Editor Dialog
    editingProfile?.let { (profile, initialText) ->
        var text by remember(profile.id) { mutableStateOf(initialText) }
        AlertDialog(
            onDismissRequest = { editingProfile = null },
            title = { Text("编辑配置：${profile.name}") },
            text = {
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 240.dp, max = 420.dp),
                    maxLines = 24,
                )
            },
            confirmButton = {
                Button(onClick = {
                    model.saveProfileText(profile.id, text)
                    editingProfile = null
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { editingProfile = null }) { Text("取消") }
            },
        )
    }

    // Add ZeroTier Network Dialog
    if (showAddZeroTierDialog) {
        var nwidInput by remember { mutableStateOf("") }
        var nameInput by remember { mutableStateOf("") }
        var allowGlobal by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { showAddZeroTierDialog = false },
            title = { Text("添加 ZeroTier 网络") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = nwidInput,
                        onValueChange = { nwidInput = it },
                        label = { Text("16 位 Network ID") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = nameInput,
                        onValueChange = { nameInput = it },
                        label = { Text("备注名称（可选）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("允许全局路由 (Allow Global)", modifier = Modifier.weight(1f))
                        Switch(checked = allowGlobal, onCheckedChange = { allowGlobal = it })
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    showAddZeroTierDialog = false
                    model.addZeroTierNetwork(nwidInput, nameInput, allowGlobal)
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showAddZeroTierDialog = false }) { Text("取消") }
            },
        )
    }

    // Restore ZeroTier Identity Secret Dialog
    if (showRestoreZtIdentityDialog) {
        var secretInput by remember { mutableStateOf("") }
        var replaceExisting by remember { mutableStateOf(true) }
        AlertDialog(
            onDismissRequest = { showRestoreZtIdentityDialog = false },
            title = { Text("导入 ZeroTier 节点身份 (identity.secret)") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = secretInput,
                        onValueChange = { secretInput = it },
                        label = { Text("粘贴 270 字符身份密钥") },
                        maxLines = 5,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("替换已有节点身份", modifier = Modifier.weight(1f))
                        Switch(checked = replaceExisting, onCheckedChange = { replaceExisting = it })
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    showRestoreZtIdentityDialog = false
                    model.restoreZeroTierIdentity(secretInput, replaceExisting)
                }) { Text("导入") }
            },
            dismissButton = {
                TextButton(onClick = { showRestoreZtIdentityDialog = false }) { Text("取消") }
            },
        )
    }
}
