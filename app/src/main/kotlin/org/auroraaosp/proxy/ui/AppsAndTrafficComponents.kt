// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*\nimport androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.auroraaosp.proxy.model.AppFirewallState
import org.auroraaosp.proxy.model.ConnectionItem
import org.auroraaosp.proxy.model.InstalledAppInfo
import org.auroraaosp.proxy.model.LogLine
import org.auroraaosp.proxy.model.ZeroTierNetworkItem

@Composable
internal fun AppsAndTrafficBoard(
    state: ProxyUiState,
    onSetAppPolicyMode: (String) -> Unit,
    onSetAppAction: (String, String?) -> Unit,
    onUpdateAppFirewall: (Int, (AppFirewallState) -> AppFirewallState) -> Unit,
    onClearFocusUid: () -> Unit,
    onApplyAppPolicy: () -> Unit,
    onCloseConnection: (String) -> Unit,
    onCloseAllConnections: () -> Unit,
    onClearLogs: () -> Unit,
    onToggleZeroTier: () -> Unit,
    onConnectZeroTier: (ZeroTierNetworkItem) -> Unit,
    onDisconnectZeroTier: () -> Unit,
    onAddZeroTierClick: () -> Unit,
    onDeleteZeroTier: (String) -> Unit,
    onToggleZeroTierAllowGlobal: (String, Boolean) -> Unit,
    onProbeZeroTier: (String) -> Unit,
    onCopyText: (String, String) -> Unit,
    onBackupZeroTierIdentity: () -> Unit,
    onRestoreZeroTierIdentityClick: () -> Unit,
    onToggleZeroTierAutoBypass: (Boolean) -> Unit,
    onToggleZeroTierAutoBoot: (Boolean) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    var tab by remember { mutableIntStateOf(0) } // 0 = 应用与防火墙, 1 = ZeroTier, 2 = 连接, 3 = 日志

    LaunchedEffect(state.focusUid) {
        if (state.focusUid != null) {
            tab = 0
        }
    }

    val firewallRestrictedCount = remember(state.firewallStates) {
        state.firewallStates.values.count { it.hasAnyRestriction }
    }

    Column(
        modifier = Modifier.fillMaxWidth().padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Sub-tab segmented pills
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val appTabLabel = buildString {
                append("应用与防火墙")
                val total = state.appPolicy.packageActions.size + firewallRestrictedCount
                if (total > 0) append(" ($total)")
            }
            listOf(
                0 to appTabLabel,
                1 to if (state.zeroTierStatus.isOnline) "ZeroTier ●" else "ZeroTier",
                2 to "连接 (${state.connections.size})",
                3 to "日志 (${state.logs.size})",
            ).forEach { (idx, label) ->
                val selected = tab == idx
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (selected) colors.primaryContainer else colors.surfaceContainerLow)
                        .clickable { tab = idx }
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        color = if (selected) colors.onPrimaryContainer else colors.onSurfaceVariant,
                    )
                }
            }
        }

        when (tab) {
            0 -> PerAppProxyPanel(
                state = state,
                onSetMode = onSetAppPolicyMode,
                onSetAction = onSetAppAction,
                onUpdateFirewall = onUpdateAppFirewall,
                onClearFocusUid = onClearFocusUid,
                onApply = onApplyAppPolicy,
            )
            1 -> ZeroTierPanel(
                state = state,
                onToggleActive = onToggleZeroTier,
                onConnectNetwork = onConnectZeroTier,
                onDisconnect = onDisconnectZeroTier,
                onAddNetworkClick = onAddZeroTierClick,
                onDeleteNetwork = onDeleteZeroTier,
                onToggleAllowGlobal = onToggleZeroTierAllowGlobal,
                onProbeRoute = onProbeZeroTier,
                onCopyText = onCopyText,
                onBackupIdentity = onBackupZeroTierIdentity,
                onRestoreIdentityClick = onRestoreZeroTierIdentityClick,
                onToggleAutoBypass = onToggleZeroTierAutoBypass,
                onToggleAutoBoot = onToggleZeroTierAutoBoot,
            )
            2 -> ConnectionsPanel(
                connections = state.connections,
                totalUp = state.totalUpload,
                totalDown = state.totalDownload,
                onClose = onCloseConnection,
                onCloseAll = onCloseAllConnections,
            )
            3 -> LogsPanel(
                logs = state.logs,
                onClear = onClearLogs,
            )
        }
    }
}

@Composable
private fun PerAppProxyPanel(
    state: ProxyUiState,
    onSetMode: (String) -> Unit,
    onSetAction: (String, String?) -> Unit,
    onUpdateFirewall: (Int, (AppFirewallState) -> AppFirewallState) -> Unit,
    onClearFocusUid: () -> Unit,
    onApply: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    var search by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var onlyRestricted by remember { mutableStateOf(false) }

    LaunchedEffect(state.focusUid, state.installedApps) {
        val targetUid = state.focusUid ?: return@LaunchedEffect
        val match = state.installedApps.firstOrNull { it.uid == targetUid }
        if (match != null) {
            if (match.isSystem) showSystem = true
            onlyRestricted = false
            search = match.packageName
        } else {
            showSystem = true
            onlyRestricted = false
            search = targetUid.toString()
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (state.focusUid != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(colors.tertiaryContainer)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "已定位到 UID ${state.focusUid} 的防火墙与代理配置",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.onTertiaryContainer,
                    modifier = Modifier.weight(1f),
                )
                TextButton(
                    onClick = {
                        search = ""
                        onClearFocusUid()
                    },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                ) { Text("查看全部") }
            }
        }

        // Mode switcher: Blacklist (default-proxy) vs Whitelist (default-direct)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val isDefaultProxy = state.appPolicy.mode == "default-proxy"
            ModeToggleChip(
                title = "黑名单模式（默认全部代理）",
                selected = isDefaultProxy,
                modifier = Modifier.weight(1f),
                onClick = { onSetMode("default-proxy") },
            )
            ModeToggleChip(
                title = "白名单模式（仅选中代理）",
                selected = !isDefaultProxy,
                modifier = Modifier.weight(1f),
                onClick = { onSetMode("default-direct") },
            )
        }

        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text("搜索应用名、包名或 UID…") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        )

        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FilterChip(
                selected = showSystem,
                onClick = { showSystem = !showSystem },
                label = { Text("显示系统应用") },
            )
            FilterChip(
                selected = onlyRestricted,
                onClick = { onlyRestricted = !onlyRestricted },
                label = { Text("仅看已配置/受限") },
            )
        }

        Button(
            onClick = onApply,
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        ) {
            Text(if (state.status.isRunning) "立即热刷新分应用透明路由（不断连）" else "保存分应用策略")
        }

        val filtered = remember(
            state.installedApps,
            search,
            showSystem,
            onlyRestricted,
            state.appPolicy,
            state.firewallStates,
        ) {
            state.installedApps.filter { app ->
                val fw = state.firewallStates[app.uid] ?: AppFirewallState()
                val hasCustom = state.appPolicy.packageActions.containsKey(app.packageName) || fw.hasAnyRestriction
                val systemPass = showSystem || !app.isSystem || hasCustom
                val restrictedPass = !onlyRestricted || hasCustom
                val queryPass = search.isBlank() ||
                    app.label.contains(search, ignoreCase = true) ||
                    app.packageName.contains(search, ignoreCase = true) ||
                    app.uid.toString() == search.trim()
                systemPass && restrictedPass && queryPass
            }.take(120)
        }

        if (state.loadingApps) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
        } else if (filtered.isEmpty()) {
            Text(
                text = "没有匹配的应用",
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                filtered.forEach { app ->
                    val fw = state.firewallStates[app.uid] ?: AppFirewallState()
                    PerAppRow(
                        app = app,
                        defaultMode = state.appPolicy.mode,
                        explicitAction = state.appPolicy.packageActions[app.packageName],
                        firewall = fw,
                        firewallSupported = state.firewallGlobal.supported,
                        onSetAction = { act -> onSetAction(app.packageName, act) },
                        onUpdateFirewall = { transform -> onUpdateFirewall(app.uid, transform) },
                    )
                }
            }
        }
    }
}

@Composable
private fun ModeToggleChip(title: String, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(if (selected) colors.secondaryContainer else colors.surfaceContainerLow)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            color = if (selected) colors.onSecondaryContainer else colors.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun PerAppRow(
    app: InstalledAppInfo,
    defaultMode: String,
    explicitAction: String?,
    firewall: AppFirewallState,
    firewallSupported: Boolean,
    onSetAction: (String?) -> Unit,
    onUpdateFirewall: ((AppFirewallState) -> AppFirewallState) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val effective = explicitAction ?: if (defaultMode == "default-proxy") "proxy" else "direct"
    val isSelfApp = app.packageName == "org.auroraaosp.proxy"

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surfaceContainerLow)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(7.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    app.label,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    "${app.packageName} · UID ${app.uid}",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                if (firewall.blockAll) {
                    Text(
                        "防火墙断网",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        color = colors.error,
                    )
                } else if (firewall.isVpnLockdown) {
                    Text(
                        "仅限 VPN",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.tertiary,
                    )
                }
                if (app.isExempt) {
                    Text("豁免直连", style = MaterialTheme.typography.labelSmall, color = colors.primary)
                }
            }
        }
        if (app.sharedPackages.isNotEmpty()) {
            Text(
                text = "共享 UID（防火墙与代理同步生效）：${app.sharedPackages.joinToString(", ")}",
                style = MaterialTheme.typography.labelSmall,
                color = colors.tertiary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        // Row 1: VoltageOS System Firewall per-UID toggles (live NetworkPolicyManager)
        if (!isSelfApp) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "防火墙",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                    modifier = Modifier.padding(end = 2.dp),
                )
                if (firewallSupported) {
                    FirewallTogglePill(
                        label = if (firewall.blockAll) "联网 ✕" else "联网 ✓",
                        allowed = !firewall.blockAll,
                        enabled = true,
                        onClick = { onUpdateFirewall { it.copy(blockAll = !it.blockAll) } },
                    )
                    FirewallTogglePill(
                        label = if (firewall.blockWifi) "Wi-Fi ✕" else "Wi-Fi",
                        allowed = !firewall.blockAll && !firewall.blockWifi,
                        enabled = !firewall.blockAll,
                        onClick = { onUpdateFirewall { it.copy(blockWifi = !it.blockWifi) } },
                    )
                    FirewallTogglePill(
                        label = if (firewall.blockCellular) "流量 ✕" else "流量",
                        allowed = !firewall.blockAll && !firewall.blockCellular,
                        enabled = !firewall.blockAll,
                        onClick = { onUpdateFirewall { it.copy(blockCellular = !it.blockCellular) } },
                    )
                    FirewallTogglePill(
                        label = if (firewall.blockVpn) "VPN ✕" else "VPN",
                        allowed = !firewall.blockAll && !firewall.blockVpn,
                        enabled = !firewall.blockAll,
                        onClick = { onUpdateFirewall { it.copy(blockVpn = !it.blockVpn) } },
                    )
                }
                FirewallTogglePill(
                    label = if (firewall.blockBackground) "后台 ✕" else "后台",
                    allowed = !firewall.blockAll && !firewall.blockBackground,
                    enabled = !firewall.blockAll,
                    onClick = { onUpdateFirewall { it.copy(blockBackground = !it.blockBackground) } },
                )
            }
        }

        // Row 2: AuroraProxy transparent routing policy
        if (!app.isExempt) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "分流",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.onSurfaceVariant,
                    modifier = Modifier.padding(end = 2.dp),
                )
                listOf("proxy" to "代理", "direct" to "直连", "block" to "阻断").forEach { (act, title) ->
                    val isSelected = effective == act
                    val isExplicit = explicitAction == act
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background(
                                when {
                                    isSelected && act == "block" -> colors.errorContainer
                                    isSelected && act == "proxy" -> colors.primaryContainer
                                    isSelected -> colors.secondaryContainer
                                    else -> colors.surfaceContainerHighest.copy(alpha = 0.5f)
                                }
                            )
                            .clickable {
                                val defaultAct = if (defaultMode == "default-proxy") "proxy" else "direct"
                                onSetAction(if (act == defaultAct) null else act)
                            }
                            .padding(horizontal = 12.dp, vertical = 5.dp),
                    ) {
                        Text(
                            text = if (isExplicit) "$title*" else title,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                            color = when {
                                isSelected && act == "block" -> colors.onErrorContainer
                                isSelected && act == "proxy" -> colors.onPrimaryContainer
                                isSelected -> colors.onSecondaryContainer
                                else -> colors.onSurfaceVariant
                            },
                        )
                    }
                }
            }
            if (firewall.blockAll) {
                Text(
                    text = "系统防火墙已完全断网，透明代理已同步拦截防偷渡",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.error.copy(alpha = 0.85f),
                )
            }
        }
    }
}

@Composable
private fun FirewallTogglePill(
    label: String,
    allowed: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val bg = when {
        !enabled -> colors.surfaceContainerHighest.copy(alpha = 0.35f)
        allowed -> colors.secondaryContainer.copy(alpha = 0.8f)
        else -> colors.errorContainer
    }
    val fg = when {
        !enabled -> colors.onSurfaceVariant.copy(alpha = 0.45f)
        allowed -> colors.onSecondaryContainer
        else -> colors.onErrorContainer
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .background(bg)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 5.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = if (!allowed && enabled) FontWeight.Bold else FontWeight.Medium,
            color = fg,
        )
    }
}

@Composable
private fun ConnectionsPanel(
    connections: List<ConnectionItem>,
    totalUp: Long,
    totalDown: Long,
    onClose: (String) -> Unit,
    onCloseAll: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    var search by remember { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "累计 ↑ ${formatBytes(totalUp)}  ↓ ${formatBytes(totalDown)}",
                style = MaterialTheme.typography.labelMedium,
                color = colors.onSurfaceVariant,
            )
            TextButton(
                onClick = onCloseAll,
                colors = ButtonDefaults.textButtonColors(contentColor = colors.error),
            ) { Text("断开全部") }
        }
        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text("按域名、IP、规则、节点或进程筛选…") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        )
        val filtered = remember(connections, search) {
            connections.filter { c ->
                search.isBlank() ||
                    c.host.contains(search, ignoreCase = true) ||
                    c.rule.contains(search, ignoreCase = true) ||
                    c.chains.any { it.contains(search, ignoreCase = true) } ||
                    c.process.contains(search, ignoreCase = true)
            }.take(100)
        }
        if (filtered.isEmpty()) {
            Text("暂无活跃连接", style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                filtered.forEach { c ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(colors.surfaceContainerLow)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "${c.host}:${c.destinationPort}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(
                                onClick = { onClose(c.id) },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                            ) { Text("断开") }
                        }
                        Text(
                            text = "${c.network.uppercase()} · ${c.rule}(${c.rulePayload}) -> ${c.chains.reversed().joinToString(" -> ")}",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.primary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = buildString {
                                if (c.process.isNotBlank()) append("${c.process} · ")
                                append("↑ ${formatBytes(c.upload)}  ↓ ${formatBytes(c.download)}")
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LogsPanel(
    logs: List<LogLine>,
    onClear: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    var levelFilter by remember { mutableStateOf("all") }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                listOf("all", "info", "warning", "error", "debug").forEach { lvl ->
                    FilterChip(
                        selected = levelFilter == lvl,
                        onClick = { levelFilter = lvl },
                        label = { Text(lvl.uppercase()) },
                    )
                }
            }
            TextButton(onClick = onClear) { Text("清空") }
        }
        val filtered = remember(logs, levelFilter) {
            logs.asReversed().filter { levelFilter == "all" || it.level.equals(levelFilter, ignoreCase = true) }.take(120)
        }
        if (filtered.isEmpty()) {
            Text("暂无日志输出", style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
        } else {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(colors.surfaceContainerLowest)
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                filtered.forEach { entry ->
                    val tint = when (entry.level.lowercase()) {
                        "error" -> colors.error
                        "warning" -> Color(0xFFEF6C00)
                        "debug" -> colors.onSurfaceVariant
                        else -> colors.onSurface
                    }
                    Text(
                        text = "[${entry.level.uppercase()}] ${entry.payload}",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = tint,
                    )
                }
            }
        }
    }
}
