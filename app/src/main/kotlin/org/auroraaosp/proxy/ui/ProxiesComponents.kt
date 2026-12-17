// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.auroraaosp.proxy.model.ProviderItem
import org.auroraaosp.proxy.model.ProxyGroupInfo
import org.auroraaosp.proxy.model.ProxyNodeInfo

@Composable
internal fun ProxiesBoard(
    state: ProxyUiState,
    onSelectGroup: (String) -> Unit,
    onSelectNode: (String, String) -> Unit,
    onTestGroup: (String) -> Unit,
    onTestNode: (String) -> Unit,
    onUpdateProvider: (ProviderItem) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    if (state.groups.isEmpty()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                if (state.status.isRunning) "正在加载策略组…" else "暂无可显示的代理节点",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                if (state.status.isRunning) "请稍候正在同步核心节点状态。" else "请先在「配置」页面导入并激活配置后查看节点。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.onSurfaceVariant,
            )
        }
        return
    }

    var searchQuery by remember { mutableStateOf("") }
    var sortByDelay by remember { mutableStateOf(false) }

    val activeGroup: ProxyGroupInfo = state.groups.find { it.name == state.selectedGroupName }
        ?: state.groups.first()

    Column(
        modifier = Modifier.fillMaxWidth().padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!state.status.isRunning) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.secondaryContainer.copy(alpha = 0.6f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    "核心未启动 · 当前为离线预览节点（启动代理后可测速与实时切换）",
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSecondaryContainer,
                )
            }
        }
        // Group tabs
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            state.groups.forEach { g ->
                val selected = g.name == activeGroup.name
                Column(
                    modifier = Modifier
                        .clip(RoundedCornerShape(14.dp))
                        .background(if (selected) colors.primaryContainer else colors.surfaceContainerLow)
                        .clickable { onSelectGroup(g.name) }
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                ) {
                    Text(
                        text = g.name,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                        color = if (selected) colors.onPrimaryContainer else colors.onSurface,
                    )
                    Text(
                        text = g.now.ifBlank { g.type },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (selected) colors.onPrimaryContainer.copy(alpha = 0.8f) else colors.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }

        // Toolbar: search + sort + batch delay test
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("搜索节点…") },
                singleLine = true,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp),
            )
            FilledTonalButton(
                onClick = { sortByDelay = !sortByDelay },
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Text(if (sortByDelay) "按延迟" else "默认序")
            }
            Button(
                onClick = { onTestGroup(activeGroup.name) },
                enabled = !state.testingGroup,
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
            ) {
                Text(if (state.testingGroup) "测速中…" else "测速")
            }
        }

        // Filtered & sorted nodes in 2-column grid
        val filtered = remember(activeGroup, state.nodes, searchQuery, sortByDelay) {
            val base = activeGroup.all.filter { name ->
                searchQuery.isBlank() || name.contains(searchQuery, ignoreCase = true)
            }
            if (!sortByDelay) base
            else base.sortedBy { name ->
                val d = state.nodes[name]?.delayMs
                when {
                    d == null -> Int.MAX_VALUE - 1
                    d <= 0 -> Int.MAX_VALUE
                    else -> d
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            filtered.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    rowItems.forEach { nodeName ->
                        val info = state.nodes[nodeName] ?: ProxyNodeInfo(nodeName, "Proxy")
                        val isSelected = activeGroup.now == nodeName
                        ProxyNodeCard(
                            info = info,
                            selected = isSelected,
                            modifier = Modifier.weight(1f),
                            onSelect = { onSelectNode(activeGroup.name, nodeName) },
                            onTest = { onTestNode(nodeName) },
                        )
                    }
                    if (rowItems.size == 1) {
                        Spacer(Modifier.weight(1f))
                    }
                }
            }
        }

        // Proxy Providers
        val proxyProviders = state.providers.filter { it.kind == "proxy" }
        if (proxyProviders.isNotEmpty()) {
            HorizontalDivider(Modifier.padding(vertical = 4.dp))
            Text("节点提供者 (Proxy Providers)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            proxyProviders.forEach { prov ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(colors.surfaceContainerLow)
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(prov.name, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text("${prov.count} 节点 · ${prov.vehicleType}", style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
                    }
                    TextButton(onClick = { onUpdateProvider(prov) }) { Text("更新") }
                }
            }
        }
    }
}

@Composable
private fun ProxyNodeCard(
    info: ProxyNodeInfo,
    selected: Boolean,
    modifier: Modifier,
    onSelect: () -> Unit,
    onTest: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val bg = if (selected) colors.primaryContainer else colors.surfaceContainerLow
    val border = if (selected) BorderStroke(1.5.dp, colors.primary) else BorderStroke(0.5.dp, colors.outlineVariant.copy(alpha = 0.5f))
    val delayText = when (val d = info.delayMs) {
        null -> "测速"
        in 1..Int.MAX_VALUE -> "${d} ms"
        else -> "超时"
    }
    val delayColor = when (val d = info.delayMs) {
        null -> colors.onSurfaceVariant
        in 1..150 -> Color(0xFF2E7D32)
        in 151..400 -> Color(0xFFEF6C00)
        else -> colors.error
    }

    Column(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(bg)
            .border(border, RoundedCornerShape(16.dp))
            .clickable(onClick = onSelect)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(
            text = info.name,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = if (selected) colors.onPrimaryContainer else colors.onSurface,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = if (info.udp) "${info.type} · UDP" else info.type,
                style = MaterialTheme.typography.labelSmall,
                color = if (selected) colors.onPrimaryContainer.copy(alpha = 0.75f) else colors.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Text(
                text = delayText,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = delayColor,
                modifier = Modifier
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(onClick = onTest)
                    .padding(horizontal = 6.dp, vertical = 2.dp),
            )
        }
    }
}
