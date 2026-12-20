// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.ui

import org.auroraaosp.proxy.data.FirewallPolicyBridge
import org.prismengine.core.*

internal fun buildSettingsCollections(
    state: ProxyUiState,
    model: ProxyViewModel,
    dismiss: () -> Unit,
    showOverlay: (PrismOverlay) -> Unit,
    onExportBackup: () -> Unit,
    onImportBackup: () -> Unit,
): List<PrismCollection> {
    val s = state.settings
    val fw = state.firewallGlobal
    val ts = fw.trackerShield
    val caps = state.status.capabilities
    val logLevels = listOf("silent", "error", "warning", "info", "debug")
    val findModes = listOf("off", "strict", "always")
    val dnsModes = listOf("fake-ip", "redir-host")
    val cleartextOptions = listOf("关闭（允许明文）", "仅记录日志", "阻断非 TLS 明文")
    val cleartextSelected = when (fw.cleartextPolicy) {
        FirewallPolicyBridge.CLEARTEXT_LOG -> 1
        FirewallPolicyBridge.CLEARTEXT_REJECT -> 2
        else -> 0
    }
    val trackerModeOptions = listOf("关闭", "仅观察", "主动拦截")

    val stealthSummary = buildString {
        append("VpnService: 否 · tun0: 无 · 全局 HTTP Proxy: 无\n")
        append("fwmark: ${state.status.stealth.tproxyFwmark}\n")
        append("内核 TPROXY: ${if (caps.hasTProxy) "支持" else "未检测到"} · xt_owner: ${if (caps.hasOwnerMatch) "支持" else "未检测到"}\n")
        append("ROM 资源预留: ${if (caps.reservationInstalled) "已安装 (表 900-931 / 优先级 9000-9031)" else "未安装"}\n")
        append("系统防火墙融合: ${if (fw.supported) "VoltageOS 传输层防火墙已接管" else "基础后台联网策略"}")
        if (caps.diagnostic.isNotBlank()) append("\n诊断: ${caps.diagnostic}")
    }

    val firewallNodes = buildList {
        if (fw.supported) {
            add(
                PrismNode.Toggle(
                    NodeLabel(
                        "fw-restrict-new",
                        "新装应用默认禁止联网",
                        "安装新应用时自动写入系统防火墙拒绝联网（POLICY_REJECT_ALL）",
                        "⊘",
                    ),
                    checked = fw.restrictNewApps,
                    onChange = model::setRestrictNewApps,
                )
            )
            add(
                PrismNode.Choice(
                    NodeLabel(
                        "fw-cleartext",
                        "全局明文流量限制",
                        "阻止或记录非 TLS 明文网络通信（建议先开启私人 DNS）",
                        "◈",
                    ),
                    options = cleartextOptions,
                    selected = cleartextSelected,
                    onSelect = { idx ->
                        val policy = when (idx) {
                            1 -> FirewallPolicyBridge.CLEARTEXT_LOG
                            2 -> FirewallPolicyBridge.CLEARTEXT_REJECT
                            else -> FirewallPolicyBridge.CLEARTEXT_OFF
                        }
                        model.setCleartextPolicy(policy)
                    },
                )
            )
        }
        if (ts.available) {
            add(
                PrismNode.Choice(
                    NodeLabel(
                        "fw-tracker-mode",
                        "Tracker Shield DNS 追踪拦截",
                        "在系统 dnsproxyd 层优先于代理 DNS 过滤 · 近 7 天拦截 ${ts.blocked7d} / 观察 ${ts.observed7d}（规则 ${ts.tableEntries} 条）",
                        "◎",
                    ),
                    options = trackerModeOptions,
                    selected = ts.mode.coerceIn(0, 2),
                    onSelect = model::setTrackerShieldMode,
                )
            )
            add(
                PrismNode.Action(
                    NodeLabel(
                        "fw-tracker-dashboard",
                        "打开 Tracker Shield 详细面板",
                        "按应用查看追踪器命中记录、白名单放行与权限审计",
                        "↗",
                    ),
                    invoke = model::openTrackerShieldDashboard,
                )
            )
        }
        if (!fw.supported && !ts.available) {
            add(
                PrismNode.Action(
                    NodeLabel(
                        "fw-compat-info",
                        "系统防火墙能力状态",
                        "当前系统未检测到 VoltageOS 传输层防火墙扩展，仅启用基础后台联网控制",
                        "ℹ",
                    ),
                    invoke = { model.refreshFirewallState() },
                )
            )
        }
    }

    return listOf(
        PrismCollection(
            "voltage-firewall",
            "系统防火墙与追踪拦截（VoltageOS）",
            firewallNodes,
        ),
        PrismCollection(
            "stealth", "底层透明代理与隐蔽状态",
            listOf(
                PrismNode.Action(
                    NodeLabel("stealth-info", "隐蔽性与内核能力诊断", if (caps.stealthModeReady) "TPROXY 无感透明代理就绪" else "查看内核能力与预留状态", "◈"),
                    invoke = { showOverlay(PrismOverlay.Dialog("透明代理与隐蔽性诊断", stealthSummary, dismiss)) },
                    liveTile = LiveTileMeta(TileSpan.Banner),
                ),
                PrismNode.Toggle(
                    NodeLabel("auto-boot", "开机自动启动代理", "系统启动完成后自动激活上次配置", "↻"),
                    checked = s.autoStartOnBoot,
                    onChange = { model.updateSettings(reloadCore = false) { cur -> cur.copy(autoStartOnBoot = it) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("bypass-lan", "绕行局域网与保留地址", "RFC1918 / CGNAT / ULA 自动直连", "⌂"),
                    checked = s.bypassLan,
                    onChange = { model.updateSettings(reloadCore = false) { cur -> cur.copy(bypassLan = it) } },
                ),
                PrismNode.Action(
                    NodeLabel("custom-bypass", "自定义绕行网段 (CIDR)", s.customBypassCidrs.joinToString(", ").ifBlank { "未设置（逗号分隔）" }, "⊘"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "自定义绕行 CIDR（逗号分隔）",
                                s.customBypassCidrs.joinToString(", "),
                                onSave = { raw ->
                                    val list = raw.split(',', '\n').map { it.trim() }.filter { it.isNotBlank() }
                                    model.updateSettings(reloadCore = false) { cur -> cur.copy(customBypassCidrs = list) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Action(
                    NodeLabel("recover-routing", "清理残留路由与租约", "异常断电/崩溃后手动执行 --recover-routing", "↺"),
                    invoke = { model.recoverRouting() },
                ),
            ),
        ),
        PrismCollection(
            "dns", "DNS 配置",
            listOf(
                PrismNode.Toggle(
                    NodeLabel("dns-enable", "启用核心 DNS 接管", "防止 DNS 污染与泄漏", "◎"),
                    checked = s.dns.enable,
                    onChange = { model.updateSettings { cur -> cur.copy(dns = cur.dns.copy(enable = it)) } },
                ),
                PrismNode.Choice(
                    NodeLabel("dns-mode", "DNS 增强模式", "Fake-IP 响应更快，Redir-Host 兼容性高", "≋"),
                    options = dnsModes,
                    selected = dnsModes.indexOf(s.dns.enhancedMode).coerceAtLeast(0),
                    onSelect = { idx -> model.updateSettings { cur -> cur.copy(dns = cur.dns.copy(enhancedMode = dnsModes[idx])) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("dns-ipv6", "DNS IPv6 解析", "解析 AAAA 记录", "6"),
                    checked = s.dns.ipv6,
                    onChange = { model.updateSettings { cur -> cur.copy(dns = cur.dns.copy(ipv6 = it)) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("dns-respect", "DNS 遵循分流规则 (respect-rules)", "按规则选择代理或直连解析上游 DNS", "⇄"),
                    checked = s.dns.respectRules,
                    onChange = { model.updateSettings { cur -> cur.copy(dns = cur.dns.copy(respectRules = it)) } },
                ),
                PrismNode.Action(
                    NodeLabel("dns-ns", "主上游 DNS (Nameserver)", s.dns.nameserver.joinToString(", "), "≡"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "上游 DNS（逗号分隔）",
                                s.dns.nameserver.joinToString(", "),
                                onSave = { raw ->
                                    val list = raw.split(',', '\n').map { it.trim() }.filter { it.isNotBlank() }
                                    model.updateSettings { cur -> cur.copy(dns = cur.dns.copy(nameserver = list)) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Action(
                    NodeLabel("dns-fb", "备用上游 DNS (Fallback)", s.dns.fallback.joinToString(", ").ifBlank { "未设置" }, "≡"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "Fallback DNS（逗号分隔）",
                                s.dns.fallback.joinToString(", "),
                                onSave = { raw ->
                                    val list = raw.split(',', '\n').map { it.trim() }.filter { it.isNotBlank() }
                                    model.updateSettings { cur -> cur.copy(dns = cur.dns.copy(fallback = list)) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Action(
                    NodeLabel("flush-fakeip", "清空 Fake-IP 缓存", "解决域名 IP 变更或异常解析", "✕"),
                    invoke = { model.flushFakeIp() },
                ),
            ),
        ),
        PrismCollection(
            "sniffer", "域名嗅探 (Sniffer)",
            listOf(
                PrismNode.Toggle(
                    NodeLabel("sniff-en", "启用流量域名嗅探", "从 TLS SNI / HTTP Host / QUIC 还原真实域名", "◉"),
                    checked = s.sniffer.enable,
                    onChange = { model.updateSettings { cur -> cur.copy(sniffer = cur.sniffer.copy(enable = it)) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("sniff-pure-ip", "嗅探纯 IP 连接", "对未经过核心 DNS 的 IP 连接尝试嗅探域名", "◌"),
                    checked = s.sniffer.parsePureIp,
                    onChange = { model.updateSettings { cur -> cur.copy(sniffer = cur.sniffer.copy(parsePureIp = it)) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("sniff-tls", "TLS / QUIC 嗅探", "识别 443 / 8443 加密流量 SNI", "◇"),
                    checked = s.sniffer.sniffTls,
                    onChange = { model.updateSettings { cur -> cur.copy(sniffer = cur.sniffer.copy(sniffTls = it, sniffQuic = it)) } },
                ),
            ),
        ),
        PrismCollection(
            "core-adv", "核心高级配置",
            listOf(
                PrismNode.Toggle(
                    NodeLabel("ipv6", "启用 IPv6 代理", "双栈 TPROXY 与 IPv6 出站支持", "6"),
                    checked = s.ipv6,
                    onChange = { model.updateSettings { cur -> cur.copy(ipv6 = it) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("unified-delay", "统一延迟测速 (Unified Delay)", "消除不同协议握手差异", "⚡"),
                    checked = s.unifiedDelay,
                    onChange = { model.updateSettings { cur -> cur.copy(unifiedDelay = it) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("tcp-concurrent", "TCP 并发连接", "同时尝试多个解析 IP 取最快连接", "↗"),
                    checked = s.tcpConcurrent,
                    onChange = { model.updateSettings { cur -> cur.copy(tcpConcurrent = it) } },
                ),
                PrismNode.Choice(
                    NodeLabel("find-proc", "查找进程模式", "用于按进程匹配规则和连接展示", "▤"),
                    options = findModes,
                    selected = findModes.indexOf(s.findProcessMode).coerceAtLeast(0),
                    onSelect = { idx -> model.updateSettings { cur -> cur.copy(findProcessMode = findModes[idx]) } },
                ),
                PrismNode.Choice(
                    NodeLabel("log-level", "核心日志级别", "控制实时日志详细程度", "≡"),
                    options = logLevels,
                    selected = logLevels.indexOf(s.logLevel).coerceAtLeast(0),
                    onSelect = { idx -> model.updateSettings { cur -> cur.copy(logLevel = logLevels[idx]) } },
                ),
                PrismNode.Action(
                    NodeLabel("test-url", "延迟测试 URL", s.testUrl, "◎"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "延迟测试 URL",
                                s.testUrl,
                                onSave = { url ->
                                    if (url.isNotBlank()) model.updateSettings(reloadCore = false) { cur -> cur.copy(testUrl = url.trim()) }
                                    dismiss()
                                },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Toggle(
                    NodeLabel("allow-lan", "允许局域网共享代理", "在端口 ${s.mixedPort} 开放混合 HTTP/SOCKS5 代理", "◫"),
                    checked = s.allowLan,
                    onChange = { model.updateSettings { cur -> cur.copy(allowLan = it) } },
                ),
                PrismNode.Toggle(
                    NodeLabel("geodata-mode", "GeoData 模式", "使用 geoip.dat / geosite.dat 替代 MMDB", "◈"),
                    checked = s.geodataMode,
                    onChange = { model.updateSettings { cur -> cur.copy(geodataMode = it) } },
                ),
            ),
        ),
        PrismCollection(
            "rules-geo", "规则与 Geo 资源",
            buildList {
                add(
                    PrismNode.Action(
                        NodeLabel("view-rules", "查看当前生效规则", "共 ${state.rules.size} 条规则", "▤"),
                        invoke = {
                            val preview = if (state.rules.isEmpty()) "核心未运行或无规则"
                            else state.rules.take(100).joinToString("\n") { "${it.type}, ${it.payload} -> ${it.proxy}" }
                            showOverlay(PrismOverlay.Dialog("当前生效规则（前 100 条）", preview, dismiss))
                        },
                    )
                )
                add(
                    PrismNode.Action(
                        NodeLabel("upgrade-geo", "更新 GeoIP / GeoSite / MMDB", "从核心拉取最新地理与域名数据库", "↧"),
                        invoke = { model.upgradeGeo() },
                    )
                )
                state.providers.filter { it.kind == "rule" }.forEach { prov ->
                    add(
                        PrismNode.Action(
                            NodeLabel("rp-${prov.name}", "更新规则集：${prov.name}", "${prov.count} 条规则 · ${prov.vehicleType}", "↻"),
                            invoke = { model.updateProvider(prov) },
                        )
                    )
                }
            },
        ),
        PrismCollection(
            "backup", "备份与恢复（本地 & WebDAV）",
            listOf(
                PrismNode.Action(
                    NodeLabel("export-local", "导出本地备份 (.json)", "包含全部订阅、覆写、分应用策略与设置", "↥"),
                    invoke = onExportBackup,
                ),
                PrismNode.Action(
                    NodeLabel("import-local", "从本地备份恢复", "选择之前导出的 .json 文件", "↧"),
                    invoke = onImportBackup,
                ),
                PrismNode.Action(
                    NodeLabel("webdav-url", "WebDAV 服务器地址", state.webDav.url.ifBlank { "未配置" }, "☁"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "WebDAV 目录 URL",
                                state.webDav.url,
                                onSave = { u -> model.updateWebDav { it.copy(url = u.trim()) }; dismiss() },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Action(
                    NodeLabel("webdav-user", "WebDAV 用户名", state.webDav.username.ifBlank { "未配置" }, "◉"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "WebDAV 用户名",
                                state.webDav.username,
                                onSave = { u -> model.updateWebDav { it.copy(username = u.trim()) }; dismiss() },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Action(
                    NodeLabel("webdav-pass", "WebDAV 密码 / 应用令牌", if (state.webDav.password.isNotBlank()) "已配置" else "未配置", "◈"),
                    invoke = {
                        showOverlay(
                            PrismOverlay.TextInput(
                                "WebDAV 密码",
                                state.webDav.password,
                                onSave = { p -> model.updateWebDav { it.copy(password = p) }; dismiss() },
                                onDismiss = dismiss,
                            )
                        )
                    },
                ),
                PrismNode.Action(
                    NodeLabel("webdav-up", "上传备份到 WebDAV", state.webDav.fileName, "↥"),
                    invoke = { model.uploadWebDavBackup() },
                ),
                PrismNode.Action(
                    NodeLabel("webdav-down", "从 WebDAV 恢复备份", state.webDav.fileName, "↧"),
                    invoke = { model.downloadWebDavBackup() },
                ),
            ),
        ),
    )
}
