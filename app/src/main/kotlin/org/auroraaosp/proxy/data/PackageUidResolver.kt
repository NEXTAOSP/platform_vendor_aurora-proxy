// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.UserHandle
import android.os.UserManager
import org.auroraaosp.proxy.model.AppPolicyConfig
import org.auroraaosp.proxy.model.InstalledAppInfo
import org.json.JSONArray
import org.json.JSONObject

/**
 * Resolves installed packages across all users (including Work Profile / Cloned Apps),
 * enforces shared-UID consistency, and builds the v1 UID policy JSON consumed by
 * aurora_proxy_daemon.
 */
class PackageUidResolver(private val context: Context) {

    companion object {
        private const val PER_USER_RANGE = 100_000

        // Packages that must always bypass the transparent proxy to prevent loops or interconnect breakage.
        private val EXEMPT_PACKAGES = setOf(
            "org.auroraaosp.proxy",
            "org.auroraaosp.interconnect",
            "org.kde.kdeconnect_tp",
        )
    }

    data class ResolvedPolicyPayload(
        val policyJson: JSONObject,
        val applicationUids: List<Int>,
        val exemptUids: List<Int>,
        val warnings: List<String>,
    )

    private fun enumerateUserIds(): List<Int> {
        val um = context.getSystemService(UserManager::class.java)
        val users = runCatching { um?.getUsers()?.map { it.id } }.getOrNull().orEmpty()
        return if (users.isNotEmpty()) users.distinct() else listOf(UserHandle.myUserId())
    }

    private fun listAllUserApps(): List<InstalledAppInfo> {
        val pm = context.packageManager
        val flags = PackageManager.ApplicationInfoFlags.of(0L)
        val myUserId = UserHandle.myUserId()
        val allApps = mutableListOf<ApplicationInfo>()
        for (userId in enumerateUserIds()) {
            val userApps = runCatching {
                pm.getInstalledApplicationsAsUser(flags, userId)
            }.getOrElse {
                if (userId == myUserId) pm.getInstalledApplications(flags) else emptyList()
            }
            allApps += userApps
        }

        val appEntries = allApps.filter { isAppUid(it.uid) }
        val byUid = appEntries.groupBy { it.uid }
        return appEntries.map { info ->
            val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val label = runCatching { pm.getApplicationLabel(info).toString() }
                .getOrDefault(info.packageName)
            val siblings = byUid[info.uid].orEmpty()
                .map { it.packageName }
                .distinct()
                .filter { it != info.packageName }
            val exempt = info.packageName in EXEMPT_PACKAGES || siblings.any { it in EXEMPT_PACKAGES }
            InstalledAppInfo(
                packageName = info.packageName,
                label = label,
                uid = info.uid,
                isSystem = isSystem,
                isExempt = exempt,
                sharedPackages = siblings,
            )
        }
    }

    fun listInstalledApps(): List<InstalledAppInfo> {
        val all = listAllUserApps()
        val myUserId = UserHandle.myUserId()
        return all
            .groupBy { it.packageName }
            .values
            .map { entries ->
                entries.firstOrNull { it.uid / PER_USER_RANGE == myUserId } ?: entries.first()
            }
            .sortedWith(compareBy<InstalledAppInfo> { it.isSystem }.thenBy { it.label.lowercase() })
    }

    fun resolveForDaemon(config: AppPolicyConfig): ResolvedPolicyPayload {
        val installed = listAllUserApps()
        val byPackage = installed.groupBy { it.packageName }
        val appUids = installed.map { it.uid }.distinct().sorted()
        val exemptUids = installed.filter { it.isExempt }.map { it.uid }.distinct().sorted()
        val exemptSet = exemptUids.toSet()

        val uidActions = linkedMapOf<Int, Pair<String, String>>() // uid -> (action, label)
        val warnings = mutableListOf<String>()

        config.packageActions.forEach { (pkg, action) ->
            val matches = byPackage[pkg]
            if (matches.isNullOrEmpty()) {
                warnings += "已忽略未安装应用：$pkg"
                return@forEach
            }
            for (app in matches) {
                if (app.uid in exemptSet && action != "direct") {
                    warnings += "系统豁免应用保持直连：${app.label}"
                    continue
                }
                val existing = uidActions[app.uid]
                if (existing != null && existing.first != action) {
                    warnings += "共享 UID(${app.uid}) 策略冲突，已保留 ${existing.second} 的策略"
                    continue
                }
                uidActions[app.uid] = action to app.packageName
            }
        }

        val rulesArr = JSONArray()
        uidActions.toSortedMap().forEach { (uid, pair) ->
            rulesArr.put(
                JSONObject()
                    .put("uid", uid)
                    .put("action", pair.first)
                    .put("label", pair.second)
            )
        }
        val policyJson = JSONObject()
            .put("version", 1)
            .put("mode", config.mode)
            .put("rules", rulesArr)

        return ResolvedPolicyPayload(
            policyJson = policyJson,
            applicationUids = appUids,
            exemptUids = exemptUids,
            warnings = warnings.distinct(),
        )
    }

    private fun isAppUid(uid: Int): Boolean {
        val appId = uid % PER_USER_RANGE
        return appId in 10_000..19_999
    }
}
