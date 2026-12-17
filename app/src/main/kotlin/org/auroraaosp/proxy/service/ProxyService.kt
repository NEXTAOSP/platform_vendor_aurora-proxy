// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.service

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.auroraaosp.proxy.account.AccountStore
import org.auroraaosp.proxy.account.ZeroTierAccountClient
import org.auroraaosp.proxy.data.DaemonClient
import org.auroraaosp.proxy.data.PackageUidResolver
import org.auroraaosp.proxy.data.ProxyRepository
import org.auroraaosp.proxy.data.ZeroTierClient

class ProxyTileService : TileService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val daemon = DaemonClient()
    private var clickInFlight = false

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        if (clickInFlight) return
        clickInFlight = true
        scope.launch {
            try {
                val status = daemon.getStatus()
                if (status.isRunning) {
                    daemon.stop()
                } else {
                    val payload = withContext(Dispatchers.IO) {
                        val repo = ProxyRepository(applicationContext)
                        val state = repo.loadState()
                        repo.buildStartRequestPayload(state, PackageUidResolver(applicationContext))
                    }
                    payload.onSuccess { daemon.start(it.payload) }
                }
                refreshTile()
            } finally {
                clickInFlight = false
            }
        }
    }

    private fun refreshTile() {
        scope.launch {
            val status = daemon.getStatus()
            qsTile?.apply {
                state = when {
                    !status.daemonReachable -> Tile.STATE_UNAVAILABLE
                    status.isRunning -> Tile.STATE_ACTIVE
                    else -> Tile.STATE_INACTIVE
                }
                subtitle = when {
                    !status.daemonReachable -> "守护进程未就绪"
                    status.isRunning -> "无感透明代理"
                    else -> "已关闭"
                }
                updateTile()
            }
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}

object ProxyBootScheduler {
    private const val JOB_ID = 4211

    fun schedule(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        val job = JobInfo.Builder(JOB_ID, ComponentName(context, ProxyBootJobService::class.java))
            .setMinimumLatency(0L)
            .setOverrideDeadline(5_000L)
            .build()
        runCatching { scheduler.schedule(job) }
    }
}

class ProxyBootJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var bootJob: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        bootJob?.cancel()
        bootJob = scope.launch {
            try {
                val repo = ProxyRepository(applicationContext)
                val state = repo.loadState()
                val zeroTier = ZeroTierClient()
                val accountConfig = AccountStore(applicationContext).config
                val accountRestored = accountConfig != null && runCatching {
                    ZeroTierAccountClient(zeroTier).restore(accountConfig)
                }.isSuccess
                var zeroTierStarted = accountRestored
                if (!accountRestored && state.zeroTier.autoConnectOnBoot && state.zeroTier.activeNetworkId.isNotBlank()) {
                    val net = state.zeroTier.networks.find { it.networkId == state.zeroTier.activeNetworkId }
                    if (net != null) {
                        zeroTierStarted = zeroTier.start(net.networkId, net.allowGlobal).isSuccess
                    }
                }
                if (state.settings.autoStartOnBoot && state.profiles.isNotEmpty()) {
                    // Wait briefly for aurorazt0 CIDRs so ZeroTier subnets are included in bypass_networks.
                    if (zeroTierStarted && state.zeroTier.autoBypassInProxy) {
                        val deadline = System.currentTimeMillis() + 8_000L
                        while (isActive && System.currentTimeMillis() < deadline) {
                            if (zeroTier.currentBypassCidrs().isNotEmpty()) break
                            delay(500L)
                        }
                    }
                    // Wait for aurora_proxy_daemon readiness with backoff.
                    val daemon = DaemonClient()
                    val backoffMs = longArrayOf(500L, 1_000L, 1_500L, 2_000L, 3_000L, 3_000L, 4_000L, 5_000L, 5_000L, 5_000L)
                    var status = daemon.getStatus()
                    for (waitMs in backoffMs) {
                        if (status.daemonReachable || !isActive) break
                        delay(waitMs)
                        status = daemon.getStatus()
                    }
                    if (status.daemonReachable && !status.isRunning) {
                        val payload = repo.buildStartRequestPayload(state, PackageUidResolver(applicationContext))
                        payload.onSuccess { daemon.start(it.payload) }
                    }
                }
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        bootJob?.cancel()
        bootJob = null
        return true
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}

class ProxyBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        ProfileSyncScheduler.schedule(context)
        ProxyBootScheduler.schedule(context)
    }
}

object ProxyPackageSyncScheduler {
    private const val JOB_ID = 4212
    private const val DEBOUNCE_MS = 3_000L
    private const val DEADLINE_MS = 10_000L

    fun schedule(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        scheduler.cancel(JOB_ID)
        val job = JobInfo.Builder(JOB_ID, ComponentName(context, ProxyPackageSyncJobService::class.java))
            .setMinimumLatency(DEBOUNCE_MS)
            .setOverrideDeadline(DEADLINE_MS)
            .build()
        runCatching { scheduler.schedule(job) }
    }
}

class ProxyPackageSyncJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var syncJob: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        syncJob?.cancel()
        syncJob = scope.launch {
            try {
                val daemon = DaemonClient()
                val status = daemon.getStatus()
                if (!status.isRunning) return@launch
                // Re-apply resolved UID routing table cleanly when packages are installed/removed.
                val repo = ProxyRepository(applicationContext)
                val state = repo.loadState()
                val payload = repo.buildStartRequestPayload(state, PackageUidResolver(applicationContext))
                payload.onSuccess { daemon.refreshRouting(it.payload) }
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        syncJob?.cancel()
        syncJob = null
        return true
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}

class ProxyPackageReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REMOVED) {
            return
        }
        if (action == Intent.ACTION_PACKAGE_REMOVED && intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) {
            return
        }
        ProxyPackageSyncScheduler.schedule(context)
    }
}
