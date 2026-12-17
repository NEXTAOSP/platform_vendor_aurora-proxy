// SPDX-License-Identifier: Apache-2.0
package org.auroraaosp.proxy.service

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.auroraaosp.proxy.data.DaemonClient
import org.auroraaosp.proxy.data.ProxyRepository
import org.json.JSONObject

/** Hourly, network-constrained subscription check. It never stops a running core. */
class ProfileSyncJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var syncJob: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        syncJob?.cancel()
        syncJob = scope.launch {
            try {
                val result = ProfileSync.run(applicationContext)
                getSharedPreferences("profile_sync", MODE_PRIVATE).edit()
                    .putString("last_error", result.errors.joinToString("\n"))
                    .putLong("last_run", System.currentTimeMillis())
                    .apply()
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

object ProfileSyncScheduler {
    private const val JOB_ID = 4210
    private const val INTERVAL_MS = 60 * 60 * 1000L

    fun schedule(context: Context) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        if (scheduler.getPendingJob(JOB_ID) != null) return
        val job = JobInfo.Builder(JOB_ID, ComponentName(context, ProfileSyncJobService::class.java))
            .setPersisted(true)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPeriodic(INTERVAL_MS)
            .build()
        runCatching { scheduler.schedule(job) }
    }

    fun cancel(context: Context) {
        context.getSystemService(JobScheduler::class.java)?.cancel(JOB_ID)
    }
}

object ProfileSync {
    data class Result(val updated: Int, val errors: List<String>)

    private data class ProfileMetaUpdate(
        val lastUpdatedMs: Long,
        val uploadBytes: Long,
        val downloadBytes: Long,
        val totalBytes: Long,
        val expireEpochSec: Long,
    )

    suspend fun run(context: Context): Result = withContext(Dispatchers.IO) {
        val repo = ProxyRepository(context)
        val initialState = repo.loadState()
        if (initialState.profiles.isEmpty()) return@withContext Result(0, emptyList())
        val daemon = DaemonClient()
        val status = daemon.getStatus()
        val overrides = initialState.settings.toDaemonOverrideJson()
        val errors = mutableListOf<String>()
        val updatedMeta = mutableMapOf<String, ProfileMetaUpdate>()
        for (profile in initialState.profiles) {
            if (profile.url.isBlank()) continue
            val fetchedResult = repo.fetchSubscription(profile.url)
            if (fetchedResult.isFailure) {
                errors += "${profile.name}: ${fetchedResult.exceptionOrNull()?.message}"
                continue
            }
            val fetched = fetchedResult.getOrThrow()
            // Validate first. If it fails, the previous profile and running core stay untouched.
            val validated = daemon.compilePreview(fetched.content, false, overrides)
            if (validated.isFailure) {
                errors += "${profile.name}: ${validated.exceptionOrNull()?.message}"
                continue
            }
            // If the effective (compiled) config is identical, only refresh metadata.
            // Reloading an unchanged config would needlessly reset established connections.
            val oldContent = repo.readProfileContent(profile.id)
            val oldCompiled = if (oldContent.isBlank()) null else
                daemon.compilePreview(oldContent, false, overrides).getOrNull()
            val unchanged = oldCompiled != null &&
                oldCompiled.trim() == validated.getOrThrow().trim()
            if (!unchanged) {
                val isActiveRunning = status.isRunning && profile.id == initialState.activeProfileId
                if (isActiveRunning) {
                    val req = JSONObject()
                        .put("profile_yaml", fetched.content)
                        .put("subscription", false)
                        .put("overrides", overrides)
                    val reload = daemon.reload(req)
                    if (reload.isFailure) {
                        errors += "${profile.name}: 热重载失败 ${reload.exceptionOrNull()?.message}"
                        continue
                    }
                }
                repo.writeProfileContent(profile.id, fetched.content)
            }
            updatedMeta[profile.id] = ProfileMetaUpdate(
                lastUpdatedMs = System.currentTimeMillis(),
                uploadBytes = fetched.uploadBytes,
                downloadBytes = fetched.downloadBytes,
                totalBytes = fetched.totalBytes,
                expireEpochSec = fetched.expireEpochSec,
            )
        }
        if (updatedMeta.isNotEmpty()) {
            // Atomically re-load latest state and merge ONLY synced profile metadata fields
            // so concurrent user edits are never clobbered.
            repo.updateState { latest ->
                latest.copy(
                    profiles = latest.profiles.map { p ->
                        val meta = updatedMeta[p.id] ?: return@map p
                        p.copy(
                            lastUpdatedMs = meta.lastUpdatedMs,
                            uploadBytes = meta.uploadBytes,
                            downloadBytes = meta.downloadBytes,
                            totalBytes = meta.totalBytes,
                            expireEpochSec = meta.expireEpochSec,
                        )
                    }
                )
            }
        }
        Result(updatedMeta.size, errors)
    }
}
