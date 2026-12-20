package dev.shingwong08.dirtyfrag.chopin.screen

import android.os.Build
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.loadDeviceSnapshot
import dev.shingwong08.dirtyfrag.chopin.databinding.ScreenStatusBinding
import dev.shingwong08.dirtyfrag.chopin.exploit.ExploitRunner
import dev.shingwong08.dirtyfrag.chopin.exploit.isRootServiceReady
import dev.shingwong08.dirtyfrag.chopin.exploit.probeRootService
import dev.shingwong08.dirtyfrag.chopin.exploit.readRootdLogTail
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class StatusController(
    private val activity: AppCompatActivity,
    private val binding: ScreenStatusBinding,
    private val onLog: (String) -> Unit,
    private val onClearLog: () -> Unit,
    private val onSaveSettings: () -> Boolean,
) {
    private var exploitRunner: ExploitRunner? = null
    private var exploitJob: Job? = null
    private var probeJob: Job? = null
    private var isRunning = false

    /**
     * Load device info, attach the action button listener, and render initial idle state.
     */
    fun setup() {
        populateDeviceInfo()
        setupListeners()
        renderStatusHero(activity, binding, RootState.IDLE)
        renderRootButton(binding, isRunning = false)
    }

    /**
     * Cancel any active exploit runner and background coroutine jobs on destroy.
     */
    fun shutdown() {
        val activeRunner = exploitRunner
        if (activeRunner != null) {
            activeRunner.cancel()
        }
        exploitRunner = null
        val activeExploitJob = exploitJob
        if (activeExploitJob != null) {
            activeExploitJob.cancel()
        }
        val activeProbeJob = probeJob
        if (activeProbeJob != null) {
            activeProbeJob.cancel()
        }
    }

    /**
     * Attach click handling to toggle between starting and stopping the exploit.
     */
    private fun setupListeners() {
        binding.rootButton.setOnClickListener {
            if (isRunning) {
                stopExploit()
            } else {
                confirmAndRun()
            }
        }
    }

    /**
     * Read SELinux and bootloader state off the main thread, then render the device card.
     */
    private fun populateDeviceInfo() {
        activity.lifecycleScope.launch {
            val snapshot = withContext(Dispatchers.IO) {
                loadDeviceSnapshot()
            }
            renderDeviceInfoRows(activity, binding.deviceInfoList, snapshot)
        }
    }

    /**
     * Ask the user to confirm before running the temporary root exploit.
     */
    private fun confirmAndRun() {
        val title = activity.getString(R.string.confirm_root_title, Build.MODEL)
        MaterialAlertDialogBuilder(activity)
            .setTitle(title)
            .setMessage(R.string.confirm_root_message)
            .setPositiveButton(R.string.confirm_root_action) { _, _ -> startExploit() }
            .setNegativeButton(R.string.confirm_cancel, null)
            .show()
    }

    /**
     * Commit settings, reset logs, and run ExploitRunner on Dispatchers.IO.
     */
    private fun startExploit() {
        if (!onSaveSettings()) {
            return
        }
        isRunning = true
        onClearLog()
        renderStatusHero(activity, binding, RootState.RUNNING)
        renderRootButton(binding, isRunning = true)

        val runner = ExploitRunner(
            context = activity.applicationContext,
            onLog = { line -> activity.runOnUiThread { onLog(line) } },
            onComplete = { exitCode -> activity.runOnUiThread { onExploitFinished(exitCode) } },
        )
        exploitRunner = runner
        exploitJob = activity.lifecycleScope.launch(Dispatchers.IO) {
            runner.run()
        }
    }

    /**
     * Cancel the running exploit and revert the status card to idle.
     */
    private fun stopExploit() {
        val runningRunner = exploitRunner
        if (runningRunner != null) {
            runningRunner.cancel()
        }
        exploitRunner = null
        val activeExploitJob = exploitJob
        if (activeExploitJob != null) {
            activeExploitJob.cancel()
        }
        isRunning = false
        renderStatusHero(activity, binding, RootState.IDLE)
        binding.statusDetail.setText(R.string.status_detail_cancelled)
        renderRootButton(binding, isRunning = false)
        onLog("--- Cancelled by user ---")
    }

    /**
     * Update UI state after the exploit completes and trigger verification or log tailing.
     *
     * Parameters:
     *     Mandatory:
     *         - exitCode (Int): Exit code from ExploitRunner.
     */
    private fun onExploitFinished(
        exitCode: Int,
    ) {
        isRunning = false
        exploitRunner = null
        renderRootButton(binding, isRunning = false)
        if (exitCode == 0) {
            renderStatusHero(activity, binding, RootState.ROOTED)
            onLog("=== ROOT SUCCESS (exit 0) ===")
            verifyRootService()
        } else {
            renderStatusHero(activity, binding, RootState.FAILED)
            onLog("=== FAILED (exit $exitCode) ===")
            appendRootdLogAsync()
        }
    }

    /**
     * Probe /system/bin/su off the main thread to confirm rootd answers UID 0 requests.
     */
    private fun verifyRootService() {
        if (!isRootServiceReady()) {
            onLog(activity.getString(R.string.root_access_unavailable))
            appendRootdLogAsync()
            return
        }
        val activeProbeJob = probeJob
        if (activeProbeJob != null) {
            activeProbeJob.cancel()
        }
        val appContext = activity.applicationContext
        probeJob = activity.lifecycleScope.launch {
            val probeResult = withContext(Dispatchers.IO) {
                probeRootService(appContext)
            }
            onLog(probeResult.message)
            if (!probeResult.isSuccess) {
                appendRootdLogAsync()
            }
        }
    }

    /**
     * Read trailing lines from rootd's log off the main thread and append them to the log view.
     */
    private fun appendRootdLogAsync() {
        activity.lifecycleScope.launch {
            val tailLines = withContext(Dispatchers.IO) {
                readRootdLogTail()
            }
            for (eachLine in tailLines) {
                onLog(eachLine)
            }
        }
    }
}
