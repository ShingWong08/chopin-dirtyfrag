package dev.shingwong08.dirtyfrag.chopin.screen

import android.content.res.ColorStateList
import android.os.Build
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.data.formatBootloaderState
import dev.shingwong08.dirtyfrag.chopin.data.isBootloaderLocked
import dev.shingwong08.dirtyfrag.chopin.data.readSelinuxStatus
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import dev.shingwong08.dirtyfrag.chopin.databinding.ItemDeviceInfoBinding
import dev.shingwong08.dirtyfrag.chopin.exploit.ExploitRunner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.util.concurrent.TimeUnit

// Paths written by rootd and bootstrap to signal daemon readiness and diagnostics.
private const val ROOTD_LOG_PATH = "/data/local/tmp/dirtyfrag-rootd.log"
private const val ROOTD_READY_MARKER = "/dev/dfroot-su-ready"

// Upper bound for verifying the newly started su broker responds to id -u.
private const val PROBE_TIMEOUT_SECONDS = 5L

// Limits how many trailing lines of rootd's log are appended on failure.
private const val ROOTD_LOG_LINE_LIMIT = 20

// Material 3 theme color attributes referenced by the status hero and device info rows.
private val ATTR_PRIMARY = com.google.android.material.R.attr.colorPrimary
private val ATTR_ON_PRIMARY = com.google.android.material.R.attr.colorOnPrimary
private val ATTR_ERROR = com.google.android.material.R.attr.colorError
private val ATTR_ERROR_CONTAINER = com.google.android.material.R.attr.colorErrorContainer
private val ATTR_ON_ERROR_CONTAINER = com.google.android.material.R.attr.colorOnErrorContainer
private val ATTR_ON_SURFACE = com.google.android.material.R.attr.colorOnSurface
private val ATTR_ON_SURFACE_VARIANT = com.google.android.material.R.attr.colorOnSurfaceVariant
private val ATTR_SURFACE_CONTAINER_HIGHEST =
    com.google.android.material.R.attr.colorSurfaceContainerHighest

private data class DeviceInfoRow(
    val iconRes: Int,
    val label: String,
    val value: String,
)

internal class StatusController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
    private val onLog: (String) -> Unit,
    private val onClearLog: () -> Unit,
    private val onSaveSettings: () -> Boolean,
) {
    private var exploitRunner: ExploitRunner? = null
    private var exploitJob: Job? = null
    private var probeJob: Job? = null
    private var isRunning = false

    enum class RootState { IDLE, RUNNING, ROOTED, FAILED }

    /**
     * Load device info, attach the action button listener, and render initial idle state.
     */
    fun setup() {
        populateDeviceInfo()
        setupListeners()
        renderStatus(RootState.IDLE)
        renderRootButton(isRunning = false)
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
            val selinuxStatus = withContext(Dispatchers.IO) {
                readSelinuxStatus()
            }
            val bootloaderLocked = withContext(Dispatchers.IO) {
                isBootloaderLocked()
            }
            renderDeviceInfoRows(selinuxStatus, bootloaderLocked)
        }
    }

    /**
     * Populate the device-info card rows using preloaded system properties.
     *
     * Parameters:
     *     Mandatory:
     *         - selinuxStatus (String): Output from getenforce or fallback label.
     *         - bootloaderLocked (Boolean): true when bootloader is locked or unknown.
     */
    private fun renderDeviceInfoRows(
        selinuxStatus: String,
        bootloaderLocked: Boolean,
    ) {
        var kernelVersion = System.getProperty("os.version")
        if (kernelVersion == null) {
            kernelVersion = ""
        }
        var bootloaderIcon = R.drawable.ic_lock_open
        if (bootloaderLocked) {
            bootloaderIcon = R.drawable.ic_lock
        }

        val rows = listOf(
            DeviceInfoRow(
                R.drawable.ic_phone,
                activity.getString(R.string.label_model),
                "${Build.BRAND} ${Build.MODEL}",
            ),
            DeviceInfoRow(
                R.drawable.ic_android,
                activity.getString(R.string.label_android),
                "${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})",
            ),
            DeviceInfoRow(
                R.drawable.ic_memory,
                activity.getString(R.string.label_kernel),
                kernelVersion,
            ),
            DeviceInfoRow(
                R.drawable.ic_shield,
                activity.getString(R.string.label_security_patch),
                Build.VERSION.SECURITY_PATCH,
            ),
            DeviceInfoRow(
                R.drawable.ic_lock,
                activity.getString(R.string.label_selinux),
                selinuxStatus,
            ),
            DeviceInfoRow(
                bootloaderIcon,
                activity.getString(R.string.label_bootloader),
                formatBootloaderState(bootloaderLocked),
            ),
        )

        val iconTint = ColorStateList.valueOf(resolveColor(ATTR_ON_SURFACE_VARIANT))
        binding.deviceInfoList.removeAllViews()
        for ((rowIndex, eachRow) in rows.withIndex()) {
            val rowBinding = ItemDeviceInfoBinding.inflate(
                activity.layoutInflater,
                binding.deviceInfoList,
                false,
            )
            rowBinding.infoIcon.setImageResource(eachRow.iconRes)
            rowBinding.infoIcon.imageTintList = iconTint
            rowBinding.infoLabel.text = eachRow.label
            rowBinding.infoValue.text = eachRow.value
            rowBinding.rowDivider.isVisible = rowIndex < rows.size - 1
            binding.deviceInfoList.addView(rowBinding.root)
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
        renderStatus(RootState.RUNNING)
        renderRootButton(isRunning = true)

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
        renderStatus(RootState.IDLE)
        binding.statusDetail.setText(R.string.status_detail_cancelled)
        renderRootButton(isRunning = false)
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
        renderRootButton(isRunning = false)
        if (exitCode == 0) {
            renderStatus(RootState.ROOTED)
            onLog("=== ROOT SUCCESS (exit 0) ===")
            verifyRootService()
        } else {
            renderStatus(RootState.FAILED)
            onLog("=== FAILED (exit $exitCode) ===")
            appendRootdLog()
        }
    }

    /**
     * Apply colors, icon, headline, detail text, and progress visibility for a status state.
     *
     * Parameters:
     *     Mandatory:
     *         - state (RootState): Current exploit lifecycle state.
     */
    private fun renderStatus(
        state: RootState,
    ) {
        val onSurface = resolveColor(ATTR_ON_SURFACE)
        val onSurfaceVariant = resolveColor(ATTR_ON_SURFACE_VARIANT)

        val discColor: Int
        val iconColor: Int
        val iconRes: Int
        val statusTextRes: Int
        val statusColor: Int
        val detailRes: Int
        var showProgress = false

        when (state) {
            RootState.IDLE -> {
                discColor = resolveColor(ATTR_SURFACE_CONTAINER_HIGHEST)
                iconColor = onSurfaceVariant
                iconRes = R.drawable.ic_shield
                statusTextRes = R.string.status_not_rooted
                statusColor = onSurface
                detailRes = R.string.status_detail_idle
            }
            RootState.RUNNING -> {
                discColor = resolveColor(ATTR_SURFACE_CONTAINER_HIGHEST)
                iconColor = activity.getColor(R.color.status_running)
                iconRes = R.drawable.ic_shield
                statusTextRes = R.string.status_running
                statusColor = onSurface
                detailRes = R.string.status_detail_running
                showProgress = true
            }
            RootState.ROOTED -> {
                discColor = resolveColor(ATTR_PRIMARY)
                iconColor = resolveColor(ATTR_ON_PRIMARY)
                iconRes = R.drawable.ic_shield_check
                statusTextRes = R.string.status_rooted
                statusColor = resolveColor(ATTR_PRIMARY)
                detailRes = R.string.status_detail_rooted
            }
            RootState.FAILED -> {
                discColor = resolveColor(ATTR_ERROR_CONTAINER)
                iconColor = resolveColor(ATTR_ON_ERROR_CONTAINER)
                iconRes = R.drawable.ic_shield_alert
                statusTextRes = R.string.status_failed
                statusColor = resolveColor(ATTR_ERROR)
                detailRes = R.string.status_detail_failed
            }
        }

        binding.statusDisc.backgroundTintList = ColorStateList.valueOf(discColor)
        binding.statusIcon.setImageResource(iconRes)
        binding.statusIcon.imageTintList = ColorStateList.valueOf(iconColor)
        binding.statusText.setText(statusTextRes)
        binding.statusText.setTextColor(statusColor)
        binding.statusDetail.setText(detailRes)
        binding.progressBar.isVisible = showProgress
    }

    /**
     * Switch the primary action button label and icon between Root and Stop states.
     *
     * Parameters:
     *     Mandatory:
     *         - isRunning (Boolean): true while the exploit is actively executing.
     */
    private fun renderRootButton(
        isRunning: Boolean,
    ) {
        if (isRunning) {
            binding.rootButton.setText(R.string.btn_stop)
            binding.rootButton.icon = null
        } else {
            binding.rootButton.setText(R.string.btn_root)
            binding.rootButton.setIconResource(R.drawable.ic_shield)
        }
    }

    /**
     * Append up to ROOTD_LOG_LINE_LIMIT trailing lines from rootd's log file if present.
     */
    private fun appendRootdLog() {
        val logFile = File(ROOTD_LOG_PATH)
        if (!logFile.exists()) {
            return
        }
        try {
            val lines = logFile.readLines()
            var startIndex = lines.size - ROOTD_LOG_LINE_LIMIT
            if (startIndex < 0) {
                startIndex = 0
            }
            val lineIterator = lines.listIterator(startIndex)
            while (lineIterator.hasNext()) {
                onLog(lineIterator.next())
            }
        } catch (exception: IOException) {
            Log.w(LOG_TAG, "Could not read rootd log", exception)
        }
    }

    /**
     * Probe /system/bin/su off the main thread to confirm rootd answers UID 0 requests.
     */
    private fun verifyRootService() {
        if (!File(ROOTD_READY_MARKER).exists()) {
            onLog(activity.getString(R.string.root_access_unavailable))
            appendRootdLog()
            return
        }
        val activeProbeJob = probeJob
        if (activeProbeJob != null) {
            activeProbeJob.cancel()
        }
        probeJob = activity.lifecycleScope.launch {
            val probeOutcome = withContext(Dispatchers.IO) {
                runSuProbe()
            }
            onLog(probeOutcome.first)
            if (!probeOutcome.second) {
                appendRootdLog()
            }
        }
    }

    /**
     * Run /system/bin/su -c "id -u" with a bounded timeout and return status message plus success.
     *
     * Returns:
     *     Pair<String, Boolean>: Localized result message and true if root UID 0 responded.
     */
    private fun runSuProbe(): Pair<String, Boolean> {
        var probeProcess: Process? = null
        try {
            val startedProcess = ProcessBuilder("/system/bin/su", "-c", "id -u")
                .redirectErrorStream(true)
                .start()
            probeProcess = startedProcess
            val finishedInTime = startedProcess.waitFor(PROBE_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!finishedInTime) {
                return Pair(activity.getString(R.string.root_access_probe_timeout), false)
            }
            val output = startedProcess.inputStream.bufferedReader().use { reader ->
                reader.readText().trim()
            }
            val exitCode = startedProcess.exitValue()
            if (exitCode == 0 && output == "0") {
                return Pair(activity.getString(R.string.root_access_ready), true)
            }

            return Pair(
                activity.getString(R.string.root_access_probe_failed, exitCode, output),
                false,
            )
        } catch (exception: Exception) {
            Log.e(LOG_TAG, "Root broker probe failed", exception)
            var exceptionDetail = exception.javaClass.simpleName
            val message = exception.message
            if (message != null) {
                exceptionDetail = message
            }

            return Pair(
                activity.getString(R.string.root_access_probe_exception, exceptionDetail),
                false,
            )
        } finally {
            if (probeProcess != null) {
                probeProcess.destroyForcibly()
            }
        }
    }

    /**
     * Resolve a Material theme color attribute against the root view context.
     *
     * Parameters:
     *     Mandatory:
     *         - attrRes (Int): Material color attribute resource ID.
     * Returns:
     *     Int: Resolved ARGB color integer.
     */
    private fun resolveColor(
        attrRes: Int,
    ): Int {
        return MaterialColors.getColor(binding.root, attrRes)
    }
}
