package dev.shingwong08.dirtyfrag.chopin.screen

import android.content.res.ColorStateList
import android.os.Build
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.data.isBootloaderLocked
import dev.shingwong08.dirtyfrag.chopin.data.readBootloaderState
import dev.shingwong08.dirtyfrag.chopin.data.readSelinuxStatus
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import dev.shingwong08.dirtyfrag.chopin.databinding.ItemDeviceInfoBinding
import dev.shingwong08.dirtyfrag.chopin.exploit.ExploitRunner
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val ROOTD_LOG_PATH = "/data/local/tmp/dirtyfrag-rootd.log"
private const val ROOTD_READY_MARKER = "/dev/dfroot-su-ready"
private const val PROBE_TIMEOUT_SECONDS = 5L
private const val ROOTD_LOG_LINE_LIMIT = 20

class StatusController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
    private val onLog: (String) -> Unit,
    private val onClearLog: () -> Unit,
    private val onSaveSettings: () -> Boolean,
) {
    private val executor = Executors.newSingleThreadExecutor()
    private var exploitRunner: ExploitRunner? = null
    private var isRunning = false

    enum class RootState { IDLE, RUNNING, ROOTED, FAILED }

    fun setup() {
        populateDeviceInfo()
        setupListeners()
        renderStatus(RootState.IDLE)
        renderRootButton(isRunning = false)
    }

    fun shutdown() {
        executor.shutdownNow()
    }

    private fun setupListeners() {
        binding.rootButton.setOnClickListener {
            if (isRunning) {
                stopExploit()
            } else {
                confirmAndRun()
            }
        }
    }

    private fun populateDeviceInfo() {
        var kernelVersion = System.getProperty("os.version")
        if (kernelVersion == null) {
            kernelVersion = ""
        }
        val bootloaderState = readBootloaderState()
        val bootloaderLocked = isBootloaderLocked()

        val rows = listOf(
            Triple(
                R.drawable.ic_phone,
                activity.getString(R.string.label_model),
                "${Build.BRAND} ${Build.MODEL}",
            ),
            Triple(
                R.drawable.ic_android,
                activity.getString(R.string.label_android),
                "${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})",
            ),
            Triple(R.drawable.ic_memory, activity.getString(R.string.label_kernel), kernelVersion),
            Triple(
                R.drawable.ic_shield,
                activity.getString(R.string.label_security_patch),
                Build.VERSION.SECURITY_PATCH,
            ),
            Triple(
                R.drawable.ic_lock,
                activity.getString(R.string.label_selinux),
                readSelinuxStatus(),
            ),
            Triple(
                if (bootloaderLocked) R.drawable.ic_lock else R.drawable.ic_lock_open,
                activity.getString(R.string.label_bootloader),
                bootloaderState,
            ),
        )

        val iconTint = ColorStateList.valueOf(resolveColor(ATTR_ON_SURFACE_VARIANT))
        binding.deviceInfoList.removeAllViews()
        for (rowIndex in rows.indices) {
            val eachRow = rows[rowIndex]
            val rowBinding =
                ItemDeviceInfoBinding.inflate(
                    activity.layoutInflater,
                    binding.deviceInfoList,
                    false,
                )
            rowBinding.infoIcon.setImageResource(eachRow.first)
            rowBinding.infoIcon.imageTintList = iconTint
            rowBinding.infoLabel.text = eachRow.second
            rowBinding.infoValue.text = eachRow.third
            rowBinding.rowDivider.isVisible = rowIndex < rows.size - 1
            binding.deviceInfoList.addView(rowBinding.root)
        }
    }

    private fun confirmAndRun() {
        MaterialAlertDialogBuilder(activity)
            .setTitle("Root ${Build.MODEL}?")
            .setMessage(
                "This will exploit CVE-2026-43284 to temporarily root your device. " +
                    "Root is lost on reboot. The process modifies kernel page caches only — " +
                    "no permanent changes are made to your device.",
            )
            .setPositiveButton("Root") { _, _ -> startExploit() }
            .setNegativeButton("Cancel", null)
            .show()
    }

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
        executor.submit { runner.run() }
    }

    private fun stopExploit() {
        val runningRunner = exploitRunner
        if (runningRunner != null) {
            runningRunner.cancel()
        }
        exploitRunner = null
        isRunning = false
        renderStatus(RootState.IDLE)
        binding.statusDetail.setText(R.string.status_detail_cancelled)
        renderRootButton(isRunning = false)
        onLog("--- Cancelled by user ---")
    }

    private fun onExploitFinished(exitCode: Int) {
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

    private fun renderStatus(state: RootState) {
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

    private fun renderRootButton(isRunning: Boolean) {
        if (isRunning) {
            binding.rootButton.setText(R.string.btn_stop)
            binding.rootButton.icon = null
        } else {
            binding.rootButton.setText(R.string.btn_root)
            binding.rootButton.setIconResource(R.drawable.ic_shield)
        }
    }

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

    private fun verifyRootService() {
        if (!File(ROOTD_READY_MARKER).exists()) {
            onLog(activity.getString(R.string.root_access_unavailable))
            appendRootdLog()
            return
        }
        executor.submit {
            var resultMessage = activity.getString(R.string.root_access_unavailable)
            var isReady = false
            var probeProcess: Process? = null
            try {
                val startedProcess = ProcessBuilder("/system/bin/su", "-c", "id -u")
                    .redirectErrorStream(true)
                    .start()
                probeProcess = startedProcess
                if (!startedProcess.waitFor(PROBE_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                    resultMessage = activity.getString(R.string.root_access_probe_timeout)
                } else {
                    val reader = startedProcess.inputStream.bufferedReader()
                    var output = ""
                    try {
                        output = reader.readText().trim()
                    } finally {
                        reader.close()
                    }
                    val exitCode = startedProcess.exitValue()
                    if (exitCode == 0 && output == "0") {
                        resultMessage = activity.getString(R.string.root_access_ready)
                        isReady = true
                    } else {
                        resultMessage = activity.getString(
                            R.string.root_access_probe_failed,
                            exitCode,
                            output,
                        )
                    }
                }
            } catch (exception: Exception) {
                Log.e(LOG_TAG, "Root broker probe failed", exception)
                var exceptionDetail = exception.javaClass.simpleName
                val message = exception.message
                if (message != null) {
                    exceptionDetail = message
                }
                resultMessage = activity.getString(
                    R.string.root_access_probe_exception,
                    exceptionDetail,
                )
            } finally {
                val runningProcess = probeProcess
                if (runningProcess != null) {
                    runningProcess.destroyForcibly()
                }
            }
            activity.runOnUiThread {
                onLog(resultMessage)
                if (!isReady) {
                    appendRootdLog()
                }
            }
        }
    }

    private fun resolveColor(attrRes: Int): Int {
        return MaterialColors.getColor(binding.root, attrRes)
    }

    private companion object {
        val ATTR_PRIMARY = com.google.android.material.R.attr.colorPrimary
        val ATTR_ON_PRIMARY = com.google.android.material.R.attr.colorOnPrimary
        val ATTR_ERROR = com.google.android.material.R.attr.colorError
        val ATTR_ERROR_CONTAINER = com.google.android.material.R.attr.colorErrorContainer
        val ATTR_ON_ERROR_CONTAINER = com.google.android.material.R.attr.colorOnErrorContainer
        val ATTR_ON_SURFACE = com.google.android.material.R.attr.colorOnSurface
        val ATTR_ON_SURFACE_VARIANT = com.google.android.material.R.attr.colorOnSurfaceVariant
        val ATTR_SURFACE_CONTAINER_HIGHEST =
            com.google.android.material.R.attr.colorSurfaceContainerHighest
    }
}
