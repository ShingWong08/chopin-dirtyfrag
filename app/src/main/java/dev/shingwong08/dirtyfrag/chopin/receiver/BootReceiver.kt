package dev.shingwong08.dirtyfrag.chopin.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import dev.shingwong08.dirtyfrag.chopin.data.KEY_AUTORUN
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.data.deviceProtectedPreferences
import dev.shingwong08.dirtyfrag.chopin.exploit.ExploitRunner
import java.util.concurrent.atomic.AtomicBoolean

// Support direct-boot locked broadcast so autorun works before first unlock.
private val BOOT_ACTIONS = setOf(
    Intent.ACTION_BOOT_COMPLETED,
    Intent.ACTION_LOCKED_BOOT_COMPLETED,
)

// Prevents concurrent exploit runs if both locked and unlocked broadcasts fire.
private val isExploitRunning = AtomicBoolean(false)

class BootReceiver : BroadcastReceiver() {
    /**
     * Trigger ExploitRunner on boot when autorun is enabled and no run is active.
     *
     * Parameters:
     *     Mandatory:
     *         - context (Context): Receiver context.
     *         - intent (Intent): Received broadcast intent.
     */
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        if (intent.action !in BOOT_ACTIONS) {
            return
        }
        val preferences = deviceProtectedPreferences(context)
        if (!preferences.getBoolean(KEY_AUTORUN, false)) {
            return
        }
        if (!isExploitRunning.compareAndSet(false, true)) {
            return
        }

        val appContext = context.applicationContext
        val pendingResult = goAsync()
        val workerThread = Thread {
            try {
                val runner = ExploitRunner(
                    context = appContext,
                    onLog = { line -> Log.d(LOG_TAG, line) },
                    onComplete = { exitCode -> logBootResult(exitCode) },
                )
                runner.run()
            } finally {
                isExploitRunning.set(false)
                pendingResult.finish()
            }
        }
        workerThread.start()
    }

    /**
     * Record the outcome of an autorun exploit attempt in logcat.
     *
     * Parameters:
     *     Mandatory:
     *         - exitCode (Int): Exit code returned by ExploitRunner.
     */
    private fun logBootResult(
        exitCode: Int,
    ) {
        if (exitCode == 0) {
            Log.i(LOG_TAG, "Boot autorun completed successfully")
        } else {
            Log.w(LOG_TAG, "Boot autorun finished with exit code $exitCode")
        }
    }
}
