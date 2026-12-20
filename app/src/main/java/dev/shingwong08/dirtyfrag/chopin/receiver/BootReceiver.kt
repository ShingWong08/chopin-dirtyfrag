package dev.shingwong08.dirtyfrag.chopin.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.shingwong08.dirtyfrag.chopin.data.KEY_AUTORUN
import dev.shingwong08.dirtyfrag.chopin.data.deviceProtectedPreferences
import dev.shingwong08.dirtyfrag.chopin.exploit.ExploitRunner
import java.util.concurrent.atomic.AtomicBoolean

private val BOOT_ACTIONS = setOf(
    Intent.ACTION_BOOT_COMPLETED,
    Intent.ACTION_LOCKED_BOOT_COMPLETED,
)

private val isExploitRunning = AtomicBoolean(false)

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action !in BOOT_ACTIONS) {
            return
        }
        val prefs = deviceProtectedPreferences(context)
        if (!prefs.getBoolean(KEY_AUTORUN, false)) {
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
                    onLog = { },
                    onComplete = { },
                )
                runner.run()
            } finally {
                isExploitRunning.set(false)
                pendingResult.finish()
            }
        }
        workerThread.start()
    }
}
