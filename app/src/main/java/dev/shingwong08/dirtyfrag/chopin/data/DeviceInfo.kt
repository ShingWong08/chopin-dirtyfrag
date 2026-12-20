package dev.shingwong08.dirtyfrag.chopin.data

import android.util.Log
import java.util.concurrent.TimeUnit

// Keeps device-info subprocess probes from stalling the UI loader.
private const val COMMAND_TIMEOUT_SECONDS = 2L

// Fallback labels shown when a system property or command cannot be read.
private const val SELINUX_UNKNOWN = "Unknown"
private const val BOOTLOADER_LOCKED = "Locked"
private const val BOOTLOADER_UNLOCKED = "Unlocked"

// Android sets ro.boot.flash.locked to "1" when the bootloader is locked.
private const val BOOTLOADER_LOCKED_VALUE = "1"

internal data class DeviceSnapshot(
    val selinuxStatus: String,
    val isBootloaderLocked: Boolean,
)

/**
 * Collect SELinux enforcement mode and bootloader lock state in one background call.
 *
 * Returns:
 *     DeviceSnapshot: Snapshot containing SELinux status and bootloader lock state.
 */
internal fun loadDeviceSnapshot(): DeviceSnapshot {
    return DeviceSnapshot(
        selinuxStatus = readSelinuxStatus(),
        isBootloaderLocked = isBootloaderLocked(),
    )
}

/**
 * Read the current SELinux enforcement mode via getenforce.
 *
 * Returns:
 *     String: Trimmed getenforce output, or "Unknown" when unavailable.
 */
internal fun readSelinuxStatus(): String {
    val status = readCommandLine(arrayOf("getenforce"))
    if (status != null) {
        return status
    }

    return SELINUX_UNKNOWN
}

/**
 * Query whether the device bootloader is locked via ro.boot.flash.locked.
 * Defaults to true when the property cannot be read.
 *
 * Returns:
 *     Boolean: true if locked or unknown, false if explicitly unlocked.
 */
internal fun isBootloaderLocked(): Boolean {
    val lockedValue = readCommandLine(arrayOf("getprop", "ro.boot.flash.locked"))
    if (lockedValue == null) {
        return true
    }

    return lockedValue == BOOTLOADER_LOCKED_VALUE
}

/**
 * Convert a bootloader lock state into its display label.
 *
 * Parameters:
 *     Mandatory:
 *         - isLocked (Boolean): Result from isBootloaderLocked().
 * Returns:
 *     String: "Locked" or "Unlocked".
 */
internal fun formatBootloaderState(
    isLocked: Boolean,
): String {
    if (isLocked) {
        return BOOTLOADER_LOCKED
    }

    return BOOTLOADER_UNLOCKED
}

/**
 * Run a short command and return its first line of output, or null on error or timeout.
 *
 * Parameters:
 *     Mandatory:
 *         - command (Array<String>): Executable and arguments.
 * Returns:
 *     String?: Trimmed first output line, or null when missing or failed.
 */
internal fun readCommandLine(
    command: Array<String>,
): String? {
    try {
        val process = ProcessBuilder(*command)
            .redirectErrorStream(true)
            .start()
        try {
            val finishedInTime = process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!finishedInTime) {
                return null
            }

            process.inputStream.bufferedReader().use { reader ->
                val line = reader.readLine()
                if (line == null) {
                    return null
                }

                return line.trim()
            }
        } finally {
            process.destroyForcibly()
        }
    } catch (exception: Exception) {
        Log.w(LOG_TAG, "Could not run ${command[0]}", exception)

        return null
    }
}
