package dev.shingwong08.dirtyfrag.chopin.data

import android.os.Build
import android.util.Log
import java.util.concurrent.TimeUnit

private const val COMMAND_TIMEOUT_SECONDS = 2L
private const val BOOTLOADER_LOCKED = "Locked"
private const val BOOTLOADER_UNLOCKED = "Unlocked"

internal fun readCommandLine(command: Array<String>): String? {
    try {
        val process = ProcessBuilder(*command)
            .redirectErrorStream(true)
            .start()
        try {
            if (!process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                return null
            }
            val reader = process.inputStream.bufferedReader()
            try {
                val line = reader.readLine()
                if (line == null) {
                    return null
                }
                return line.trim()
            } finally {
                reader.close()
            }
        } finally {
            process.destroyForcibly()
        }
    } catch (exception: Exception) {
        Log.w(LOG_TAG, "Could not run ${command[0]}", exception)
        return null
    }
}

internal fun readSelinuxStatus(): String {
    val status = readCommandLine(arrayOf("getenforce"))
    if (status != null) {
        return status
    }
    return "Unknown"
}

internal fun readBootloaderState(): String {
    var isLocked = true
    val lockedValue = readCommandLine(arrayOf("getprop", "ro.boot.flash.locked"))
    if (lockedValue != null) {
        isLocked = lockedValue == "1"
    }
    if (isLocked) {
        return BOOTLOADER_LOCKED
    }
    return BOOTLOADER_UNLOCKED
}

internal fun isBootloaderLocked(): Boolean {
    return readBootloaderState() == BOOTLOADER_LOCKED
}
