package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import android.content.SharedPreferences

internal const val PREFERENCES_NAME = "dirtyfrag"
internal const val KEY_SU_MANAGER = "su_manager"
internal const val KEY_AUTORUN = "autorun"
internal const val KEY_SOFT_REBOOT = "soft_reboot"
internal const val KEY_DISABLE_MODULES = "disable_modules"
internal const val DEFAULT_SU_MANAGER = ""
internal const val LOG_TAG = "DirtyFrag"

internal fun deviceProtectedPreferences(context: Context): SharedPreferences {
    val deviceContext = context.createDeviceProtectedStorageContext()
    return deviceContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)
}

internal fun readSuManager(preferences: SharedPreferences): String {
    val storedManager = preferences.getString(KEY_SU_MANAGER, DEFAULT_SU_MANAGER)
    if (storedManager == null) {
        return DEFAULT_SU_MANAGER
    }
    return storedManager.trim()
}

internal data class SuManagerOption(
    val label: String,
    val packageName: String,
) {
    override fun toString(): String = label
}

internal val SU_MANAGER_OPTIONS = listOf(
    SuManagerOption("DirtyFrag (built-in)", ""),
    SuManagerOption("KernelSU", "me.weishu.kernelsu"),
    SuManagerOption("APatch", "me.bmax.apatch"),
)
