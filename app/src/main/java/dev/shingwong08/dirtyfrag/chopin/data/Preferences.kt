package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import android.content.SharedPreferences

// SharedPreferences file name; matches the XML path read by bootstrap/prefs.c.
private const val PREFERENCES_NAME = "dirtyfrag"

// Keys shared with bootstrap/prefs.c when reading app preferences from XML.
private const val KEY_SU_MANAGER = "su_manager"
private const val KEY_AUTORUN = "autorun"
private const val KEY_SOFT_REBOOT = "soft_reboot"
private const val KEY_DISABLE_MODULES = "disable_modules"

// Logcat tag shared across all app components.
internal const val LOG_TAG = "DirtyFrag"

internal data class AppSettings(
    val suManagerPackage: String,
    val isAutorunEnabled: Boolean,
    val isSoftRebootEnabled: Boolean,
    val isDisableModulesEnabled: Boolean,
)

/**
 * Open the device-protected SharedPreferences store so BootReceiver and bootstrap
 * can read settings before credential-encrypted storage is unlocked.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Any app or component context.
 * Returns:
 *     SharedPreferences: Device-protected preferences instance.
 */
internal fun deviceProtectedPreferences(
    context: Context,
): SharedPreferences {
    val deviceContext = context.createDeviceProtectedStorageContext()

    return deviceContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)
}

/**
 * Load all user-configurable app settings from device-protected SharedPreferences.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Any app or component context.
 * Returns:
 *     AppSettings: Current settings snapshot with safe defaults.
 */
internal fun readAppSettings(
    context: Context,
): AppSettings {
    val preferences = deviceProtectedPreferences(context)
    val storedManager = preferences.getString(KEY_SU_MANAGER, DEFAULT_SU_MANAGER)
    var suManagerPackage = DEFAULT_SU_MANAGER
    if (storedManager != null) {
        suManagerPackage = storedManager.trim()
    }

    return AppSettings(
        suManagerPackage = suManagerPackage,
        isAutorunEnabled = preferences.getBoolean(KEY_AUTORUN, false),
        isSoftRebootEnabled = preferences.getBoolean(KEY_SOFT_REBOOT, false),
        isDisableModulesEnabled = preferences.getBoolean(KEY_DISABLE_MODULES, false),
    )
}

/**
 * Synchronously persist app settings so bootstrap sees updates immediately.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Any app or component context.
 *         - settings (AppSettings): Setting values to commit.
 * Returns:
 *     Boolean: true if SharedPreferences.Editor.commit() succeeded.
 */
internal fun writeAppSettings(
    context: Context,
    settings: AppSettings,
): Boolean {
    val editor = deviceProtectedPreferences(context).edit()
    editor.putString(KEY_SU_MANAGER, settings.suManagerPackage)
    editor.putBoolean(KEY_AUTORUN, settings.isAutorunEnabled)
    editor.putBoolean(KEY_SOFT_REBOOT, settings.isSoftRebootEnabled)
    editor.putBoolean(KEY_DISABLE_MODULES, settings.isDisableModulesEnabled)

    return editor.commit()
}
