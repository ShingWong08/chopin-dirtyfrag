package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import android.content.SharedPreferences
import dev.shingwong08.dirtyfrag.chopin.R

// SharedPreferences file name; matches the XML path read by bootstrap.c.
internal const val PREFERENCES_NAME = "dirtyfrag"

// Keys shared with bootstrap.c when reading app preferences from XML.
internal const val KEY_SU_MANAGER = "su_manager"
internal const val KEY_AUTORUN = "autorun"
internal const val KEY_SOFT_REBOOT = "soft_reboot"
internal const val KEY_DISABLE_MODULES = "disable_modules"

// Empty string means use DirtyFrag's built-in su broker without KernelSU handoff.
internal const val DEFAULT_SU_MANAGER = ""

// Logcat tag shared across all app components.
internal const val LOG_TAG = "DirtyFrag"

// Well-known package names for optional third-party SU managers.
private const val KERNELSU_PACKAGE = "me.weishu.kernelsu"
private const val APATCH_PACKAGE = "me.bmax.apatch"

internal data class SuManagerOption(
    val label: String,
    val packageName: String,
)

/**
 * Open the device-protected SharedPreferences store so BootReceiver and bootstrap.c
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
 * Read the trimmed SU manager package name, falling back to DEFAULT_SU_MANAGER.
 *
 * Parameters:
 *     Mandatory:
 *         - preferences (SharedPreferences): Device-protected app preferences.
 * Returns:
 *     String: Selected manager package name, or empty string for built-in su.
 */
internal fun readSuManager(
    preferences: SharedPreferences,
): String {
    val storedManager = preferences.getString(KEY_SU_MANAGER, DEFAULT_SU_MANAGER)
    if (storedManager == null) {
        return DEFAULT_SU_MANAGER
    }

    return storedManager.trim()
}

/**
 * Build the list of SU manager choices with localized display labels.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Context used to resolve localized string resources.
 * Returns:
 *     List<SuManagerOption>: Built-in broker first, then supported managers.
 */
internal fun buildSuManagerOptions(
    context: Context,
): List<SuManagerOption> {
    val builtInLabel = context.getString(R.string.su_manager_builtin)

    return listOf(
        SuManagerOption(builtInLabel, DEFAULT_SU_MANAGER),
        SuManagerOption("KernelSU", KERNELSU_PACKAGE),
        SuManagerOption("APatch", APATCH_PACKAGE),
    )
}

/**
 * Find the SU manager option matching a package name.
 *
 * Parameters:
 *     Mandatory:
 *         - options (List<SuManagerOption>): Available manager options.
 *         - packageName (String): Package name to match.
 * Returns:
 *     SuManagerOption?: The matching option, or null when not found.
 */
internal fun findSuManagerByPackage(
    options: List<SuManagerOption>,
    packageName: String,
): SuManagerOption? {
    for (eachOption in options) {
        if (eachOption.packageName == packageName) {
            return eachOption
        }
    }

    return null
}

/**
 * Find the SU manager option matching a dropdown label.
 *
 * Parameters:
 *     Mandatory:
 *         - options (List<SuManagerOption>): Available manager options.
 *         - label (String): Displayed dropdown label to match.
 * Returns:
 *     SuManagerOption?: The matching option, or null when not found.
 */
internal fun findSuManagerByLabel(
    options: List<SuManagerOption>,
    label: String,
): SuManagerOption? {
    for (eachOption in options) {
        if (eachOption.label == label) {
            return eachOption
        }
    }

    return null
}
