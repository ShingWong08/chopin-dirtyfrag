package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import java.io.File
import java.io.IOException

// Preference keys storing the user's temporary root grant selection.
private const val KEY_ROOT_GRANT_PACKAGES = "root_grant_packages"
private const val KEY_ROOT_SHELL_ALLOWED = "root_shell_allowed"

// ADB shell is allowed by default so debugging via su works out of the box.
private const val DEFAULT_SHELL_ALLOWED = true

// File names under device-protected filesDir; ALLOWLIST_FILE_NAME must match app_paths.h.
private const val ALLOWLIST_FILE_NAME = "root-allowlist.txt"
private const val ALLOWLIST_TEMPORARY_NAME = "root-allowlist.tmp"

// ADB shell identity written to the allowlist; must match common/app_paths.h.
private const val SHELL_UID = 2000
private const val SHELL_PACKAGE = "@shell"

/**
 * Load persisted root grants from device-protected SharedPreferences.
 * The DirtyFrag app itself is always kept in the allowed set.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): App or component context.
 * Returns:
 *     RootGrants: In-memory grant state initialized from preferences.
 */
internal fun readRootGrants(
    context: Context,
): RootGrants {
    val preferences = deviceProtectedPreferences(context)
    val storedPackages = preferences.getStringSet(KEY_ROOT_GRANT_PACKAGES, emptySet())
    val allowedPackages = HashSet<String>()
    if (storedPackages != null) {
        allowedPackages.addAll(storedPackages)
    }
    allowedPackages.add(context.packageName)
    val isShellAllowed = preferences.getBoolean(KEY_ROOT_SHELL_ALLOWED, DEFAULT_SHELL_ALLOWED)

    return RootGrants(allowedPackages, isShellAllowed)
}

/**
 * Check whether root grant preferences have been persisted at least once.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): App or component context.
 * Returns:
 *     Boolean: true if the shell grant key exists in preferences.
 */
internal fun hasPersistedRootGrants(
    context: Context,
): Boolean {
    return deviceProtectedPreferences(context).contains(KEY_ROOT_SHELL_ALLOWED)
}

/**
 * Atomically write the rootd allowlist file and persist grants in SharedPreferences.
 * Resolves only the granted packages instead of scanning all installed apps.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): App or component context.
 *         - grants (RootGrants): Grant state to write and prune for uninstalled apps.
 * Throws:
 *     IOException: When the allowlist rename or SharedPreferences commit fails.
 */
internal fun writeRootGrants(
    context: Context,
    grants: RootGrants,
) {
    grants.allowedPackages.add(context.packageName)
    val packageManager = context.packageManager
    val verifiedPackages = HashSet<String>()
    val allowlistBuilder = StringBuilder()

    for (eachPackage in ArrayList(grants.allowedPackages)) {
        val appInfo = lookupApplicationInfo(packageManager, eachPackage)
        if (appInfo == null) {
            continue
        }
        verifiedPackages.add(eachPackage)
        allowlistBuilder.append(appInfo.uid)
        allowlistBuilder.append(' ')
        allowlistBuilder.append(appInfo.packageName)
        allowlistBuilder.append('\n')
    }

    grants.allowedPackages.clear()
    grants.allowedPackages.addAll(verifiedPackages)
    grants.allowedPackages.add(context.packageName)

    if (grants.isShellAllowed) {
        allowlistBuilder.append(SHELL_UID)
        allowlistBuilder.append(' ')
        allowlistBuilder.append(SHELL_PACKAGE)
        allowlistBuilder.append('\n')
    }

    writeAllowlistFile(context, allowlistBuilder.toString())

    val preferences = deviceProtectedPreferences(context)
    val editor = preferences.edit()
    editor.putStringSet(KEY_ROOT_GRANT_PACKAGES, HashSet(grants.allowedPackages))
    editor.putBoolean(KEY_ROOT_SHELL_ALLOWED, grants.isShellAllowed)
    if (!editor.commit()) {
        throw IOException("Could not save root permissions")
    }
}

/**
 * Look up ApplicationInfo for one package name, returning null if uninstalled.
 *
 * Parameters:
 *     Mandatory:
 *         - packageManager (PackageManager): System package manager instance.
 *         - packageName (String): Package name to resolve.
 * Returns:
 *     ApplicationInfo?: Resolved info, or null when the package is not installed.
 */
private fun lookupApplicationInfo(
    packageManager: PackageManager,
    packageName: String,
): ApplicationInfo? {
    try {
        return packageManager.getApplicationInfo(packageName, 0)
    } catch (_: PackageManager.NameNotFoundException) {
        return null
    }
}

/**
 * Atomically replace the rootd allowlist file via a sibling temporary file.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): App or component context.
 *         - content (String): Formatted allowlist entries.
 * Throws:
 *     IOException: When writing or renaming the temporary file fails.
 */
private fun writeAllowlistFile(
    context: Context,
    content: String,
) {
    val deviceContext = context.createDeviceProtectedStorageContext()
    val allowlistFile = File(deviceContext.filesDir, ALLOWLIST_FILE_NAME)
    val temporaryFile = File(deviceContext.filesDir, ALLOWLIST_TEMPORARY_NAME)
    temporaryFile.writeText(content)
    if (!temporaryFile.renameTo(allowlistFile)) {
        temporaryFile.delete()
        throw IOException("Could not update root allowlist")
    }
}
