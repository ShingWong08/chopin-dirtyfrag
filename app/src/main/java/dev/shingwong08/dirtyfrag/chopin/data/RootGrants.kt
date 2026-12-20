package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.util.Log
import java.io.File
import java.io.IOException

private const val KEY_ROOT_GRANT_PACKAGES = "root_grant_packages"
private const val KEY_ROOT_SHELL_ALLOWED = "root_shell_allowed"
private const val DEFAULT_SHELL_ALLOWED = true
private const val ALLOWLIST_FILE_NAME = "root-allowlist.txt"
private const val ALLOWLIST_TEMPORARY_NAME = "root-allowlist.tmp"
private const val SHELL_UID = 2000
private const val SHELL_PACKAGE = "@shell"
private const val FIRST_APP_UID = 10000

data class RootAppGroup(
    val uid: Int,
    val label: String,
    val packageNames: Set<String>,
)

class RootGrants(
    val allowedPackages: MutableSet<String>,
    var isShellAllowed: Boolean,
) {
    fun allows(group: RootAppGroup): Boolean {
        for (eachPackage in group.packageNames) {
            if (allowedPackages.contains(eachPackage)) {
                return true
            }
        }
        return false
    }

    fun setGroupAllowed(group: RootAppGroup, isAllowed: Boolean) {
        if (isAllowed) {
            allowedPackages.addAll(group.packageNames)
        } else {
            allowedPackages.removeAll(group.packageNames)
        }
    }
}

internal fun readRootGrants(context: Context): RootGrants {
    val prefs = deviceProtectedPreferences(context)
    val storedPackages = prefs.getStringSet(KEY_ROOT_GRANT_PACKAGES, emptySet())
    val allowedPackages = HashSet<String>()
    if (storedPackages != null) {
        allowedPackages.addAll(storedPackages)
    }
    allowedPackages.add(context.packageName)
    val isShellAllowed = prefs.getBoolean(KEY_ROOT_SHELL_ALLOWED, DEFAULT_SHELL_ALLOWED)
    return RootGrants(allowedPackages, isShellAllowed)
}

internal fun hasPersistedRootGrants(context: Context): Boolean {
    return deviceProtectedPreferences(context).contains(KEY_ROOT_SHELL_ALLOWED)
}

internal fun writeRootGrants(context: Context, grants: RootGrants) {
    val installedApps = context.packageManager.getInstalledApplications(0)
    val installedPackages = HashSet<String>()
    for (eachApp in installedApps) {
        installedPackages.add(eachApp.packageName)
    }
    grants.allowedPackages.retainAll(installedPackages)
    grants.allowedPackages.add(context.packageName)

    val allowlistBuilder = StringBuilder()
    for (eachApp in installedApps) {
        if (grants.allowedPackages.contains(eachApp.packageName)) {
            allowlistBuilder.append(eachApp.uid)
            allowlistBuilder.append(' ')
            allowlistBuilder.append(eachApp.packageName)
            allowlistBuilder.append('\n')
        }
    }
    if (grants.isShellAllowed) {
        allowlistBuilder.append(SHELL_UID)
        allowlistBuilder.append(' ')
        allowlistBuilder.append(SHELL_PACKAGE)
        allowlistBuilder.append('\n')
    }

    val deviceContext = context.createDeviceProtectedStorageContext()
    val allowlistFile = File(deviceContext.filesDir, ALLOWLIST_FILE_NAME)
    val temporaryFile = File(deviceContext.filesDir, ALLOWLIST_TEMPORARY_NAME)
    temporaryFile.writeText(allowlistBuilder.toString())
    if (!temporaryFile.renameTo(allowlistFile)) {
        temporaryFile.delete()
        throw IOException("Could not update root allowlist")
    }

    val prefs = deviceProtectedPreferences(context)
    val editor = prefs.edit()
    val packageCopy = HashSet(grants.allowedPackages)
    editor.putStringSet(KEY_ROOT_GRANT_PACKAGES, packageCopy)
    editor.putBoolean(KEY_ROOT_SHELL_ALLOWED, grants.isShellAllowed)
    if (!editor.commit()) {
        throw IOException("Could not save root permissions")
    }
}

internal fun collectRootAppGroups(
    context: Context,
    ownPackageName: String,
): List<RootAppGroup> {
    val packageManager = context.packageManager
    val appsByUid = LinkedHashMap<Int, MutableList<ApplicationInfo>>()
    val installedApps = packageManager.getInstalledApplications(0)
    for (eachApp in installedApps) {
        if (eachApp.uid < FIRST_APP_UID) {
            continue
        }
        if (eachApp.packageName == ownPackageName) {
            continue
        }
        val isSystemApp = (eachApp.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isUpdatedSystemApp =
            (eachApp.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        if (isSystemApp && !isUpdatedSystemApp) {
            continue
        }
        var appsForUid = appsByUid[eachApp.uid]
        if (appsForUid == null) {
            appsForUid = ArrayList()
            appsByUid[eachApp.uid] = appsForUid
        }
        appsForUid.add(eachApp)
    }

    val groups = ArrayList<RootAppGroup>()
    for (eachEntry in appsByUid.entries) {
        val labelBuilder = StringBuilder()
        val packageNames = HashSet<String>()
        for (eachApp in eachEntry.value) {
            if (labelBuilder.isNotEmpty()) {
                labelBuilder.append(" / ")
            }
            labelBuilder.append(eachApp.loadLabel(packageManager))
            packageNames.add(eachApp.packageName)
        }
        groups.add(RootAppGroup(eachEntry.key, labelBuilder.toString(), packageNames))
    }
    groups.sortWith { firstGroup, secondGroup ->
        firstGroup.label.compareTo(secondGroup.label, ignoreCase = true)
    }
    return groups
}
