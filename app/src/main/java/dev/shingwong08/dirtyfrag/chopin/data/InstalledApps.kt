package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Process
import dev.shingwong08.dirtyfrag.chopin.R

/**
 * Enumerate eligible user apps grouped by UID, including preloaded icons and labels.
 * Safe to run on a background thread so UI resume stays responsive.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Context used to query PackageManager and fallback icon.
 *         - ownPackageName (String): Package name excluded from the toggle list.
 * Returns:
 *     List<RootAppGroup>: Eligible UID groups sorted alphabetically by display label.
 */
internal fun collectRootAppGroups(
    context: Context,
    ownPackageName: String,
): List<RootAppGroup> {
    val packageManager = context.packageManager
    val appsByUid = LinkedHashMap<Int, MutableList<ApplicationInfo>>()
    val installedApps = packageManager.getInstalledApplications(0)

    for (eachApp in installedApps) {
        if (eachApp.uid < Process.FIRST_APPLICATION_UID) {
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
        var firstIcon: Drawable? = null

        for (eachApp in eachEntry.value) {
            if (labelBuilder.isNotEmpty()) {
                labelBuilder.append(" / ")
            }
            labelBuilder.append(eachApp.loadLabel(packageManager))
            packageNames.add(eachApp.packageName)
            if (firstIcon == null) {
                firstIcon = loadApplicationIcon(context, packageManager, eachApp.packageName)
            }
        }
        groups.add(RootAppGroup(eachEntry.key, labelBuilder.toString(), packageNames, firstIcon))
    }

    groups.sortWith { firstGroup, secondGroup ->
        firstGroup.label.compareTo(secondGroup.label, ignoreCase = true)
    }

    return groups
}

/**
 * Load an app icon with fallback to the default key drawable.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Context used to fetch the fallback drawable.
 *         - packageManager (PackageManager): PackageManager used to resolve the app icon.
 *         - packageName (String): Package whose icon is requested.
 * Returns:
 *     Drawable?: App icon or fallback drawable.
 */
private fun loadApplicationIcon(
    context: Context,
    packageManager: PackageManager,
    packageName: String,
): Drawable? {
    try {
        return packageManager.getApplicationIcon(packageName)
    } catch (_: Exception) {
        return context.getDrawable(R.drawable.ic_key)
    }
}
