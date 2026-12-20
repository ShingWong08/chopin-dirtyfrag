package dev.shingwong08.dirtyfrag.chopin.data

import android.graphics.drawable.Drawable

internal data class RootAppGroup(
    val uid: Int,
    val label: String,
    val packageNames: Set<String>,
    val icon: Drawable?,
)

internal class RootGrants(
    val allowedPackages: MutableSet<String>,
    var isShellAllowed: Boolean,
) {
    /**
     * Report whether any package sharing this UID group is granted root access.
     *
     * Parameters:
     *     Mandatory:
     *         - group (RootAppGroup): App group representing one UID.
     * Returns:
     *     Boolean: true if at least one package in the group is allowed.
     */
    fun allows(
        group: RootAppGroup,
    ): Boolean {
        for (eachPackage in group.packageNames) {
            if (allowedPackages.contains(eachPackage)) {
                return true
            }
        }

        return false
    }

    /**
     * Enable or disable root access for every package in the given UID group.
     *
     * Parameters:
     *     Mandatory:
     *         - group (RootAppGroup): App group representing one UID.
     *         - isAllowed (Boolean): true to grant access, false to revoke it.
     */
    fun setGroupAllowed(
        group: RootAppGroup,
        isAllowed: Boolean,
    ) {
        if (isAllowed) {
            allowedPackages.addAll(group.packageNames)
        } else {
            allowedPackages.removeAll(group.packageNames)
        }
    }

    /**
     * Create an independent copy of the current grant state.
     *
     * Returns:
     *     RootGrants: Deep copy safe to pass to background I/O or keep for rollback.
     */
    fun snapshot(): RootGrants {
        return RootGrants(HashSet(allowedPackages), isShellAllowed)
    }

    /**
     * Replace the in-memory grant state from a previously captured snapshot.
     *
     * Parameters:
     *     Mandatory:
     *         - previous (RootGrants): Snapshot to restore.
     */
    fun restoreFrom(
        previous: RootGrants,
    ) {
        allowedPackages.clear()
        allowedPackages.addAll(previous.allowedPackages)
        isShellAllowed = previous.isShellAllowed
    }
}
