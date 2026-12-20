package dev.shingwong08.dirtyfrag.chopin.data

import android.content.Context
import dev.shingwong08.dirtyfrag.chopin.R

// Empty string means use DirtyFrag's built-in su broker without KernelSU handoff.
internal const val DEFAULT_SU_MANAGER = ""

// Well-known package names for optional third-party SU managers.
private const val KERNELSU_PACKAGE = "me.weishu.kernelsu"
private const val APATCH_PACKAGE = "me.bmax.apatch"

internal data class SuManagerOption(
    val label: String,
    val packageName: String,
)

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
