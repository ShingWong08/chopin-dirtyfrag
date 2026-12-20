package dev.shingwong08.dirtyfrag.chopin.screen

import android.content.res.ColorStateList
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import com.google.android.material.color.MaterialColors
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.databinding.ScreenStatusBinding

// Material 3 theme color attributes referenced by the status hero card.
private val ATTR_PRIMARY = com.google.android.material.R.attr.colorPrimary
private val ATTR_ON_PRIMARY = com.google.android.material.R.attr.colorOnPrimary
private val ATTR_ERROR = com.google.android.material.R.attr.colorError
private val ATTR_ERROR_CONTAINER = com.google.android.material.R.attr.colorErrorContainer
private val ATTR_ON_ERROR_CONTAINER = com.google.android.material.R.attr.colorOnErrorContainer
private val ATTR_ON_SURFACE = com.google.android.material.R.attr.colorOnSurface
private val ATTR_ON_SURFACE_VARIANT = com.google.android.material.R.attr.colorOnSurfaceVariant
private val ATTR_SURFACE_CONTAINER_HIGHEST =
    com.google.android.material.R.attr.colorSurfaceContainerHighest

internal enum class RootState { IDLE, RUNNING, ROOTED, FAILED }

/**
 * Apply colors, icon, headline, detail text, and progress visibility for a status state.
 *
 * Parameters:
 *     Mandatory:
 *         - activity (AppCompatActivity): Host activity supplying color resources.
 *         - binding (ScreenStatusBinding): Status screen view binding.
 *         - state (RootState): Current exploit lifecycle state.
 */
internal fun renderStatusHero(
    activity: AppCompatActivity,
    binding: ScreenStatusBinding,
    state: RootState,
) {
    val rootView = binding.root
    val onSurface = resolveThemeColor(rootView, ATTR_ON_SURFACE)
    val onSurfaceVariant = resolveThemeColor(rootView, ATTR_ON_SURFACE_VARIANT)

    val discColor: Int
    val iconColor: Int
    val iconRes: Int
    val statusTextRes: Int
    val statusColor: Int
    val detailRes: Int
    var showProgress = false

    when (state) {
        RootState.IDLE -> {
            discColor = resolveThemeColor(rootView, ATTR_SURFACE_CONTAINER_HIGHEST)
            iconColor = onSurfaceVariant
            iconRes = R.drawable.ic_shield
            statusTextRes = R.string.status_not_rooted
            statusColor = onSurface
            detailRes = R.string.status_detail_idle
        }
        RootState.RUNNING -> {
            discColor = resolveThemeColor(rootView, ATTR_SURFACE_CONTAINER_HIGHEST)
            iconColor = activity.getColor(R.color.status_running)
            iconRes = R.drawable.ic_shield
            statusTextRes = R.string.status_running
            statusColor = onSurface
            detailRes = R.string.status_detail_running
            showProgress = true
        }
        RootState.ROOTED -> {
            discColor = resolveThemeColor(rootView, ATTR_PRIMARY)
            iconColor = resolveThemeColor(rootView, ATTR_ON_PRIMARY)
            iconRes = R.drawable.ic_shield_check
            statusTextRes = R.string.status_rooted
            statusColor = resolveThemeColor(rootView, ATTR_PRIMARY)
            detailRes = R.string.status_detail_rooted
        }
        RootState.FAILED -> {
            discColor = resolveThemeColor(rootView, ATTR_ERROR_CONTAINER)
            iconColor = resolveThemeColor(rootView, ATTR_ON_ERROR_CONTAINER)
            iconRes = R.drawable.ic_shield_alert
            statusTextRes = R.string.status_failed
            statusColor = resolveThemeColor(rootView, ATTR_ERROR)
            detailRes = R.string.status_detail_failed
        }
    }

    binding.statusDisc.backgroundTintList = ColorStateList.valueOf(discColor)
    binding.statusIcon.setImageResource(iconRes)
    binding.statusIcon.imageTintList = ColorStateList.valueOf(iconColor)
    binding.statusText.setText(statusTextRes)
    binding.statusText.setTextColor(statusColor)
    binding.statusDetail.setText(detailRes)
    binding.progressBar.isVisible = showProgress
}

/**
 * Switch the primary action button label and icon between Root and Stop states.
 *
 * Parameters:
 *     Mandatory:
 *         - binding (ScreenStatusBinding): Status screen view binding.
 *         - isRunning (Boolean): true while the exploit is actively executing.
 */
internal fun renderRootButton(
    binding: ScreenStatusBinding,
    isRunning: Boolean,
) {
    if (isRunning) {
        binding.rootButton.setText(R.string.btn_stop)
        binding.rootButton.icon = null
    } else {
        binding.rootButton.setText(R.string.btn_root)
        binding.rootButton.setIconResource(R.drawable.ic_shield)
    }
}

/**
 * Resolve a Material theme color attribute against the given view context.
 *
 * Parameters:
 *     Mandatory:
 *         - view (View): View supplying the active Material theme context.
 *         - attrRes (Int): Material color attribute resource ID.
 * Returns:
 *     Int: Resolved ARGB color integer.
 */
internal fun resolveThemeColor(
    view: View,
    attrRes: Int,
): Int {
    return MaterialColors.getColor(view, attrRes)
}
