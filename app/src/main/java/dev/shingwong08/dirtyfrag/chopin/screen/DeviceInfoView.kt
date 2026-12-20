package dev.shingwong08.dirtyfrag.chopin.screen

import android.content.res.ColorStateList
import android.os.Build
import android.widget.LinearLayout
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.DeviceSnapshot
import dev.shingwong08.dirtyfrag.chopin.data.formatBootloaderState
import dev.shingwong08.dirtyfrag.chopin.databinding.ItemDeviceInfoBinding

// Material color attribute used to tint device info leading icons.
private val ATTR_ON_SURFACE_VARIANT = com.google.android.material.R.attr.colorOnSurfaceVariant

private data class DeviceInfoRow(
    val iconRes: Int,
    val label: String,
    val value: String,
)

/**
 * Populate the device-info card rows using preloaded system properties.
 *
 * Parameters:
 *     Mandatory:
 *         - activity (AppCompatActivity): Host activity supplying layout inflater and strings.
 *         - container (LinearLayout): Target card container for row views.
 *         - snapshot (DeviceSnapshot): Preloaded SELinux and bootloader state.
 */
internal fun renderDeviceInfoRows(
    activity: AppCompatActivity,
    container: LinearLayout,
    snapshot: DeviceSnapshot,
) {
    var kernelVersion = System.getProperty("os.version")
    if (kernelVersion == null) {
        kernelVersion = ""
    }
    var bootloaderIcon = R.drawable.ic_lock_open
    if (snapshot.isBootloaderLocked) {
        bootloaderIcon = R.drawable.ic_lock
    }

    val rows = listOf(
        DeviceInfoRow(
            R.drawable.ic_phone,
            activity.getString(R.string.label_model),
            "${Build.BRAND} ${Build.MODEL}",
        ),
        DeviceInfoRow(
            R.drawable.ic_android,
            activity.getString(R.string.label_android),
            "${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})",
        ),
        DeviceInfoRow(
            R.drawable.ic_memory,
            activity.getString(R.string.label_kernel),
            kernelVersion,
        ),
        DeviceInfoRow(
            R.drawable.ic_shield,
            activity.getString(R.string.label_security_patch),
            Build.VERSION.SECURITY_PATCH,
        ),
        DeviceInfoRow(
            R.drawable.ic_lock,
            activity.getString(R.string.label_selinux),
            snapshot.selinuxStatus,
        ),
        DeviceInfoRow(
            bootloaderIcon,
            activity.getString(R.string.label_bootloader),
            formatBootloaderState(snapshot.isBootloaderLocked),
        ),
    )

    val iconTint = ColorStateList.valueOf(resolveThemeColor(container, ATTR_ON_SURFACE_VARIANT))
    container.removeAllViews()
    for ((rowIndex, eachRow) in rows.withIndex()) {
        val rowBinding = ItemDeviceInfoBinding.inflate(
            activity.layoutInflater,
            container,
            false,
        )
        rowBinding.infoIcon.setImageResource(eachRow.iconRes)
        rowBinding.infoIcon.imageTintList = iconTint
        rowBinding.infoLabel.text = eachRow.label
        rowBinding.infoValue.text = eachRow.value
        rowBinding.rowDivider.isVisible = rowIndex < rows.size - 1
        container.addView(rowBinding.root)
    }
}
