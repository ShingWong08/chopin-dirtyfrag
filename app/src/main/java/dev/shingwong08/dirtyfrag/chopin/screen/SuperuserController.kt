package dev.shingwong08.dirtyfrag.chopin.screen

import android.graphics.drawable.Drawable
import android.util.Log
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import com.google.android.material.materialswitch.MaterialSwitch
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.data.RootAppGroup
import dev.shingwong08.dirtyfrag.chopin.data.RootGrants
import dev.shingwong08.dirtyfrag.chopin.data.collectRootAppGroups
import dev.shingwong08.dirtyfrag.chopin.data.hasPersistedRootGrants
import dev.shingwong08.dirtyfrag.chopin.data.readRootGrants
import dev.shingwong08.dirtyfrag.chopin.data.writeRootGrants
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import dev.shingwong08.dirtyfrag.chopin.databinding.ItemRootAppBinding
import java.io.IOException

class SuperuserController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
) {
    private lateinit var rootGrants: RootGrants
    private var isRestoringGrantSwitches = false

    fun loadRootGrants() {
        val isFirstLaunch = !hasPersistedRootGrants(activity)
        rootGrants = readRootGrants(activity)
        isRestoringGrantSwitches = true
        binding.shellRootSwitch.isChecked = rootGrants.isShellAllowed
        isRestoringGrantSwitches = false
        binding.shellRootSwitch.setOnCheckedChangeListener { _, isChecked ->
            updateShellGrant(isChecked, binding.shellRootSwitch)
        }
        if (isFirstLaunch) {
            try {
                writeRootGrants(activity, rootGrants)
            } catch (exception: IOException) {
                Log.w(LOG_TAG, "Could not persist default root grants", exception)
            }
        }
    }

    fun populateRootAppList() {
        val groups = collectRootAppGroups(activity, activity.packageName)
        binding.rootAppList.removeAllViews()
        for (eachGroup in groups) {
            val rowBinding =
                ItemRootAppBinding.inflate(activity.layoutInflater, binding.rootAppList, false)
            rowBinding.appLabel.text = eachGroup.label
            rowBinding.appUid.text = activity.getString(R.string.root_access_uid, eachGroup.uid)
            rowBinding.appIcon.setImageDrawable(loadGroupIcon(eachGroup))
            rowBinding.root.contentDescription = "${eachGroup.label}, UID ${eachGroup.uid}"
            rowBinding.appSwitch.isChecked = rootGrants.allows(eachGroup)
            rowBinding.appSwitch.setOnCheckedChangeListener { _, isChecked ->
                updateRootGrant(eachGroup, isChecked, rowBinding.appSwitch)
            }
            rowBinding.root.setOnClickListener { rowBinding.appSwitch.toggle() }
            binding.rootAppList.addView(rowBinding.root)
        }

        val hasApps = groups.isNotEmpty()
        binding.rootAppList.isVisible = hasApps
        binding.shellDivider.isVisible = hasApps
        binding.rootAppsEmptyText.isVisible = !hasApps
        if (!hasApps) {
            binding.rootAppsEmptyText.text = activity.getString(R.string.root_access_no_apps)
        }
    }

    private fun loadGroupIcon(group: RootAppGroup): Drawable? {
        val firstPackage = group.packageNames.firstOrNull()
        if (firstPackage != null) {
            try {
                return activity.packageManager.getApplicationIcon(firstPackage)
            } catch (exception: Exception) {
                Log.w(LOG_TAG, "Could not load icon for $firstPackage", exception)
            }
        }
        return activity.getDrawable(R.drawable.ic_key)
    }

    private fun updateRootGrant(
        group: RootAppGroup,
        isAllowed: Boolean,
        grantSwitch: MaterialSwitch,
    ) {
        changeRootGrants(
            applyChange = { rootGrants.setGroupAllowed(group, isAllowed) },
            restoreSwitch = { grantSwitch.isChecked = rootGrants.allows(group) },
        )
    }

    private fun updateShellGrant(isAllowed: Boolean, grantSwitch: MaterialSwitch) {
        changeRootGrants(
            applyChange = { rootGrants.isShellAllowed = isAllowed },
            restoreSwitch = { grantSwitch.isChecked = rootGrants.isShellAllowed },
        )
    }

    private fun changeRootGrants(applyChange: () -> Unit, restoreSwitch: () -> Unit) {
        if (isRestoringGrantSwitches) {
            return
        }
        val previousPackages = HashSet(rootGrants.allowedPackages)
        val previousShellAllowed = rootGrants.isShellAllowed
        applyChange()
        try {
            writeRootGrants(activity, rootGrants)
            return
        } catch (exception: IOException) {
            Log.e(LOG_TAG, "Could not save root grants", exception)
        }
        rootGrants.allowedPackages.clear()
        rootGrants.allowedPackages.addAll(previousPackages)
        rootGrants.isShellAllowed = previousShellAllowed
        isRestoringGrantSwitches = true
        try {
            restoreSwitch()
        } finally {
            isRestoringGrantSwitches = false
        }
        Toast.makeText(activity, R.string.root_access_save_failed, Toast.LENGTH_LONG).show()
    }
}
