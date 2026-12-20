package dev.shingwong08.dirtyfrag.chopin.screen

import android.util.Log
import android.widget.CompoundButton
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException

internal class SuperuserController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
) {
    private lateinit var rootGrants: RootGrants
    private var loadAppsJob: Job? = null

    /**
     * Load saved root grants, bind the ADB shell switch, and persist defaults on first run.
     */
    fun loadRootGrants() {
        val isFirstLaunch = !hasPersistedRootGrants(activity)
        rootGrants = readRootGrants(activity)
        val shellListener = CompoundButton.OnCheckedChangeListener { _, isChecked ->
            updateShellGrant(isChecked, binding.shellRootSwitch)
        }
        setSwitchCheckedSilently(binding.shellRootSwitch, rootGrants.isShellAllowed, shellListener)

        if (isFirstLaunch) {
            val appContext = activity.applicationContext
            val initialSnapshot = RootGrants(
                HashSet(rootGrants.allowedPackages),
                rootGrants.isShellAllowed,
            )
            activity.lifecycleScope.launch(Dispatchers.IO) {
                try {
                    writeRootGrants(appContext, initialSnapshot)
                } catch (exception: IOException) {
                    Log.w(LOG_TAG, "Could not persist default root grants", exception)
                }
            }
        }
    }

    /**
     * Query eligible installed apps off the main thread and rebuild the grant list UI.
     */
    fun populateRootAppList() {
        val previousJob = loadAppsJob
        if (previousJob != null) {
            previousJob.cancel()
        }
        val appContext = activity.applicationContext
        val ownPackageName = activity.packageName
        loadAppsJob = activity.lifecycleScope.launch {
            val groups = withContext(Dispatchers.IO) {
                collectRootAppGroups(appContext, ownPackageName)
            }
            renderRootAppList(groups)
        }
    }

    /**
     * Inflate one row per UID group and update the empty-state views.
     *
     * Parameters:
     *     Mandatory:
     *         - groups (List<RootAppGroup>): Sorted app groups with preloaded icons.
     */
    private fun renderRootAppList(
        groups: List<RootAppGroup>,
    ) {
        binding.rootAppList.removeAllViews()
        for (eachGroup in groups) {
            val rowBinding =
                ItemRootAppBinding.inflate(activity.layoutInflater, binding.rootAppList, false)
            rowBinding.appLabel.text = eachGroup.label
            rowBinding.appUid.text = activity.getString(R.string.root_access_uid, eachGroup.uid)
            rowBinding.appIcon.setImageDrawable(eachGroup.icon)
            rowBinding.root.contentDescription = "${eachGroup.label}, UID ${eachGroup.uid}"
            val appListener = CompoundButton.OnCheckedChangeListener { _, isChecked ->
                updateRootGrant(eachGroup, isChecked, rowBinding.appSwitch)
            }
            setSwitchCheckedSilently(
                rowBinding.appSwitch,
                rootGrants.allows(eachGroup),
                appListener,
            )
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

    /**
     * Persist a grant change for one app UID group, reverting the switch if saving fails.
     *
     * Parameters:
     *     Mandatory:
     *         - group (RootAppGroup): App group being toggled.
     *         - isAllowed (Boolean): Desired grant state.
     *         - grantSwitch (MaterialSwitch): Switch control displaying the state.
     */
    private fun updateRootGrant(
        group: RootAppGroup,
        isAllowed: Boolean,
        grantSwitch: MaterialSwitch,
    ) {
        val listener = CompoundButton.OnCheckedChangeListener { _, checked ->
            updateRootGrant(group, checked, grantSwitch)
        }
        changeRootGrants(
            applyChange = { rootGrants.setGroupAllowed(group, isAllowed) },
            restoreSwitch = {
                setSwitchCheckedSilently(grantSwitch, rootGrants.allows(group), listener)
            },
        )
    }

    /**
     * Persist a grant change for the ADB shell user, reverting the switch if saving fails.
     *
     * Parameters:
     *     Mandatory:
     *         - isAllowed (Boolean): Desired shell grant state.
     *         - grantSwitch (MaterialSwitch): Switch control displaying the state.
     */
    private fun updateShellGrant(
        isAllowed: Boolean,
        grantSwitch: MaterialSwitch,
    ) {
        val listener = CompoundButton.OnCheckedChangeListener { _, checked ->
            updateShellGrant(checked, grantSwitch)
        }
        changeRootGrants(
            applyChange = { rootGrants.isShellAllowed = isAllowed },
            restoreSwitch = {
                setSwitchCheckedSilently(grantSwitch, rootGrants.isShellAllowed, listener)
            },
        )
    }

    /**
     * Apply a mutation to rootGrants, commit it atomically, and roll back state on IO failure.
     *
     * Parameters:
     *     Mandatory:
     *         - applyChange (() -> Unit): Mutation to apply to rootGrants.
     *         - restoreSwitch (() -> Unit): Callback to restore the switch without re-firing.
     */
    private fun changeRootGrants(
        applyChange: () -> Unit,
        restoreSwitch: () -> Unit,
    ) {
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
        restoreSwitch()
        Toast.makeText(activity, R.string.root_access_save_failed, Toast.LENGTH_LONG).show()
    }

    /**
     * Update a switch's checked state without triggering its change listener.
     *
     * Parameters:
     *     Mandatory:
     *         - grantSwitch (MaterialSwitch): Target switch widget.
     *         - isChecked (Boolean): New checked state.
     *         - listener (CompoundButton.OnCheckedChangeListener): Listener to reattach afterward.
     */
    private fun setSwitchCheckedSilently(
        grantSwitch: MaterialSwitch,
        isChecked: Boolean,
        listener: CompoundButton.OnCheckedChangeListener,
    ) {
        grantSwitch.setOnCheckedChangeListener(null)
        grantSwitch.isChecked = isChecked
        grantSwitch.setOnCheckedChangeListener(listener)
    }
}
