package dev.shingwong08.dirtyfrag.chopin.screen

import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.AppSettings
import dev.shingwong08.dirtyfrag.chopin.data.DEFAULT_SU_MANAGER
import dev.shingwong08.dirtyfrag.chopin.data.SuManagerOption
import dev.shingwong08.dirtyfrag.chopin.data.buildSuManagerOptions
import dev.shingwong08.dirtyfrag.chopin.data.findSuManagerByLabel
import dev.shingwong08.dirtyfrag.chopin.data.findSuManagerByPackage
import dev.shingwong08.dirtyfrag.chopin.data.readAppSettings
import dev.shingwong08.dirtyfrag.chopin.data.writeAppSettings
import dev.shingwong08.dirtyfrag.chopin.databinding.PartSettingSwitchBinding
import dev.shingwong08.dirtyfrag.chopin.databinding.ScreenSettingsBinding

internal class SettingsController(
    private val activity: AppCompatActivity,
    private val binding: ScreenSettingsBinding,
) {
    private lateinit var suManagerOptions: List<SuManagerOption>

    /**
     * Populate the SU manager dropdown options and bind the toggle rows.
     */
    fun setup() {
        suManagerOptions = buildSuManagerOptions(activity)
        setupSuManagerDropdown()
        bindSettingRows()
    }

    /**
     * Load persisted settings from device-protected preferences into the controls.
     */
    fun loadSettings() {
        val settings = readAppSettings(activity)
        val matchingOption = findSuManagerByPackage(suManagerOptions, settings.suManagerPackage)
        var displayLabel = suManagerOptions[0].label
        if (matchingOption != null) {
            displayLabel = matchingOption.label
        }
        binding.suManagerDropdown.setText(displayLabel, false)
        binding.rowAutorun.settingSwitch.isChecked = settings.isAutorunEnabled
        binding.rowSoftReboot.settingSwitch.isChecked = settings.isSoftRebootEnabled
        binding.rowDisableModules.settingSwitch.isChecked = settings.isDisableModulesEnabled
    }

    /**
     * Persist current settings synchronously so bootstrap sees them immediately.
     *
     * Returns:
     *     Boolean: true if the preferences commit succeeded, false otherwise.
     */
    fun saveSettings(): Boolean {
        val selectedLabel = binding.suManagerDropdown.text.toString()
        val matchingOption = findSuManagerByLabel(suManagerOptions, selectedLabel)
        var packageName = DEFAULT_SU_MANAGER
        if (matchingOption != null) {
            packageName = matchingOption.packageName
        }

        val settings = AppSettings(
            suManagerPackage = packageName,
            isAutorunEnabled = binding.rowAutorun.settingSwitch.isChecked,
            isSoftRebootEnabled = binding.rowSoftReboot.settingSwitch.isChecked,
            isDisableModulesEnabled = binding.rowDisableModules.settingSwitch.isChecked,
        )
        if (!writeAppSettings(activity, settings)) {
            Toast.makeText(activity, R.string.settings_save_failed, Toast.LENGTH_LONG).show()
            return false
        }

        return true
    }

    /**
     * Attach the localized label adapter to the SU manager dropdown.
     */
    private fun setupSuManagerDropdown() {
        val labels = ArrayList<String>(suManagerOptions.size)
        for (eachOption in suManagerOptions) {
            labels.add(eachOption.label)
        }
        val adapter = ArrayAdapter(activity, android.R.layout.simple_dropdown_item_1line, labels)
        binding.suManagerDropdown.setAdapter(adapter)
    }

    /**
     * Assign titles, descriptions, and row click toggles for all boolean preferences.
     */
    private fun bindSettingRows() {
        fillSettingRow(binding.rowAutorun, R.string.pref_autorun, R.string.pref_autorun_desc)
        fillSettingRow(
            binding.rowSoftReboot,
            R.string.pref_soft_reboot,
            R.string.pref_soft_reboot_desc,
        )
        fillSettingRow(
            binding.rowDisableModules,
            R.string.pref_disable_modules,
            R.string.pref_disable_modules_desc,
        )
    }

    /**
     * Configure one reusable switch row with localized labels and tap-to-toggle behavior.
     *
     * Parameters:
     *     Mandatory:
     *         - row (PartSettingSwitchBinding): Inflated switch row binding.
     *         - titleRes (Int): String resource ID for the setting title.
     *         - descRes (Int): String resource ID for the setting description.
     */
    private fun fillSettingRow(
        row: PartSettingSwitchBinding,
        titleRes: Int,
        descRes: Int,
    ) {
        row.settingTitle.setText(titleRes)
        row.settingDesc.setText(descRes)
        row.root.setOnClickListener { row.settingSwitch.toggle() }
    }
}
