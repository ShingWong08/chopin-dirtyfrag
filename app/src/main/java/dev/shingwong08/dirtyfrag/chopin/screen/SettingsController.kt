package dev.shingwong08.dirtyfrag.chopin.screen

import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.KEY_AUTORUN
import dev.shingwong08.dirtyfrag.chopin.data.KEY_DISABLE_MODULES
import dev.shingwong08.dirtyfrag.chopin.data.KEY_SOFT_REBOOT
import dev.shingwong08.dirtyfrag.chopin.data.KEY_SU_MANAGER
import dev.shingwong08.dirtyfrag.chopin.data.SU_MANAGER_OPTIONS
import dev.shingwong08.dirtyfrag.chopin.data.deviceProtectedPreferences
import dev.shingwong08.dirtyfrag.chopin.data.readSuManager
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import dev.shingwong08.dirtyfrag.chopin.databinding.PartSettingSwitchBinding

class SettingsController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
) {
    fun setup() {
        setupSuManagerDropdown()
        bindSettingRows()
    }

    fun loadSettings() {
        val prefs = deviceProtectedPreferences(activity)
        val currentPackage = readSuManager(prefs)
        val matchingOption = SU_MANAGER_OPTIONS.find { it.packageName == currentPackage }
        binding.suManagerDropdown.setText(
            matchingOption?.label ?: SU_MANAGER_OPTIONS[0].label,
            false,
        )
        binding.rowAutorun.settingSwitch.isChecked = prefs.getBoolean(KEY_AUTORUN, false)
        binding.rowSoftReboot.settingSwitch.isChecked = prefs.getBoolean(KEY_SOFT_REBOOT, false)
        binding.rowDisableModules.settingSwitch.isChecked =
            prefs.getBoolean(KEY_DISABLE_MODULES, false)
    }

    fun saveSettings(): Boolean {
        val prefs = deviceProtectedPreferences(activity)
        val editor = prefs.edit()
        val selectedLabel = binding.suManagerDropdown.text.toString()
        val matchingOption = SU_MANAGER_OPTIONS.find { it.label == selectedLabel }
        editor.putString(KEY_SU_MANAGER, matchingOption?.packageName ?: "")
        editor.putBoolean(KEY_AUTORUN, binding.rowAutorun.settingSwitch.isChecked)
        editor.putBoolean(KEY_SOFT_REBOOT, binding.rowSoftReboot.settingSwitch.isChecked)
        editor.putBoolean(KEY_DISABLE_MODULES, binding.rowDisableModules.settingSwitch.isChecked)
        if (!editor.commit()) {
            Toast.makeText(activity, R.string.settings_save_failed, Toast.LENGTH_LONG).show()
            return false
        }
        return true
    }

    private fun setupSuManagerDropdown() {
        val labels = SU_MANAGER_OPTIONS.map { it.label }
        val adapter = ArrayAdapter(activity, android.R.layout.simple_dropdown_item_1line, labels)
        binding.suManagerDropdown.setAdapter(adapter)
    }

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

    private fun fillSettingRow(row: PartSettingSwitchBinding, titleRes: Int, descRes: Int) {
        row.settingTitle.setText(titleRes)
        row.settingDesc.setText(descRes)
        row.root.setOnClickListener { row.settingSwitch.toggle() }
    }
}
