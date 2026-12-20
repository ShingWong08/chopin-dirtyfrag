package dev.shingwong08.dirtyfrag.chopin

import android.content.res.Configuration
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.WindowCompat
import androidx.core.view.isVisible
import com.google.android.material.color.DynamicColors
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import dev.shingwong08.dirtyfrag.chopin.screen.LogController
import dev.shingwong08.dirtyfrag.chopin.screen.SettingsController
import dev.shingwong08.dirtyfrag.chopin.screen.StatusController
import dev.shingwong08.dirtyfrag.chopin.screen.SuperuserController

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var statusController: StatusController
    private lateinit var superuserController: SuperuserController
    private lateinit var settingsController: SettingsController
    private lateinit var logController: LogController

    override fun onCreate(savedInstanceState: Bundle?) {
        DynamicColors.applyToActivityIfAvailable(this)
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        logController = LogController(this, binding)
        settingsController = SettingsController(this, binding)
        superuserController = SuperuserController(this, binding)
        statusController = StatusController(
            activity = this,
            binding = binding,
            onLog = logController::appendLog,
            onClearLog = logController::clearLog,
            onSaveSettings = settingsController::saveSettings,
        )

        setupNavigation()
        logController.setup()
        settingsController.setup()
        settingsController.loadSettings()
        superuserController.loadRootGrants()
        statusController.setup()
        applySystemBarIconContrast()
    }

    override fun onResume() {
        super.onResume()
        superuserController.populateRootAppList()
    }

    override fun onPause() {
        super.onPause()
        settingsController.saveSettings()
    }

    override fun onDestroy() {
        statusController.shutdown()
        super.onDestroy()
    }

    private fun setupNavigation() {
        binding.bottomNav.setOnItemSelectedListener { item ->
            showDestination(item.itemId)
            true
        }
        binding.bottomNav.selectedItemId = R.id.nav_status
        showDestination(R.id.nav_status)
    }

    private fun showDestination(itemId: Int) {
        val selectedScreen: View
        val titleRes: Int
        when (itemId) {
            R.id.nav_superuser -> {
                selectedScreen = binding.screenSuperuser
                titleRes = R.string.nav_superuser
            }
            R.id.nav_settings -> {
                selectedScreen = binding.screenSettings
                titleRes = R.string.nav_settings
            }
            R.id.nav_log -> {
                selectedScreen = binding.screenLog
                titleRes = R.string.nav_log
            }
            else -> {
                selectedScreen = binding.screenStatus
                titleRes = R.string.app_name
            }
        }
        binding.screenStatus.isVisible = selectedScreen === binding.screenStatus
        binding.screenSuperuser.isVisible = selectedScreen === binding.screenSuperuser
        binding.screenSettings.isVisible = selectedScreen === binding.screenSettings
        binding.screenLog.isVisible = selectedScreen === binding.screenLog
        binding.toolbar.setTitle(titleRes)
    }

    private fun applySystemBarIconContrast() {
        val nightFlags = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        val isLightTheme = nightFlags != Configuration.UI_MODE_NIGHT_YES
        val insetsController = WindowCompat.getInsetsController(window, binding.root)
        insetsController.isAppearanceLightStatusBars = isLightTheme
        insetsController.isAppearanceLightNavigationBars = isLightTheme
    }
}
