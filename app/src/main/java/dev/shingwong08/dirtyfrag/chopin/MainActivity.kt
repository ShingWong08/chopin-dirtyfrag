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

    /**
     * Initialize dynamic colors, view binding, controllers, navigation, and bar contrast.
     *
     * Parameters:
     *     Optional:
     *         - savedInstanceState (Bundle?): Saved activity state from the system.
     */
    override fun onCreate(
        savedInstanceState: Bundle?,
    ) {
        DynamicColors.applyToActivityIfAvailable(this)
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        logController = LogController(this, binding.screenLog)
        settingsController = SettingsController(this, binding.screenSettings)
        superuserController = SuperuserController(this, binding.screenSuperuser)
        statusController = StatusController(
            activity = this,
            binding = binding.screenStatus,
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

    /**
     * Refresh the eligible app list whenever the activity returns to the foreground.
     */
    override fun onResume() {
        super.onResume()
        superuserController.populateRootAppList()
    }

    /**
     * Persist settings before the activity leaves the foreground.
     */
    override fun onPause() {
        super.onPause()
        settingsController.saveSettings()
    }

    /**
     * Stop active exploit work when the activity is destroyed.
     */
    override fun onDestroy() {
        statusController.shutdown()
        super.onDestroy()
    }

    /**
     * Wire bottom navigation selection to switch visible screens and toolbar title.
     */
    private fun setupNavigation() {
        binding.bottomNav.setOnItemSelectedListener { item ->
            showDestination(item.itemId)
            true
        }
        showDestination(R.id.nav_status)
    }

    /**
     * Display the screen matching a bottom navigation menu ID and update the toolbar title.
     *
     * Parameters:
     *     Mandatory:
     *         - itemId (Int): Selected menu item resource ID.
     */
    private fun showDestination(
        itemId: Int,
    ) {
        val selectedScreen: View
        val titleRes: Int
        when (itemId) {
            R.id.nav_superuser -> {
                selectedScreen = binding.screenSuperuser.root
                titleRes = R.string.nav_superuser
            }
            R.id.nav_settings -> {
                selectedScreen = binding.screenSettings.root
                titleRes = R.string.nav_settings
            }
            R.id.nav_log -> {
                selectedScreen = binding.screenLog.root
                titleRes = R.string.nav_log
            }
            else -> {
                selectedScreen = binding.screenStatus.root
                titleRes = R.string.app_name
            }
        }
        binding.screenStatus.root.isVisible = selectedScreen === binding.screenStatus.root
        binding.screenSuperuser.root.isVisible = selectedScreen === binding.screenSuperuser.root
        binding.screenSettings.root.isVisible = selectedScreen === binding.screenSettings.root
        binding.screenLog.root.isVisible = selectedScreen === binding.screenLog.root
        binding.toolbar.setTitle(titleRes)
    }

    /**
     * Match system bar icon luminance with the active light or dark theme.
     */
    private fun applySystemBarIconContrast() {
        val nightFlags = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        val isLightTheme = nightFlags != Configuration.UI_MODE_NIGHT_YES
        val insetsController = WindowCompat.getInsetsController(window, binding.root)
        insetsController.isAppearanceLightStatusBars = isLightTheme
        insetsController.isAppearanceLightNavigationBars = isLightTheme
    }
}
