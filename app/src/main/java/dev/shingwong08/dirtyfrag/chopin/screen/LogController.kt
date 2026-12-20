package dev.shingwong08.dirtyfrag.chopin.screen

import android.text.SpannableStringBuilder
import android.util.Log
import android.widget.ScrollView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.databinding.ScreenLogBinding
import dev.shingwong08.dirtyfrag.chopin.log.appendStyledLogLine
import dev.shingwong08.dirtyfrag.chopin.log.exportLogFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class LogController(
    private val activity: AppCompatActivity,
    private val binding: ScreenLogBinding,
) {
    private val logSpannable = SpannableStringBuilder()

    /**
     * Wire up the Save Log action button.
     */
    fun setup() {
        binding.saveLogButton.setOnClickListener { saveLogToFile() }
    }

    /**
     * Append one styled log line and scroll the terminal view to the bottom.
     *
     * Parameters:
     *     Mandatory:
     *         - line (String): Raw log line without trailing newline.
     */
    fun appendLog(
        line: String,
    ) {
        appendStyledLogLine(activity, logSpannable, line)
        binding.logText.text = logSpannable
        binding.logScrollView.post {
            binding.logScrollView.fullScroll(ScrollView.FOCUS_DOWN)
        }
    }

    /**
     * Remove all accumulated log lines from memory and the view.
     */
    fun clearLog() {
        logSpannable.clear()
        binding.logText.text = ""
    }

    /**
     * Save the current log buffer to Downloads off the main thread and show a Toast result.
     */
    private fun saveLogToFile() {
        val logContent = logSpannable.toString()
        if (logContent.isBlank()) {
            Toast.makeText(activity, activity.getString(R.string.log_empty), Toast.LENGTH_SHORT)
                .show()
            return
        }

        val appContext = activity.applicationContext
        activity.lifecycleScope.launch {
            try {
                val savedLocation = withContext(Dispatchers.IO) {
                    exportLogFile(appContext, logContent)
                }
                Toast.makeText(
                    activity,
                    activity.getString(R.string.log_saved, savedLocation),
                    Toast.LENGTH_LONG,
                ).show()
            } catch (exception: Exception) {
                Log.e(LOG_TAG, "Could not save log file", exception)
                var errorMessage = exception.javaClass.simpleName
                val detail = exception.message
                if (detail != null) {
                    errorMessage = detail
                }
                Toast.makeText(activity, errorMessage, Toast.LENGTH_LONG).show()
            }
        }
    }
}
