package dev.shingwong08.dirtyfrag.chopin.screen

import android.os.Environment
import android.util.Log
import android.widget.ScrollView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class LogController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
) {
    private val logBuilder = StringBuilder()

    fun setup() {
        binding.saveLogButton.setOnClickListener { saveLogToFile() }
    }

    fun appendLog(line: String) {
        logBuilder.appendLine(line)
        binding.logText.text = logBuilder.toString()
        binding.logScrollView.post {
            binding.logScrollView.fullScroll(ScrollView.FOCUS_DOWN)
        }
    }

    fun clearLog() {
        logBuilder.clear()
        binding.logText.text = ""
    }

    private fun saveLogToFile() {
        val logContent = logBuilder.toString()
        if (logContent.isBlank()) {
            Toast.makeText(activity, activity.getString(R.string.log_empty), Toast.LENGTH_SHORT)
                .show()
            return
        }
        val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val fileName = "dirtyfrag_$timestamp.log"
        val downloadsDirectory =
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val logFile = File(downloadsDirectory, fileName)
        try {
            logFile.writeText(logContent)
            Toast.makeText(
                activity,
                activity.getString(R.string.log_saved, logFile.absolutePath),
                Toast.LENGTH_LONG,
            ).show()
        } catch (exception: Exception) {
            Log.e(LOG_TAG, "Could not save log file", exception)
            var errorMessage = exception.javaClass.simpleName
            val message = exception.message
            if (message != null) {
                errorMessage = message
            }
            Toast.makeText(activity, errorMessage, Toast.LENGTH_LONG).show()
        }
    }
}
