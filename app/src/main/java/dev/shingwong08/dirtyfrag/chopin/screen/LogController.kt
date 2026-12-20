package dev.shingwong08.dirtyfrag.chopin.screen

import android.os.Environment
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.graphics.Typeface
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
    private val logSpannable = SpannableStringBuilder()

    fun setup() {
        binding.saveLogButton.setOnClickListener { saveLogToFile() }
    }

    fun appendLog(line: String) {
        logBuilder.appendLine(line)
        if (logSpannable.isNotEmpty()) {
            logSpannable.append("\n")
        }
        val lineStart = logSpannable.length
        logSpannable.append(line)
        val lineEnd = logSpannable.length
        applyLineStyle(logSpannable, lineStart, lineEnd, line)
        binding.logText.text = logSpannable
        binding.logScrollView.post {
            binding.logScrollView.fullScroll(ScrollView.FOCUS_DOWN)
        }
    }

    fun clearLog() {
        logBuilder.clear()
        logSpannable.clear()
        binding.logText.text = ""
    }

    private fun applyLineStyle(sb: SpannableStringBuilder, start: Int, end: Int, line: String) {
        val color = classifyLineColor(line)
        sb.setSpan(ForegroundColorSpan(color), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        if (line.startsWith("===") || line.startsWith("--- ")) {
            sb.setSpan(StyleSpan(Typeface.BOLD), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
    }

    private fun classifyLineColor(line: String): Int {
        if (line.contains("ERROR") || line.contains("FAILED") || line.contains("failed") ||
            line.contains("Exception")
        ) {
            return activity.getColor(R.color.log_text_error)
        }
        if (line.contains("SUCCESS") || line.contains("ready") || line.contains("ROOT SUCCESS")) {
            return activity.getColor(R.color.log_text_success)
        }
        if (line.contains("WARNING") || line.contains("timeout")) {
            return activity.getColor(R.color.log_text_warning)
        }
        if (line.startsWith("===") || line.startsWith("--- ")) {
            return activity.getColor(R.color.log_text_section)
        }
        if (line.startsWith("patch:") || line.startsWith("patched ") ||
            line.startsWith("ko_target:") || line.startsWith("Finding ") ||
            line.startsWith("Found:") || line.startsWith("Triggering") ||
            line.startsWith("libc++:") || line.startsWith("kernel module:") ||
            line.startsWith("bootstrap:") || line.startsWith("DirtyFrag ")
        ) {
            return activity.getColor(R.color.log_text_progress)
        }
        return activity.getColor(R.color.log_text_default)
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
