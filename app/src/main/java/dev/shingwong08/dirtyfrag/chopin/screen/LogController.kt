package dev.shingwong08.dirtyfrag.chopin.screen

import android.content.ContentValues
import android.graphics.Typeface
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.util.Log
import android.widget.ScrollView
import android.widget.Toast
import androidx.annotation.RequiresApi
import androidx.appcompat.app.AppCompatActivity
import dev.shingwong08.dirtyfrag.chopin.R
import dev.shingwong08.dirtyfrag.chopin.data.LOG_TAG
import dev.shingwong08.dirtyfrag.chopin.databinding.ActivityMainBinding
import java.io.File
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// Timestamp pattern embedded in exported log filenames.
private const val LOG_TIMESTAMP_PATTERN = "yyyyMMdd_HHmmss"

// Keywords matched against log lines to highlight severity colors.
private val ERROR_KEYWORDS = listOf("ERROR", "FAILED", "failed", "Exception")
private val SUCCESS_KEYWORDS = listOf("SUCCESS", "ready", "ROOT SUCCESS")
private val WARNING_KEYWORDS = listOf("WARNING", "timeout")

// Line prefixes identifying section dividers and exploit progress steps.
private val SECTION_PREFIXES = listOf("===", "--- ")
private val PROGRESS_PREFIXES = listOf(
    "patch:",
    "patched ",
    "ko_target:",
    "Finding ",
    "Found:",
    "Triggering",
    "libc++:",
    "kernel module:",
    "bootstrap:",
    "DirtyFrag ",
)

internal class LogController(
    private val activity: AppCompatActivity,
    private val binding: ActivityMainBinding,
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

    /**
     * Remove all accumulated log lines from memory and the view.
     */
    fun clearLog() {
        logSpannable.clear()
        binding.logText.text = ""
    }

    /**
     * Apply foreground color and optional bold styling for one line span.
     *
     * Parameters:
     *     Mandatory:
     *         - logBuffer (SpannableStringBuilder): Target spannable buffer.
     *         - lineStart (Int): Inclusive start index of the line.
     *         - lineEnd (Int): Exclusive end index of the line.
     *         - line (String): Line content used for classification.
     */
    private fun applyLineStyle(
        logBuffer: SpannableStringBuilder,
        lineStart: Int,
        lineEnd: Int,
        line: String,
    ) {
        val textColor = classifyLineColor(line)
        logBuffer.setSpan(
            ForegroundColorSpan(textColor),
            lineStart,
            lineEnd,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
        )
        if (startsWithAny(line, SECTION_PREFIXES)) {
            logBuffer.setSpan(
                StyleSpan(Typeface.BOLD),
                lineStart,
                lineEnd,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
            )
        }
    }

    /**
     * Pick a themed color resource for a log line based on severity keywords or prefixes.
     *
     * Parameters:
     *     Mandatory:
     *         - line (String): Line content to classify.
     * Returns:
     *     Int: Resolved ARGB color value.
     */
    private fun classifyLineColor(
        line: String,
    ): Int {
        if (containsAny(line, ERROR_KEYWORDS)) {
            return activity.getColor(R.color.log_text_error)
        }
        if (containsAny(line, SUCCESS_KEYWORDS)) {
            return activity.getColor(R.color.log_text_success)
        }
        if (containsAny(line, WARNING_KEYWORDS)) {
            return activity.getColor(R.color.log_text_warning)
        }
        if (startsWithAny(line, SECTION_PREFIXES)) {
            return activity.getColor(R.color.log_text_section)
        }
        if (startsWithAny(line, PROGRESS_PREFIXES)) {
            return activity.getColor(R.color.log_text_progress)
        }

        return activity.getColor(R.color.log_text_default)
    }

    /**
     * Save the current log buffer to Downloads (MediaStore on API 29+, app external dir on API 28).
     */
    private fun saveLogToFile() {
        val logContent = logSpannable.toString()
        if (logContent.isBlank()) {
            Toast.makeText(activity, activity.getString(R.string.log_empty), Toast.LENGTH_SHORT)
                .show()
            return
        }

        val timestamp = SimpleDateFormat(LOG_TIMESTAMP_PATTERN, Locale.US).format(Date())
        val fileName = "dirtyfrag_$timestamp.log"
        try {
            val savedLocation: String
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                savedLocation = saveViaMediaStore(fileName, logContent)
            } else {
                savedLocation = saveToAppDownloads(fileName, logContent)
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

    /**
     * Write the log file through MediaStore Downloads on Android 10 and newer.
     *
     * Parameters:
     *     Mandatory:
     *         - fileName (String): Display name for the exported log file.
     *         - content (String): Plain-text log contents.
     * Returns:
     *     String: User-visible saved path description.
     * Throws:
     *     IOException: When inserting or writing the MediaStore entry fails.
     */
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun saveViaMediaStore(
        fileName: String,
        content: String,
    ): String {
        val resolver = activity.contentResolver
        val entryValues = ContentValues()
        entryValues.put(MediaStore.MediaColumns.DISPLAY_NAME, fileName)
        entryValues.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain")
        entryValues.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
        entryValues.put(MediaStore.MediaColumns.IS_PENDING, 1)

        val itemUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, entryValues)
        if (itemUri == null) {
            throw IOException("Could not create log file in Downloads")
        }

        try {
            val outputStream = resolver.openOutputStream(itemUri)
            if (outputStream == null) {
                throw IOException("Could not open output stream for log file")
            }
            outputStream.use { stream ->
                stream.write(content.toByteArray(Charsets.UTF_8))
            }
            val publishValues = ContentValues()
            publishValues.put(MediaStore.MediaColumns.IS_PENDING, 0)
            resolver.update(itemUri, publishValues, null, null)
        } catch (exception: Exception) {
            resolver.delete(itemUri, null, null)
            throw exception
        }

        return "${Environment.DIRECTORY_DOWNLOADS}/$fileName"
    }

    /**
     * Write the log file into the app's external Downloads directory on Android 9.
     * Avoids requiring WRITE_EXTERNAL_STORAGE permission.
     *
     * Parameters:
     *     Mandatory:
     *         - fileName (String): Target filename inside the directory.
     *         - content (String): Plain-text log contents.
     * Returns:
     *     String: Absolute path to the saved file.
     * Throws:
     *     IOException: When the external Downloads directory is unavailable.
     */
    private fun saveToAppDownloads(
        fileName: String,
        content: String,
    ): String {
        val downloadsDirectory = activity.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
        if (downloadsDirectory == null) {
            throw IOException("External Downloads directory is unavailable")
        }
        val logFile = File(downloadsDirectory, fileName)
        logFile.writeText(content)

        return logFile.absolutePath
    }

    /**
     * Return true if the line contains any keyword in the given list.
     *
     * Parameters:
     *     Mandatory:
     *         - line (String): Log line to search.
     *         - keywords (List<String>): Substrings to test.
     * Returns:
     *     Boolean: true on the first matching keyword.
     */
    private fun containsAny(
        line: String,
        keywords: List<String>,
    ): Boolean {
        for (eachKeyword in keywords) {
            if (line.contains(eachKeyword)) {
                return true
            }
        }

        return false
    }

    /**
     * Return true if the line starts with any prefix in the given list.
     *
     * Parameters:
     *     Mandatory:
     *         - line (String): Log line to test.
     *         - prefixes (List<String>): Candidate prefixes.
     * Returns:
     *     Boolean: true on the first matching prefix.
     */
    private fun startsWithAny(
        line: String,
        prefixes: List<String>,
    ): Boolean {
        for (eachPrefix in prefixes) {
            if (line.startsWith(eachPrefix)) {
                return true
            }
        }

        return false
    }
}
