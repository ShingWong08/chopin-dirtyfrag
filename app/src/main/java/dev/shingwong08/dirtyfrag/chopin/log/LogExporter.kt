package dev.shingwong08.dirtyfrag.chopin.log

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.annotation.RequiresApi
import java.io.File
import java.io.IOException
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale

// Timestamp pattern embedded in exported log filenames.
private val LOG_TIMESTAMP_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss", Locale.US)

/**
 * Save log text to Downloads (MediaStore on API 29+, app external dir on API 28).
 * Safe to invoke on a background thread.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): App or activity context.
 *         - content (String): Plain-text log contents.
 * Returns:
 *     String: User-visible saved path description.
 * Throws:
 *     IOException: When creating or writing the exported file fails.
 */
internal fun exportLogFile(
    context: Context,
    content: String,
): String {
    val timestamp = LocalDateTime.now().format(LOG_TIMESTAMP_FORMATTER)
    val fileName = "dirtyfrag_$timestamp.log"
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        return saveViaMediaStore(context, fileName, content)
    }

    return saveToAppDownloads(context, fileName, content)
}

/**
 * Write the log file through MediaStore Downloads on Android 10 and newer.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Context providing ContentResolver.
 *         - fileName (String): Display name for the exported log file.
 *         - content (String): Plain-text log contents.
 * Returns:
 *     String: User-visible saved path description.
 * Throws:
 *     IOException: When inserting or writing the MediaStore entry fails.
 */
@RequiresApi(Build.VERSION_CODES.Q)
private fun saveViaMediaStore(
    context: Context,
    fileName: String,
    content: String,
): String {
    val resolver = context.contentResolver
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
 *         - context (Context): Context providing app external directories.
 *         - fileName (String): Target filename inside the directory.
 *         - content (String): Plain-text log contents.
 * Returns:
 *     String: Absolute path to the saved file.
 * Throws:
 *     IOException: When the external Downloads directory is unavailable.
 */
private fun saveToAppDownloads(
    context: Context,
    fileName: String,
    content: String,
): String {
    val downloadsDirectory = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
    if (downloadsDirectory == null) {
        throw IOException("External Downloads directory is unavailable")
    }
    val logFile = File(downloadsDirectory, fileName)
    logFile.writeText(content)

    return logFile.absolutePath
}
