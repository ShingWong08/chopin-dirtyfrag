package dev.shingwong08.dirtyfrag.chopin.log

import android.content.Context
import android.graphics.Typeface
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import dev.shingwong08.dirtyfrag.chopin.R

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

/**
 * Append one color-coded log line to logBuffer, bolding section headers.
 *
 * Parameters:
 *     Mandatory:
 *         - context (Context): Context used to resolve themed log colors.
 *         - logBuffer (SpannableStringBuilder): Target spannable buffer.
 *         - line (String): Raw log line without trailing newline.
 */
internal fun appendStyledLogLine(
    context: Context,
    logBuffer: SpannableStringBuilder,
    line: String,
) {
    if (logBuffer.isNotEmpty()) {
        logBuffer.append("\n")
    }
    val lineStart = logBuffer.length
    logBuffer.append(line)
    val lineEnd = logBuffer.length

    val textColor = classifyLineColor(context, line)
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
 *         - context (Context): Context used to resolve color resources.
 *         - line (String): Line content to classify.
 * Returns:
 *     Int: Resolved ARGB color value.
 */
private fun classifyLineColor(
    context: Context,
    line: String,
): Int {
    if (containsAny(line, ERROR_KEYWORDS)) {
        return context.getColor(R.color.log_text_error)
    }
    if (containsAny(line, SUCCESS_KEYWORDS)) {
        return context.getColor(R.color.log_text_success)
    }
    if (containsAny(line, WARNING_KEYWORDS)) {
        return context.getColor(R.color.log_text_warning)
    }
    if (startsWithAny(line, SECTION_PREFIXES)) {
        return context.getColor(R.color.log_text_section)
    }
    if (startsWithAny(line, PROGRESS_PREFIXES)) {
        return context.getColor(R.color.log_text_progress)
    }

    return context.getColor(R.color.log_text_default)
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
