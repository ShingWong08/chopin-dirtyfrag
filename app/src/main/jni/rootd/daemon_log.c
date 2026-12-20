/*
 * Diagnostic file logger for rootd.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rootd/daemon_log.h"
#include "common/app_paths.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Fixed buffer size for formatted diagnostic messages. */
#define LOG_MESSAGE_SIZE 512

/* File permission mode allowing ADB shell to read diagnostics. */
#define LOG_FILE_MODE 0644

/**
 * Truncate the daemon log file on startup so it reflects the current boot only.
 */
void clearLog(void) {
    int logFd = open(ROOTD_LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, LOG_FILE_MODE);
    if (logFd >= 0) {
        fchmod(logFd, LOG_FILE_MODE);
        close(logFd);
    }
}

/**
 * Append a single diagnostic line to the daemon log file (best effort).
 *
 * Parameters:
 *     Mandatory:
 *         - message (const char *): Line text without trailing newline.
 */
void logLine(
    const char *message
) {
    int logFd = open(ROOTD_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, LOG_FILE_MODE);
    if (logFd < 0) {
        return;
    }

    dprintf(logFd, "%s\n", message);
    close(logFd);
}

/**
 * Append an operation name paired with the current strerror(errno) description.
 *
 * Parameters:
 *     Mandatory:
 *         - operation (const char *): Description of the failed action.
 */
void logFailure(
    const char *operation
) {
    int failureErrno = errno;
    char message[LOG_MESSAGE_SIZE];
    snprintf(message, sizeof(message), "%s: %s", operation, strerror(failureErrno));
    logLine(message);
}
