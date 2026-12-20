/*
 * Diagnostic file logger interface for rootd.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_ROOTD_DAEMON_LOG_H
#define DIRTYFRAG_ROOTD_DAEMON_LOG_H

void clearLog(void);
void logLine(
    const char *message
);
void logFailure(
    const char *operation
);

#endif
