/*
 * Process inspection, command execution, and progress marker helpers for bootstrap.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_BOOTSTRAP_PROC_UTILS_H
#define DIRTYFRAG_BOOTSTRAP_PROC_UTILS_H

#include <sys/types.h>

int runWithContext(
    const char *selinuxContext,
    char *const arguments[]
);
int isLateLoadRunning(void);
pid_t findProcessByCmdline(
    const char *primaryToken,
    const char *secondaryToken
);
void touchMarker(
    const char *markerPath
);

#endif
