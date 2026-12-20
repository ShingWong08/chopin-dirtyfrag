/*
 * Process inspection, command execution, and progress marker helpers for bootstrap.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "bootstrap/proc_utils.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Fixed buffer sizes for /proc/<pid>/cmdline inspection. */
#define CMDLINE_BUFFER_SIZE 256
#define PROC_PATH_BUFFER_SIZE 64

/* Mode used for progress marker files under /dev and module disable flags. */
#define MARKER_FILE_MODE 0666

/**
 * Fork and execute a command with an optional SELinux exec context, then wait.
 *
 * Parameters:
 *     Mandatory:
 *         - selinuxContext (const char *): Context written to attr/exec, or NULL.
 *         - arguments (char *const []): NULL-terminated argv vector.
 * Returns:
 *     int: Child exit code, or -1 on fork/wait failure or signal termination.
 */
int runWithContext(
    const char *selinuxContext,
    char *const arguments[]
) {
    pid_t childPid = fork();
    if (childPid < 0) {
        return -1;
    }

    if (childPid == 0) {
        if (selinuxContext != NULL) {
            int attrFd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
            if (attrFd >= 0) {
                ssize_t ignored = write(attrFd, selinuxContext, strlen(selinuxContext));
                (void)ignored;
                close(attrFd);
            }
        }
        execv(arguments[0], arguments);
        _exit(127);
    }

    int exitStatus = 0;
    pid_t waitResult;
    do {
        waitResult = waitpid(childPid, &exitStatus, 0);
    } while (waitResult < 0 && errno == EINTR);

    if (waitResult != childPid) {
        return -1;
    }
    if (WIFEXITED(exitStatus)) {
        return WEXITSTATUS(exitStatus);
    }

    return -1;
}

/**
 * Report whether a ksud late-load process is currently running.
 *
 * Returns:
 *     int: 1 when active, 0 otherwise.
 */
int isLateLoadRunning(void) {
    return findProcessByCmdline("ksud", "late-load") > 0;
}

/**
 * Scan /proc for a process whose flattened cmdline contains the given tokens.
 *
 * Parameters:
 *     Mandatory:
 *         - primaryToken (const char *): Required substring in /proc/<pid>/cmdline.
 *         - secondaryToken (const char *): Optional second substring, or NULL.
 * Returns:
 *     pid_t: Matching PID, or -1 when no matching process is found.
 */
pid_t findProcessByCmdline(
    const char *primaryToken,
    const char *secondaryToken
) {
    DIR *procDir = opendir("/proc");
    if (procDir == NULL) {
        return -1;
    }

    struct dirent *eachEntry;
    char cmdlinePath[PROC_PATH_BUFFER_SIZE];
    char cmdlineBuffer[CMDLINE_BUFFER_SIZE];
    pid_t matchedPid = -1;

    while ((eachEntry = readdir(procDir)) != NULL) {
        char *endPtr = NULL;
        long candidatePid = strtol(eachEntry->d_name, &endPtr, 10);
        if (candidatePid <= 0 || *endPtr != '\0') {
            continue;
        }

        snprintf(cmdlinePath, sizeof(cmdlinePath), "/proc/%s/cmdline", eachEntry->d_name);
        int cmdlineFd = open(cmdlinePath, O_RDONLY | O_CLOEXEC);
        if (cmdlineFd < 0) {
            continue;
        }

        ssize_t bytesRead = read(cmdlineFd, cmdlineBuffer, sizeof(cmdlineBuffer) - 1);
        close(cmdlineFd);
        if (bytesRead <= 0) {
            continue;
        }
        cmdlineBuffer[bytesRead] = '\0';

        for (ssize_t byteIndex = 0; byteIndex < bytesRead; byteIndex++) {
            if (cmdlineBuffer[byteIndex] == '\0') {
                cmdlineBuffer[byteIndex] = ' ';
            }
        }

        if (strstr(cmdlineBuffer, primaryToken) == NULL) {
            continue;
        }
        if (secondaryToken != NULL && strstr(cmdlineBuffer, secondaryToken) == NULL) {
            continue;
        }

        matchedPid = (pid_t)candidatePid;
        break;
    }
    closedir(procDir);

    return matchedPid;
}

/**
 * Create an empty marker file used to track bootstrap progress under /dev.
 *
 * Parameters:
 *     Mandatory:
 *         - markerPath (const char *): Destination file path.
 */
void touchMarker(
    const char *markerPath
) {
    int markerFd = open(markerPath, O_CREAT | O_WRONLY | O_CLOEXEC, MARKER_FILE_MODE);
    if (markerFd >= 0) {
        close(markerFd);
    }
}
