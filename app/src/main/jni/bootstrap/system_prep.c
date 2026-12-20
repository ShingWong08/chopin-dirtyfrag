/*
 * System environment, block-device protection, and module recovery helpers.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "bootstrap/system_prep.h"
#include "bootstrap/proc_utils.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

/* Linux block-device read-only ioctl number. */
#define BLKROSET 0x125d

/* Directories scanned during system preparation and module recovery. */
#define MODULES_DIR "/data/adb/modules"
#define BLOCK_BY_NAME_DIR "/dev/block/by-name"

/* Fixed buffer capacities matching typical Android env and path sizes. */
#define ENV_BUFFER_SIZE 16384
#define PROC_PATH_BUFFER_SIZE 64
#define PATH_BUFFER_SIZE 256

static int shouldBeReadOnly(
    const char *partitionName
);

/**
 * Copy environment variables from zygote64 (or zygote) into the current process.
 *
 * Returns:
 *     int: 0 on success, -1 if zygote or its environ file cannot be read.
 */
int adoptZygoteEnv(void) {
    pid_t zygotePid = findProcessByCmdline("zygote64", NULL);
    if (zygotePid <= 0) {
        zygotePid = findProcessByCmdline("zygote", NULL);
    }
    if (zygotePid <= 0) {
        return -1;
    }

    char envPath[PROC_PATH_BUFFER_SIZE];
    snprintf(envPath, sizeof(envPath), "/proc/%d/environ", (int)zygotePid);
    int envFd = open(envPath, O_RDONLY | O_CLOEXEC);
    if (envFd < 0) {
        return -1;
    }

    /* Keep static storage alive because putenv() stores pointers into envBuffer. */
    static char envBuffer[ENV_BUFFER_SIZE];
    ssize_t bytesRead = read(envFd, envBuffer, sizeof(envBuffer) - 1);
    close(envFd);
    if (bytesRead <= 0) {
        return -1;
    }
    envBuffer[bytesRead] = '\0';

    char *bufferEnd = envBuffer + bytesRead;
    for (char *entry = envBuffer; entry < bufferEnd; entry += strlen(entry) + 1) {
        putenv(entry);
    }

    return 0;
}

/**
 * Mark critical block device partitions read-only using BLKROSET.
 *
 * Returns:
 *     int: 0 on success, -1 if /dev/block/by-name cannot be opened.
 */
int setPartitionsReadOnly(void) {
    DIR *blockDir = opendir(BLOCK_BY_NAME_DIR);
    if (blockDir == NULL) {
        return -1;
    }

    struct dirent *eachEntry;
    while ((eachEntry = readdir(blockDir)) != NULL) {
        if (!shouldBeReadOnly(eachEntry->d_name)) {
            continue;
        }

        char devicePath[PATH_BUFFER_SIZE];
        snprintf(devicePath, sizeof(devicePath), BLOCK_BY_NAME_DIR "/%s", eachEntry->d_name);
        int deviceFd = open(devicePath, O_RDONLY | O_CLOEXEC);
        if (deviceFd < 0) {
            continue;
        }

        struct stat deviceStat;
        if (fstat(deviceFd, &deviceStat) == 0 && S_ISBLK(deviceStat.st_mode)) {
            int readOnlyFlag = 1;
            ioctl(deviceFd, BLKROSET, &readOnlyFlag);
        }
        close(deviceFd);
    }
    closedir(blockDir);

    return 0;
}

/**
 * Disable all installed KernelSU modules by creating a "disable" marker in each.
 *
 * Returns:
 *     int: 0 on success or missing modules directory, -1 on directory open error.
 */
int disableAllModules(void) {
    DIR *modulesDir = opendir(MODULES_DIR);
    if (modulesDir == NULL) {
        if (errno == ENOENT) {
            return 0;
        }
        return -1;
    }

    struct dirent *eachEntry;
    while ((eachEntry = readdir(modulesDir)) != NULL) {
        if (eachEntry->d_name[0] == '.') {
            continue;
        }
        char disablePath[PATH_BUFFER_SIZE];
        snprintf(disablePath, sizeof(disablePath), MODULES_DIR "/%s/disable",
                 eachEntry->d_name);
        touchMarker(disablePath);
    }
    closedir(modulesDir);

    return 0;
}

/**
 * Decide whether a /dev/block/by-name entry should be protected as read-only.
 *
 * Parameters:
 *     Mandatory:
 *         - partitionName (const char *): Entry name under /dev/block/by-name.
 * Returns:
 *     int: 1 for critical or A/B slot partitions, 0 otherwise.
 */
static int shouldBeReadOnly(
    const char *partitionName
) {
    size_t nameLength = strlen(partitionName);
    if (strcmp(partitionName, "super") == 0 ||
        strcmp(partitionName, "misc") == 0 ||
        strcmp(partitionName, "steady") == 0) {
        return 1;
    }
    if (nameLength >= 2 && partitionName[nameLength - 2] == '_' &&
        (partitionName[nameLength - 1] == 'a' || partitionName[nameLength - 1] == 'b')) {
        return 1;
    }

    return 0;
}
