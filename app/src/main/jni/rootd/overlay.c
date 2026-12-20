/*
 * Private overlayfs setup exposing /system/bin/su from runtime storage.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rootd/overlay.h"
#include "common/app_paths.h"
#include "common/su_protocol.h"
#include "rootd/daemon_log.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

/* /data/local/tmp always exists before any root solution creates /data/adb. */
#define RUNTIME_DIR_PATH "/data/local/tmp/dirtyfrag"
#define UPPER_DIR_PATH RUNTIME_DIR_PATH "/upper"
#define WORK_DIR_PATH RUNTIME_DIR_PATH "/work"
#define MERGED_DIR_PATH RUNTIME_DIR_PATH "/merged"
#define SU_IN_OVERLAY_PATH UPPER_DIR_PATH "/su"
#define SYSTEM_BIN_PATH "/system/bin"

/* I/O buffer size used while copying the su client binary into the overlay. */
#define COPY_BUFFER_BYTES 16384

/* Permission modes for private overlay directories and the su executable. */
#define PRIVATE_DIR_MODE 0700
#define EXECUTABLE_MODE 0755

static int copySuClient(void);
static int mirrorDirectoryAttributes(
    const char *sourcePath,
    const char *destinationPath
);
static int makePrivateDirectory(
    const char *path
);
static int removeTree(
    const char *path
);

/**
 * Build the private overlay containing /system/bin plus su and bind it over /system/bin.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
int setupSuOverlay(void) {
    if (removeTree(RUNTIME_DIR_PATH) != 0) {
        logFailure("remove stale runtime directory");
        return -1;
    }
    if (makePrivateDirectory(RUNTIME_DIR_PATH) != 0 ||
        makePrivateDirectory(UPPER_DIR_PATH) != 0 ||
        makePrivateDirectory(WORK_DIR_PATH) != 0 ||
        makePrivateDirectory(MERGED_DIR_PATH) != 0) {
        logFailure("create overlay directories");
        return -1;
    }
    if (mirrorDirectoryAttributes(SYSTEM_BIN_PATH, UPPER_DIR_PATH) != 0) {
        logFailure("mirror /system/bin attributes");
        return -1;
    }
    if (copySuClient() != 0) {
        logFailure("stage su client in overlay");
        return -1;
    }

    char mountOptions[PATH_MAX + sizeof(UPPER_DIR_PATH) + sizeof(WORK_DIR_PATH)];
    int optionLength = snprintf(
        mountOptions,
        sizeof(mountOptions),
        "lowerdir=" SYSTEM_BIN_PATH ",upperdir=%s,workdir=%s",
        UPPER_DIR_PATH,
        WORK_DIR_PATH
    );
    if (optionLength < 0 || (size_t)optionLength >= sizeof(mountOptions)) {
        errno = ENAMETOOLONG;
        logFailure("build overlay mount options");
        return -1;
    }
    if (mount("overlay", MERGED_DIR_PATH, "overlay", 0, mountOptions) != 0) {
        logFailure("mount overlay");
        return -1;
    }
    if (mount(MERGED_DIR_PATH, SYSTEM_BIN_PATH, NULL, MS_BIND, NULL) != 0) {
        logFailure("bind mount /system/bin");
        return -1;
    }

    return 0;
}

/**
 * Copy the staged su client binary into the overlay upper directory.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int copySuClient(void) {
    int sourceFd = open(SU_STAGE_PATH, O_RDONLY | O_CLOEXEC);
    if (sourceFd < 0) {
        return -1;
    }

    int destinationFd = open(
        SU_IN_OVERLAY_PATH,
        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
        EXECUTABLE_MODE
    );
    if (destinationFd < 0) {
        close(sourceFd);
        return -1;
    }

    char copyBuffer[COPY_BUFFER_BYTES];
    int result = 0;
    for (;;) {
        ssize_t bytesRead = read(sourceFd, copyBuffer, sizeof(copyBuffer));
        if (bytesRead < 0 && errno == EINTR) {
            continue;
        }
        if (bytesRead < 0) {
            result = -1;
            break;
        }
        if (bytesRead == 0) {
            break;
        }
        if (writeAll(destinationFd, copyBuffer, (size_t)bytesRead) != 0) {
            result = -1;
            break;
        }
    }

    if (result == 0 &&
        (fchown(destinationFd, 0, 0) != 0 || fchmod(destinationFd, EXECUTABLE_MODE) != 0)) {
        result = -1;
    }
    close(destinationFd);
    close(sourceFd);

    return result;
}

/**
 * Mirror ownership and mode bits so the merged /system/bin stays accessible to apps.
 *
 * Parameters:
 *     Mandatory:
 *         - sourcePath (const char *): Directory supplying reference attributes.
 *         - destinationPath (const char *): Directory updated to match.
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int mirrorDirectoryAttributes(
    const char *sourcePath,
    const char *destinationPath
) {
    struct stat sourceStat;
    if (stat(sourcePath, &sourceStat) != 0) {
        return -1;
    }
    if (chown(destinationPath, sourceStat.st_uid, sourceStat.st_gid) != 0) {
        return -1;
    }

    return chmod(destinationPath, sourceStat.st_mode & 07777);
}

/**
 * Create a directory with mode 0700 or normalize permissions if it already exists.
 *
 * Parameters:
 *     Mandatory:
 *         - path (const char *): Directory path.
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int makePrivateDirectory(
    const char *path
) {
    if (mkdir(path, PRIVATE_DIR_MODE) != 0 && errno != EEXIST) {
        return -1;
    }

    return chmod(path, PRIVATE_DIR_MODE);
}

/**
 * Recursively remove a file or directory tree so stale overlay state cannot block mount.
 *
 * Parameters:
 *     Mandatory:
 *         - path (const char *): Target path to remove.
 * Returns:
 *     int: 0 when absent or removed, -1 on failure.
 */
static int removeTree(
    const char *path
) {
    struct stat pathStat;
    if (lstat(path, &pathStat) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return -1;
    }
    if (!S_ISDIR(pathStat.st_mode)) {
        return unlink(path);
    }

    DIR *directory = opendir(path);
    if (directory == NULL) {
        return -1;
    }

    int result = 0;
    struct dirent *eachEntry;
    while ((eachEntry = readdir(directory)) != NULL) {
        if (strcmp(eachEntry->d_name, ".") == 0 || strcmp(eachEntry->d_name, "..") == 0) {
            continue;
        }
        char childPath[PATH_MAX];
        int pathLength = snprintf(childPath, sizeof(childPath), "%s/%s",
                                  path, eachEntry->d_name);
        if (pathLength < 0 || (size_t)pathLength >= sizeof(childPath)) {
            errno = ENAMETOOLONG;
            result = -1;
            break;
        }
        if (removeTree(childPath) != 0) {
            result = -1;
            break;
        }
    }
    closedir(directory);
    if (result == 0 && rmdir(path) != 0) {
        return -1;
    }

    return result;
}
