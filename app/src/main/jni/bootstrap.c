/*
 * Bootstrap — runs in init context (uid 0) after the kernel module disables
 * SELinux checks. Prepares partitions and environment, starts DirtyFrag's su
 * broker, and optionally hands off to a staged KernelSU ksud binary.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linux block-device read-only ioctl number. */
#define BLKROSET 0x125d

/* Device-protected storage paths shared with the Android app. */
#define KSUD_STAGE "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/ksud"
#define KSUD_PATH "/data/adb/ksud"
#define ROOTD_STAGE "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/rootd"
#define PREFS_PATH "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/shared_prefs/dirtyfrag.xml"
#define MODULES_DIR "/data/adb/modules"
#define BLOCK_BY_NAME_DIR "/dev/block/by-name"

/* Fixed buffer capacities matching typical Android XML/env/cmdline sizes. */
#define PREFS_BUFFER_SIZE 65536
#define ENV_BUFFER_SIZE 16384
#define CMDLINE_BUFFER_SIZE 256
#define PATH_BUFFER_SIZE 256
#define SU_MANAGER_BUFFER_SIZE 256
#define NEEDLE_BUFFER_SIZE 64

/* Upper bound waiting for ksud late-load before invoking soft-reboot. */
#define LATE_LOAD_TIMEOUT_SECONDS 60

/* Mode used for progress marker files under /dev and module disable flags. */
#define MARKER_FILE_MODE 0666

static void readPrefs(
    char *suManager,
    size_t suManagerSize,
    int *softReboot,
    int *disableModules
);
static int isPrefTrue(
    const char *xmlBuffer,
    const char *prefName
);
static int adoptZygoteEnv(void);
static int setPartitionsReadOnly(void);
static int shouldBeReadOnly(
    const char *partitionName
);
static int disableAllModules(void);
static int runWithContext(
    const char *selinuxContext,
    char *const arguments[]
);
static int isLateLoadRunning(void);
static pid_t findProcessByCmdline(
    const char *primaryToken,
    const char *secondaryToken
);
static void touchMarker(
    const char *markerPath
);

/**
 * Entry point executed in init context by dfroot.ko. Starts DirtyFrag's su
 * broker and optionally invokes KernelSU late-load when configured.
 *
 * Returns:
 *     int: 0 when startup completes or su failure is marked, 1 if module cleanup fails.
 */
int main(void) {
    touchMarker("/dev/dfm1");

    char suManager[SU_MANAGER_BUFFER_SIZE];
    int softReboot = 0;
    int disableModulesFlag = 0;
    readPrefs(suManager, sizeof(suManager), &softReboot, &disableModulesFlag);

    touchMarker("/dev/dfm2");
    if (adoptZygoteEnv() != 0) {
        touchMarker("/dev/dfmw0");
    }

    touchMarker("/dev/dfm3");
    if (setPartitionsReadOnly() != 0) {
        touchMarker("/dev/dfmw1");
    }

    if (disableModulesFlag) {
        touchMarker("/dev/dfm4");
        if (disableAllModules() != 0) {
            touchMarker("/dev/dfme1");
            return 1;
        }
    }

    touchMarker("/dev/dfm5");
    char *rootdArguments[] = { ROOTD_STAGE, NULL };
    if (runWithContext(NULL, rootdArguments) != 0) {
        touchMarker("/dev/dfroot-su-failed");
        touchMarker("/dev/dfme2");
        return 0;
    }
    touchMarker("/dev/dfroot-su-ready");
    touchMarker("/dev/dfm6");

    if (suManager[0] != '\0' && access(KSUD_STAGE, X_OK) == 0) {
        char *lateLoadArguments[] = {
            KSUD_STAGE, "late-load", "--package-name", suManager, NULL,
        };
        if (runWithContext(NULL, lateLoadArguments) == 0 && softReboot) {
            for (int waitedSeconds = 0;
                 waitedSeconds < LATE_LOAD_TIMEOUT_SECONDS && isLateLoadRunning();
                 waitedSeconds++) {
                sleep(1);
            }
            if (!isLateLoadRunning()) {
                char *softRebootArguments[] = { KSUD_PATH, "soft-reboot", NULL };
                runWithContext("u:r:ksu:s0", softRebootArguments);
            }
        }
    }

    return 0;
}

/**
 * Read optional bootstrap settings from the app SharedPreferences XML file.
 * Missing files leave safe defaults so the su broker still starts.
 *
 * Parameters:
 *     Mandatory:
 *         - suManager (char *): Buffer receiving the optional SU manager package.
 *         - suManagerSize (size_t): Capacity of suManager.
 *         - softReboot (int *): Receives 1 when soft_reboot is true.
 *         - disableModules (int *): Receives 1 when disable_modules is true.
 */
static void readPrefs(
    char *suManager,
    size_t suManagerSize,
    int *softReboot,
    int *disableModules
) {
    suManager[0] = '\0';
    *softReboot = 0;
    *disableModules = 0;

    FILE *prefsFile = fopen(PREFS_PATH, "r");
    if (prefsFile == NULL) {
        return;
    }

    static char xmlBuffer[PREFS_BUFFER_SIZE];
    size_t bytesRead = fread(xmlBuffer, 1, sizeof(xmlBuffer) - 1, prefsFile);
    fclose(prefsFile);
    if (bytesRead == 0) {
        return;
    }
    xmlBuffer[bytesRead] = '\0';

    const char prefix[] = "name=\"su_manager\">";
    char *nameStart = strstr(xmlBuffer, prefix);
    if (nameStart != NULL) {
        nameStart += sizeof(prefix) - 1;
        char *nameEnd = strchr(nameStart, '<');
        if (nameEnd != NULL) {
            size_t nameLength = (size_t)(nameEnd - nameStart);
            if (nameLength < suManagerSize) {
                memcpy(suManager, nameStart, nameLength);
                suManager[nameLength] = '\0';
            }
        }
    }
    *softReboot = isPrefTrue(xmlBuffer, "soft_reboot");
    *disableModules = isPrefTrue(xmlBuffer, "disable_modules");
}

/**
 * Check whether an XML boolean preference entry has value="true".
 *
 * Parameters:
 *     Mandatory:
 *         - xmlBuffer (const char *): Raw SharedPreferences XML text.
 *         - prefName (const char *): Preference attribute name.
 * Returns:
 *     int: 1 when set to true, 0 otherwise.
 */
static int isPrefTrue(
    const char *xmlBuffer,
    const char *prefName
) {
    char needle[NEEDLE_BUFFER_SIZE];
    snprintf(needle, sizeof(needle), "name=\"%s\"", prefName);
    const char *position = strstr(xmlBuffer, needle);
    if (position == NULL) {
        return 0;
    }
    const char *tagEnd = strchr(position, '>');
    const char *valueStr = strstr(position, "value=\"true\"");

    return valueStr != NULL && tagEnd != NULL && valueStr < tagEnd;
}

/**
 * Copy environment variables from zygote64 (or zygote) into the current process.
 *
 * Returns:
 *     int: 0 on success, -1 if zygote or its environ file cannot be read.
 */
static int adoptZygoteEnv(void) {
    pid_t zygotePid = findProcessByCmdline("zygote64", NULL);
    if (zygotePid <= 0) {
        zygotePid = findProcessByCmdline("zygote", NULL);
    }
    if (zygotePid <= 0) {
        return -1;
    }

    char envPath[NEEDLE_BUFFER_SIZE];
    snprintf(envPath, sizeof(envPath), "/proc/%d/environ", (int)zygotePid);
    int envFd = open(envPath, O_RDONLY | O_CLOEXEC);
    if (envFd < 0) {
        return -1;
    }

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
static int setPartitionsReadOnly(void) {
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

/**
 * Disable all installed KernelSU modules by creating a "disable" marker in each.
 *
 * Returns:
 *     int: 0 on success or missing modules directory, -1 on directory open error.
 */
static int disableAllModules(void) {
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
 * Fork and execute a command with an optional SELinux exec context, then wait.
 *
 * Parameters:
 *     Mandatory:
 *         - selinuxContext (const char *): Context written to attr/exec, or NULL.
 *         - arguments (char *const []): NULL-terminated argv vector.
 * Returns:
 *     int: Child exit code, or -1 on fork/wait failure or signal termination.
 */
static int runWithContext(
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
static int isLateLoadRunning(void) {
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
static pid_t findProcessByCmdline(
    const char *primaryToken,
    const char *secondaryToken
) {
    DIR *procDir = opendir("/proc");
    if (procDir == NULL) {
        return -1;
    }

    struct dirent *eachEntry;
    char cmdlinePath[NEEDLE_BUFFER_SIZE];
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
static void touchMarker(
    const char *markerPath
) {
    int markerFd = open(markerPath, O_CREAT | O_WRONLY | O_CLOEXEC, MARKER_FILE_MODE);
    if (markerFd >= 0) {
        close(markerFd);
    }
}
