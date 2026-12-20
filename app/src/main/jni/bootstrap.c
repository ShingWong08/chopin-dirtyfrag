/*
 * Bootstrap — runs in init context (uid 0) after the kernel module patches
 * SELinux checks. It prepares the device, starts DirtyFrag's su broker, then
 * optionally performs a KernelSU handoff when a manager binary is staged.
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

/* Block device read-only ioctl. */
#define BLKROSET 0x125d

/* Device-encrypted storage paths for DirtyFrag. */
#define KSUD_STAGE  "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/ksud"
#define KSUD        "/data/adb/ksud"
#define ROOTD_STAGE "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/rootd"
#define PREFS_PATH  "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/shared_prefs/dirtyfrag.xml"
#define MODULES_DIR "/data/adb/modules"

/**
 * Check if an XML boolean preference is set to true.
 *
 * Parameters:
 *     Mandatory:
 *         - xmlBuffer (const char *): Raw XML content of the prefs file.
 *         - prefName (const char *): The preference name to look for.
 * Returns:
 *     int: 1 if the preference is "true", 0 otherwise.
 */
static int isPrefTrue(const char *xmlBuffer, const char *prefName) {
    char needle[64];
    snprintf(needle, sizeof(needle), "name=\"%s\"", prefName);
    char *position = strstr(xmlBuffer, needle);
    if (!position) return 0;
    char *tagEnd = strchr(position, '>');
    char *valueStr = strstr(position, "value=\"true\"");
    return valueStr && tagEnd && valueStr < tagEnd;
}

/**
 * Read optional bootstrap settings from the app preferences XML.
 * Missing files or empty values keep safe defaults so the su broker still starts.
 *
 * Parameters:
 *     Mandatory:
 *         - suManager (char *): Buffer receiving the optional SU manager package.
 *         - suManagerSize (size_t): Size of the suManager buffer.
 *         - softReboot (int *): Receives 1 if soft_reboot pref is true.
 *         - disableModules (int *): Receives 1 if disable_modules pref is true.
 */
static void readPrefs(char *suManager, size_t suManagerSize,
                      int *softReboot, int *disableModules) {
    suManager[0] = '\0';
    *softReboot = 0;
    *disableModules = 0;

    FILE *prefsFile = fopen(PREFS_PATH, "r");
    if (!prefsFile)
        return;

    /* Large enough for the grant set plus the bootstrap settings. */
    static char xmlBuffer[65536];
    size_t bytesRead = fread(xmlBuffer, 1, sizeof(xmlBuffer) - 1, prefsFile);
    fclose(prefsFile);
    if (bytesRead == 0)
        return;
    xmlBuffer[bytesRead] = '\0';

    char *nameStart = strstr(xmlBuffer, "name=\"su_manager\">");
    if (nameStart) {
        nameStart += strlen("name=\"su_manager\">");
        char *nameEnd = strchr(nameStart, '<');
        if (nameEnd) {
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
 * Clone environment variables from zygote64 so child processes inherit a sane env.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int adoptZygoteEnv(void) {
    FILE *pidFile = popen("pidof zygote64 zygote", "r");
    if (!pidFile) return -1;
    int zygotePid = 0;
    fscanf(pidFile, "%d", &zygotePid);
    pclose(pidFile);
    if (!zygotePid) return -1;

    char envPath[32];
    snprintf(envPath, sizeof(envPath), "/proc/%d/environ", zygotePid);
    int envFd = open(envPath, O_RDONLY);
    if (envFd < 0) return -1;

    static char envBuffer[16384];
    int bytesRead = read(envFd, envBuffer, sizeof(envBuffer) - 1);
    close(envFd);
    if (bytesRead <= 0) return -1;
    envBuffer[bytesRead] = '\0';

    for (char *entry = envBuffer, *bufferEnd = envBuffer + bytesRead;
         entry < bufferEnd;
         entry += strlen(entry) + 1)
        putenv(entry);

    return 0;
}

/**
 * Check if a partition name should be set read-only.
 *
 * Parameters:
 *     Mandatory:
 *         - partitionName (const char *): Entry name under /dev/block/by-name.
 * Returns:
 *     int: 1 when critical, 0 otherwise.
 */
static int shouldBeReadOnly(const char *partitionName) {
    size_t nameLength = strlen(partitionName);
    if (!strcmp(partitionName, "super"))  return 1;
    if (!strcmp(partitionName, "misc"))   return 1;
    if (!strcmp(partitionName, "steady")) return 1;
    if (nameLength >= 2 && partitionName[nameLength - 2] == '_' &&
        (partitionName[nameLength - 1] == 'a' || partitionName[nameLength - 1] == 'b'))
        return 1;
    return 0;
}

/**
 * Set block devices for critical partitions to read-only via BLKROSET.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int setPartitionsReadOnly(void) {
    DIR *blockDir = opendir("/dev/block/by-name");
    if (!blockDir) return -1;

    struct dirent *eachEntry;
    while ((eachEntry = readdir(blockDir))) {
        if (!shouldBeReadOnly(eachEntry->d_name))
            continue;

        char devicePath[128];
        snprintf(devicePath, sizeof(devicePath), "/dev/block/by-name/%s", eachEntry->d_name);

        int deviceFd = open(devicePath, O_RDONLY);
        if (deviceFd < 0)
            continue;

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
 * Check if ksud late-load is still running.
 *
 * Returns:
 *     int: 1 when a matching process exists, 0 otherwise.
 */
static int isLateLoadRunning(void) {
    DIR *procDir = opendir("/proc");
    if (!procDir) return 0;

    struct dirent *eachEntry;
    char cmdlinePath[64], cmdlineBuffer[256];
    int found = 0;

    while ((eachEntry = readdir(procDir)) != NULL) {
        char *endPtr;
        strtol(eachEntry->d_name, &endPtr, 10);
        if (*endPtr) continue;

        snprintf(cmdlinePath, sizeof(cmdlinePath), "/proc/%s/cmdline", eachEntry->d_name);
        int cmdlineFd = open(cmdlinePath, O_RDONLY | O_CLOEXEC);
        if (cmdlineFd < 0) continue;

        int bytesRead = read(cmdlineFd, cmdlineBuffer, sizeof(cmdlineBuffer) - 1);
        close(cmdlineFd);
        if (bytesRead <= 0) continue;
        cmdlineBuffer[bytesRead] = '\0';

        for (int byteIndex = 0; byteIndex < bytesRead; byteIndex++)
            if (!cmdlineBuffer[byteIndex]) cmdlineBuffer[byteIndex] = ' ';

        if (strstr(cmdlineBuffer, "ksud") && strstr(cmdlineBuffer, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(procDir);
    return found;
}

/**
 * Run a command with an optional SELinux exec context and wait for it.
 *
 * Parameters:
 *     Mandatory:
 *         - selinuxContext (const char *): Context to write to attr/exec, or NULL.
 *         - argv (char *const []): NULL-terminated argument vector to exec.
 * Returns:
 *     int: Child exit code, or -1 when fork failed or the child died by signal.
 */
static int runWithContext(const char *selinuxContext, char *const argv[]) {
    pid_t childPid = fork();
    if (childPid < 0) return -1;

    if (childPid == 0) {
        if (selinuxContext) {
            int attrFd = open("/proc/self/attr/exec", O_WRONLY);
            if (attrFd >= 0) {
                write(attrFd, selinuxContext, strlen(selinuxContext));
                close(attrFd);
            }
        }
        execv(argv[0], argv);
        _exit(127);
    }

    int exitStatus = 0;
    pid_t waitResult;
    do {
        waitResult = waitpid(childPid, &exitStatus, 0);
    } while (waitResult < 0 && errno == EINTR);
    if (waitResult != childPid)
        return -1;
    if (WIFEXITED(exitStatus))
        return WEXITSTATUS(exitStatus);
    return -1;
}

/**
 * Create an empty marker file used by the native exploit to follow progress.
 *
 * Parameters:
 *     Mandatory:
 *         - markerPath (const char *): Marker under /dev.
 */
static void touchMarker(const char *markerPath) {
    int markerFd = open(markerPath, O_CREAT | O_WRONLY, 0666);
    if (markerFd >= 0)
        close(markerFd);
}

/**
 * Disable all installed KSU modules by touching a "disable" file in each.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int disableAllModules(void) {
    DIR *modulesDir = opendir(MODULES_DIR);
    if (!modulesDir) {
        if (errno == ENOENT) return 0;
        return -1;
    }

    struct dirent *eachEntry;
    while ((eachEntry = readdir(modulesDir))) {
        if (eachEntry->d_name[0] == '.')
            continue;
        char disablePath[256];
        snprintf(disablePath, sizeof(disablePath), MODULES_DIR "/%s/disable",
                 eachEntry->d_name);
        touchMarker(disablePath);
    }
    closedir(modulesDir);
    return 0;
}

/**
 * Entry point executed by the kernel module in init context. Starts the
 * DirtyFrag su broker, then optionally hands off to a staged KernelSU ksud.
 *
 * Returns:
 *     int: 0 when the su broker started or its failure was recorded, 1 when
 *     module cleanup was requested and failed.
 */
int main(void) {
    touchMarker("/dev/dfm1");

    char suManager[256];
    int softReboot;
    int disableModulesFlag;
    readPrefs(suManager, sizeof(suManager), &softReboot, &disableModulesFlag);

    touchMarker("/dev/dfm2");
    if (adoptZygoteEnv())
        touchMarker("/dev/dfmw0");

    touchMarker("/dev/dfm3");
    if (setPartitionsReadOnly())
        touchMarker("/dev/dfmw1");

    if (disableModulesFlag) {
        touchMarker("/dev/dfm4");
        if (disableAllModules()) {
            touchMarker("/dev/dfme1");
            return 1;
        }
    }

    touchMarker("/dev/dfm5");
    if (runWithContext(NULL, (char *[]){ROOTD_STAGE, NULL}) != 0) {
        touchMarker("/dev/dfroot-su-failed");
        touchMarker("/dev/dfme2");
        return 0;
    }
    touchMarker("/dev/dfroot-su-ready");
    touchMarker("/dev/dfm6");

    if (suManager[0] != '\0' && access(KSUD_STAGE, X_OK) == 0) {
        if (runWithContext(NULL, (char *[]){
                KSUD_STAGE, "late-load", "--package-name", suManager, NULL}) == 0 &&
            softReboot) {
            while (isLateLoadRunning()) sleep(1);
            runWithContext("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
        }
    }
    return 0;
}
