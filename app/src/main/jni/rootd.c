/*
 * Temporary, UID-gated su broker for DirtyFrag.
 *
 * Runs as uid 0 after the exploit bootstrap has disabled SELinux checks. It
 * exposes /system/bin/su through a private overlayfs mount and starts one root
 * shell per authorized local socket request.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "su_protocol.h"

#define SU_STAGE_PATH "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/su"
#define ALLOWLIST_PATH "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/files/root-allowlist.txt"
#define PACKAGES_LIST_PATH "/data/system/packages.list"
#define SYSTEM_BIN_PATH "/system/bin"
/* /data/adb may not exist before any root solution has run; this always does. */
#define RUNTIME_DIR_PATH "/data/local/tmp/dirtyfrag"
#define UPPER_DIR_PATH RUNTIME_DIR_PATH "/upper"
#define WORK_DIR_PATH RUNTIME_DIR_PATH "/work"
#define MERGED_DIR_PATH RUNTIME_DIR_PATH "/merged"
#define SU_IN_OVERLAY_PATH UPPER_DIR_PATH "/su"
#define LOG_PATH "/data/local/tmp/dirtyfrag-rootd.log"
#define SHELL_UID 2000
#define SHELL_PACKAGE "@shell"
#define PACKAGE_NAME_SIZE 256
#define PACKAGES_LINE_SIZE 2048

/**
 * Truncate the daemon log so it only describes the current boot's attempt.
 * Logging is best-effort and must never block startup.
 */
static void clearLog(void) {
    int logFd = open(LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (logFd >= 0) {
        fchmod(logFd, 0644);
        close(logFd);
    }
}

/**
 * Append one diagnostic line to the daemon log.
 *
 * Parameters:
 *     Mandatory:
 *         - message (const char *): Line to append.
 */
static void logLine(const char *message) {
    int logFd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (logFd < 0)
        return;

    dprintf(logFd, "%s\n", message);
    close(logFd);
}

/**
 * Append one failed operation and its current errno to the daemon log.
 *
 * Parameters:
 *     Mandatory:
 *         - operation (const char *): What was being attempted.
 */
static void logFailure(const char *operation) {
    int failureErrno = errno;
    char message[512];
    snprintf(message, sizeof(message), "%s: %s", operation,
             strerror(failureErrno));
    logLine(message);
}

/**
 * Create a private directory or normalize permissions on an existing one.
 *
 * Parameters:
 *     Mandatory:
 *         - path (const char *): Directory to create or chmod.
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int makePrivateDirectory(const char *path) {
    if (mkdir(path, 0700) != 0 && errno != EEXIST)
        return -1;
    return chmod(path, 0700);
}

/**
 * Copy permission bits and ownership from a source directory to a destination.
 * The overlay merged root takes its attributes from the upper directory, so
 * /system/bin would become unreachable for apps if its mode stayed 0700.
 *
 * Parameters:
 *     Mandatory:
 *         - sourcePath (const char *): Directory whose attributes are copied.
 *         - destinationPath (const char *): Directory to update.
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int mirrorDirectoryAttributes(const char *sourcePath,
                                     const char *destinationPath) {
    struct stat sourceStat;
    if (stat(sourcePath, &sourceStat) != 0)
        return -1;
    if (chown(destinationPath, sourceStat.st_uid, sourceStat.st_gid) != 0)
        return -1;
    return chmod(destinationPath, sourceStat.st_mode & 07777);
}

/**
 * Recursively delete a file or directory so stale overlay workdirs cannot break
 * a later boot's mount.
 *
 * Parameters:
 *     Mandatory:
 *         - path (const char *): File or directory to remove.
 * Returns:
 *     int: 0 when absent or removed, -1 on failure.
 */
static int removeTree(const char *path) {
    struct stat pathStat;
    if (lstat(path, &pathStat) != 0) {
        if (errno == ENOENT)
            return 0;
        return -1;
    }
    if (!S_ISDIR(pathStat.st_mode))
        return unlink(path);

    DIR *directory = opendir(path);
    if (!directory)
        return -1;

    int result = 0;
    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        char childPath[PATH_MAX];
        int pathLength = snprintf(childPath, sizeof(childPath), "%s/%s",
                                  path, entry->d_name);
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
    if (result == 0 && rmdir(path) != 0)
        return -1;
    return result;
}

/**
 * Copy the staged su client into the overlay's executable upper layer.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int copySuClient(void) {
    int sourceFd = open(SU_STAGE_PATH, O_RDONLY | O_CLOEXEC);
    if (sourceFd < 0)
        return -1;

    int destinationFd = open(SU_IN_OVERLAY_PATH,
                             O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (destinationFd < 0) {
        close(sourceFd);
        return -1;
    }

    char buffer[16384];
    int result = 0;
    for (;;) {
        ssize_t bytesRead = read(sourceFd, buffer, sizeof(buffer));
        if (bytesRead < 0 && errno == EINTR)
            continue;
        if (bytesRead < 0) {
            result = -1;
            break;
        }
        if (bytesRead == 0)
            break;
        if (writeAll(destinationFd, buffer, (size_t)bytesRead) != 0) {
            result = -1;
            break;
        }
    }

    if (result == 0 && (fchown(destinationFd, 0, 0) != 0 ||
                        fchmod(destinationFd, 0755) != 0))
        result = -1;
    close(destinationFd);
    close(sourceFd);
    return result;
}

/**
 * Build the private overlay containing /system/bin plus su and bind it over
 * /system/bin so every process in the shared mount tree sees the new su.
 *
 * Returns:
 *     int: 0 on success, -1 on failure (errno describes the failed step).
 */
static int setupSuOverlay(void) {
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
    int optionLength = snprintf(mountOptions, sizeof(mountOptions),
                                "lowerdir=" SYSTEM_BIN_PATH ",upperdir=%s,workdir=%s",
                                UPPER_DIR_PATH, WORK_DIR_PATH);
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
 * Verify that PackageManager still maps a package name to the expected UID.
 *
 * Parameters:
 *     Mandatory:
 *         - requestedUid (uid_t): Peer UID from SO_PEERCRED.
 *         - packageName (const char *): Package named in the allowlist.
 * Returns:
 *     int: 1 when the pair is current in packages.list, otherwise 0.
 */
static int isPackageRegistered(uid_t requestedUid, const char *packageName) {
    FILE *packagesFile = fopen(PACKAGES_LIST_PATH, "r");
    if (!packagesFile)
        return 0;

    char line[PACKAGES_LINE_SIZE];
    char registeredPackage[PACKAGE_NAME_SIZE];
    unsigned long registeredUid;
    int isRegistered = 0;
    while (fgets(line, sizeof(line), packagesFile) != NULL) {
        if (sscanf(line, "%255s %lu", registeredPackage, &registeredUid) != 2)
            continue;
        if (registeredUid == (unsigned long)requestedUid &&
            strcmp(registeredPackage, packageName) == 0) {
            isRegistered = 1;
            break;
        }
    }
    fclose(packagesFile);
    return isRegistered;
}

/**
 * Grant only listed packages whose current UID matches the socket peer.
 * Reads the allowlist per connection so UI changes apply without restart.
 *
 * Parameters:
 *     Mandatory:
 *         - requestedUid (uid_t): Peer UID from SO_PEERCRED.
 * Returns:
 *     int: 1 when allowed, otherwise 0.
 */
static int isUidAllowed(uid_t requestedUid) {
    FILE *allowlistFile = fopen(ALLOWLIST_PATH, "r");
    if (!allowlistFile) {
        logFailure("open root allowlist");
        return 0;
    }

    char line[PACKAGE_NAME_SIZE + 64];
    char allowedPackage[PACKAGE_NAME_SIZE];
    unsigned long allowedUid;
    int isAllowed = 0;
    while (fgets(line, sizeof(line), allowlistFile) != NULL) {
        if (sscanf(line, "%lu %255s", &allowedUid, allowedPackage) != 2)
            continue;
        if (allowedUid != (unsigned long)requestedUid)
            continue;
        if (requestedUid == SHELL_UID && strcmp(allowedPackage, SHELL_PACKAGE) == 0) {
            isAllowed = 1;
            break;
        }
        if (isPackageRegistered(requestedUid, allowedPackage)) {
            isAllowed = 1;
            break;
        }
    }
    fclose(allowlistFile);
    return isAllowed;
}

/**
 * Send one length-prefixed output chunk to the client.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected su client socket.
 *         - data (const void *): Output bytes, or NULL for a terminal frame.
 *         - byteCount (size_t): Number of bytes; 0 marks the terminal frame.
 * Returns:
 *     int: 0 on success, -1 when the socket fails.
 */
static int sendFrame(int clientFd, const void *data, size_t byteCount) {
    uint32_t frameLength = (uint32_t)byteCount;
    if (writeAll(clientFd, &frameLength, sizeof(frameLength)) != 0)
        return -1;
    if (byteCount > 0 && writeAll(clientFd, data, byteCount) != 0)
        return -1;
    return 0;
}

/**
 * Send the terminal frame carrying the shell exit status.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected su client socket.
 *         - exitStatus (int): Normalized exit code (128 + signal when killed).
 * Returns:
 *     int: 0 on success, -1 when the socket fails.
 */
static int sendExitStatus(int clientFd, int exitStatus) {
    if (sendFrame(clientFd, NULL, 0) != 0)
        return -1;
    int32_t statusValue = (int32_t)exitStatus;
    return writeAll(clientFd, &statusValue, sizeof(statusValue));
}

/**
 * Convert a waitpid status into a shell-style exit code.
 *
 * Parameters:
 *     Mandatory:
 *         - waitStatus (int): Status returned by waitpid().
 * Returns:
 *     int: Exit code, 128 + signal when terminated, or 1 otherwise.
 */
static int normalizeExitStatus(int waitStatus) {
    if (WIFEXITED(waitStatus))
        return WEXITSTATUS(waitStatus);
    if (WIFSIGNALED(waitStatus))
        return 128 + WTERMSIG(waitStatus);
    return 1;
}

/* Write end of the worker's self-pipe, signaled when the shell child exits. */
static int shellExitNotifyFd = -1;

/**
 * Signal handler that wakes the worker's poll loop when the shell exits.
 *
 * Parameters:
 *     Mandatory:
 *         - signalNumber (int): Received signal number (SIGCHLD).
 */
static void handleChildExitSignal(int signalNumber) {
    (void)signalNumber;
    int savedErrno = errno;
    char marker = 1;
    if (shellExitNotifyFd >= 0) {
        ssize_t ignored = write(shellExitNotifyFd, &marker, sizeof(marker));
        (void)ignored;
    }
    errno = savedErrno;
}

/**
 * Read all currently buffered shell output without blocking and frame it.
 * Draining after shell exit keeps su from hanging when a background child
 * inherits the output pipe.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected su client socket.
 *         - outputFd (int): Nonblocking read end of the shell output pipe.
 *         - isOutputClosed (int *): Set to 1 once EOF is reached.
 * Returns:
 *     int: 0 on success, -1 on read or socket failure.
 */
static int drainShellOutput(int clientFd, int outputFd, int *isOutputClosed) {
    char buffer[SU_MAX_FRAME_SIZE];
    for (;;) {
        ssize_t bytesRead = read(outputFd, buffer, sizeof(buffer));
        if (bytesRead < 0 && errno == EINTR)
            continue;
        if (bytesRead < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;
        if (bytesRead < 0)
            return -1;
        if (bytesRead == 0) {
            *isOutputClosed = 1;
            return 0;
        }
        if (sendFrame(clientFd, buffer, (size_t)bytesRead) != 0)
            return -1;
    }
}

/**
 * Wait for the shell child, retrying interrupted waits.
 *
 * Parameters:
 *     Mandatory:
 *         - shellPid (pid_t): Root shell process to reap.
 * Returns:
 *     int: waitpid status, or 1 when waiting failed.
 */
static int waitForShell(pid_t shellPid) {
    int waitStatus = 0;
    for (;;) {
        pid_t waitResult = waitpid(shellPid, &waitStatus, 0);
        if (waitResult == shellPid)
            return waitStatus;
        if (waitResult < 0 && errno == EINTR)
            continue;
        return 1;
    }
}

/**
 * Fork the authorized root shell, frame its output, then report its exit code.
 * Shell stdin is the client socket in interactive mode; command mode relies on
 * the client half-closing the socket after sending the request.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated client socket.
 *         - request (const struct SuRequest *): Validated request flags.
 *         - command (const char *): Command for non-interactive mode.
 */
static void runShell(int clientFd, const struct SuRequest *request,
                     const char *command) {
    int outputPipe[2];
    int exitPipe[2];
    if (pipe2(outputPipe, O_CLOEXEC) != 0) {
        logFailure("create shell output pipe");
        sendExitStatus(clientFd, 1);
        return;
    }
    if (pipe2(exitPipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        logFailure("create shell exit pipe");
        close(outputPipe[0]);
        close(outputPipe[1]);
        sendExitStatus(clientFd, 1);
        return;
    }
    int outputFlags = fcntl(outputPipe[0], F_GETFL);
    if (outputFlags < 0 ||
        fcntl(outputPipe[0], F_SETFL, outputFlags | O_NONBLOCK) < 0) {
        logFailure("configure shell output pipe");
        close(outputPipe[0]);
        close(outputPipe[1]);
        close(exitPipe[0]);
        close(exitPipe[1]);
        sendExitStatus(clientFd, 1);
        return;
    }
    shellExitNotifyFd = exitPipe[1];
    if (signal(SIGCHLD, handleChildExitSignal) == SIG_ERR) {
        logFailure("install SIGCHLD handler");
        shellExitNotifyFd = -1;
        close(outputPipe[0]);
        close(outputPipe[1]);
        close(exitPipe[0]);
        close(exitPipe[1]);
        sendExitStatus(clientFd, 1);
        return;
    }

    pid_t shellPid = fork();
    if (shellPid < 0) {
        logFailure("fork root shell");
        signal(SIGCHLD, SIG_DFL);
        shellExitNotifyFd = -1;
        close(outputPipe[0]);
        close(outputPipe[1]);
        close(exitPipe[0]);
        close(exitPipe[1]);
        sendExitStatus(clientFd, 1);
        return;
    }

    if (shellPid == 0) {
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        close(outputPipe[0]);
        close(exitPipe[0]);
        close(exitPipe[1]);
        if (dup2(clientFd, STDIN_FILENO) < 0 ||
            dup2(outputPipe[1], STDOUT_FILENO) < 0 ||
            dup2(outputPipe[1], STDERR_FILENO) < 0)
            _exit(126);
        if (clientFd > STDERR_FILENO)
            close(clientFd);
        if (outputPipe[1] > STDERR_FILENO)
            close(outputPipe[1]);

        setenv("HOME", "/root", 1);
        setenv("USER", "root", 1);
        setenv("LOGNAME", "root", 1);
        setenv("PATH", "/system/bin:/system/xbin:/vendor/bin", 1);
        if ((request->flags & SU_FLAG_INTERACTIVE) != 0)
            execl("/system/bin/sh", "sh", (char *)NULL);
        else
            execl("/system/bin/sh", "sh", "-c", command, (char *)NULL);
        dprintf(STDERR_FILENO, "su: cannot start shell: %s\n", strerror(errno));
        _exit(127);
    }

    close(outputPipe[1]);
    int isOutputClosed = 0;
    int isOutputFailed = 0;
    int isChildExited = 0;
    while (!isChildExited) {
        struct pollfd pollDescriptors[2];
        nfds_t descriptorCount = 0;
        int outputIndex = -1;
        int exitIndex = -1;
        if (!isOutputClosed) {
            outputIndex = (int)descriptorCount;
            pollDescriptors[descriptorCount].fd = outputPipe[0];
            pollDescriptors[descriptorCount].events = POLLIN;
            pollDescriptors[descriptorCount].revents = 0;
            descriptorCount++;
        }
        exitIndex = (int)descriptorCount;
        pollDescriptors[descriptorCount].fd = exitPipe[0];
        pollDescriptors[descriptorCount].events = POLLIN;
        pollDescriptors[descriptorCount].revents = 0;
        descriptorCount++;

        int pollResult = poll(pollDescriptors, descriptorCount, -1);
        if (pollResult < 0 && errno == EINTR)
            continue;
        if (pollResult < 0) {
            logFailure("poll shell pipes");
            isOutputFailed = 1;
            break;
        }
        if (outputIndex >= 0 &&
            (pollDescriptors[outputIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (drainShellOutput(clientFd, outputPipe[0], &isOutputClosed) != 0) {
                isOutputFailed = 1;
                break;
            }
        }
        if ((pollDescriptors[exitIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            char markerBuffer[16];
            while (read(exitPipe[0], markerBuffer, sizeof(markerBuffer)) > 0) {
            }
            isChildExited = 1;
        }
    }
    if (!isOutputFailed && !isOutputClosed &&
        drainShellOutput(clientFd, outputPipe[0], &isOutputClosed) != 0)
        isOutputFailed = 1;
    if (isOutputFailed)
        kill(shellPid, SIGKILL);

    int waitStatus = waitForShell(shellPid);
    if (!isOutputFailed)
        sendExitStatus(clientFd, normalizeExitStatus(waitStatus));

    close(outputPipe[0]);
    close(exitPipe[0]);
    close(exitPipe[1]);
    shellExitNotifyFd = -1;
    signal(SIGCHLD, SIG_DFL);
}

/**
 * Authenticate a connection, validate its request, then start its shell.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Accepted client socket.
 */
static void handleClient(int clientFd) {
    struct ucred peerCredentials;
    socklen_t credentialSize = sizeof(peerCredentials);
    if (getsockopt(clientFd, SOL_SOCKET, SO_PEERCRED, &peerCredentials,
                   &credentialSize) != 0) {
        logFailure("read peer credentials");
        close(clientFd);
        return;
    }

    uint8_t authResponse = SU_AUTH_ALLOWED;
    if (!isUidAllowed(peerCredentials.uid))
        authResponse = SU_AUTH_DENIED;
    if (writeAll(clientFd, &authResponse, sizeof(authResponse)) != 0 ||
        authResponse == SU_AUTH_DENIED) {
        close(clientFd);
        return;
    }

    struct SuRequest request;
    if (readAll(clientFd, &request, sizeof(request)) != 0)
        goto rejectRequest;
    if (request.magic != SU_REQUEST_MAGIC ||
        request.commandLength > SU_MAX_COMMAND_SIZE ||
        (request.flags & ~SU_FLAG_INTERACTIVE) != 0)
        goto rejectRequest;
    if ((request.flags & SU_FLAG_INTERACTIVE) != 0 && request.commandLength != 0)
        goto rejectRequest;

    char command[SU_MAX_COMMAND_SIZE + 1];
    command[0] = '\0';
    if (request.commandLength > 0 &&
        readAll(clientFd, command, request.commandLength) != 0)
        goto rejectRequest;
    command[request.commandLength] = '\0';
    if (memchr(command, '\0', request.commandLength) != NULL)
        goto rejectRequest;

    runShell(clientFd, &request, command);
    close(clientFd);
    return;

rejectRequest:
    sendExitStatus(clientFd, 1);
    close(clientFd);
}

/**
 * Bind the local abstract socket used by su clients.
 *
 * Returns:
 *     int: Listening socket, or -1 on failure.
 */
static int createServerSocket(void) {
    int serverFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (serverFd < 0)
        return -1;

    struct sockaddr_un socketAddress;
    socklen_t addressLength = createSuSocketAddress(&socketAddress);
    if (bind(serverFd, (struct sockaddr *)&socketAddress, addressLength) != 0 ||
        listen(serverFd, 16) != 0) {
        close(serverFd);
        return -1;
    }
    return serverFd;
}

/**
 * Fork one short-lived worker per client so shells do not block accepts.
 *
 * Parameters:
 *     Mandatory:
 *         - serverFd (int): Listening broker socket.
 * Returns:
 *     int: 0 never returned; -1 on a fatal accept error.
 */
static int serveRequests(int serverFd) {
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int clientFd = accept4(serverFd, NULL, NULL, SOCK_CLOEXEC);
        if (clientFd < 0) {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            return -1;
        }

        pid_t workerPid = fork();
        if (workerPid < 0) {
            close(clientFd);
            continue;
        }
        if (workerPid == 0) {
            close(serverFd);
            signal(SIGCHLD, SIG_DFL);
            handleClient(clientFd);
            _exit(0);
        }
        close(clientFd);
    }
}

/**
 * Install the overlay, report readiness through the status pipe, then serve.
 *
 * Returns:
 *     int: 0 when the daemon started, 1 when startup failed.
 */
static int startDaemon(void) {
    int statusPipe[2];
    if (pipe2(statusPipe, O_CLOEXEC) != 0)
        return 1;

    pid_t daemonPid = fork();
    if (daemonPid < 0) {
        close(statusPipe[0]);
        close(statusPipe[1]);
        return 1;
    }

    if (daemonPid > 0) {
        close(statusPipe[1]);
        int startupStatus = 1;
        if (readAll(statusPipe[0], &startupStatus, sizeof(startupStatus)) != 0)
            startupStatus = 1;
        close(statusPipe[0]);
        return startupStatus;
    }

    close(statusPipe[0]);
    setsid();
    prctl(PR_SET_NAME, "dirtyfragd", 0, 0, 0);
    signal(SIGPIPE, SIG_IGN);

    int nullFd = open("/dev/null", O_RDWR);
    if (nullFd >= 0) {
        dup2(nullFd, STDIN_FILENO);
        dup2(nullFd, STDOUT_FILENO);
        dup2(nullFd, STDERR_FILENO);
        if (nullFd > STDERR_FILENO)
            close(nullFd);
    }

    clearLog();
    logLine("starting su broker");
    int startupStatus = 1;
    if (setupSuOverlay() == 0) {
        int serverFd = createServerSocket();
        if (serverFd < 0) {
            logFailure("bind su broker socket");
        } else {
            startupStatus = 0;
            logLine("su broker ready; unknown UIDs are denied");
            writeAll(statusPipe[1], &startupStatus, sizeof(startupStatus));
            close(statusPipe[1]);
            if (serveRequests(serverFd) != 0)
                logFailure("accept su connection");
            close(serverFd);
            _exit(1);
        }
    }
    writeAll(statusPipe[1], &startupStatus, sizeof(startupStatus));
    close(statusPipe[1]);
    _exit(1);
}

/**
 * Refuse to start the broker unless the exploit bootstrap supplied root.
 *
 * Returns:
 *     int: 0 only if the daemon later exits cleanly; startup status otherwise.
 */
int main(void) {
    if (getuid() != 0) {
        dprintf(STDERR_FILENO, "rootd must be started by the root bootstrap\n");
        return 1;
    }
    return startDaemon();
}
