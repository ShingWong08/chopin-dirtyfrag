/*
 * Temporary, UID-gated su broker for DirtyFrag.
 *
 * Runs as uid 0 after bootstrap disables SELinux checks. Exposes /system/bin/su
 * through a private overlayfs mount and starts one root shell per authorized
 * abstract Unix socket request.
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

/* Staged binary, allowlist, and Android package registry paths. */
#define SU_STAGE_PATH "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/su"
#define ALLOWLIST_PATH "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin/files/root-allowlist.txt"
#define PACKAGES_LIST_PATH "/data/system/packages.list"
#define SYSTEM_BIN_PATH "/system/bin"

/* /data/local/tmp always exists before any root solution creates /data/adb. */
#define RUNTIME_DIR_PATH "/data/local/tmp/dirtyfrag"
#define UPPER_DIR_PATH RUNTIME_DIR_PATH "/upper"
#define WORK_DIR_PATH RUNTIME_DIR_PATH "/work"
#define MERGED_DIR_PATH RUNTIME_DIR_PATH "/merged"
#define SU_IN_OVERLAY_PATH UPPER_DIR_PATH "/su"
#define LOG_PATH "/data/local/tmp/dirtyfrag-rootd.log"

/* ADB shell identity matching RootGrants.kt. */
#define SHELL_UID 2000
#define SHELL_PACKAGE "@shell"

/* Fixed sizing constants for file parsing, socket backlog, and I/O buffers. */
#define PACKAGE_NAME_SIZE 256
#define PACKAGES_LINE_SIZE 2048
#define ALLOWLIST_LINE_SIZE 320
#define LOG_MESSAGE_SIZE 512
#define COPY_BUFFER_BYTES 16384
#define LISTEN_BACKLOG 16
#define EXIT_MARKER_BYTES 16
#define SIGNAL_EXIT_OFFSET 128

/* File permission modes used for runtime directories, logs, and su binary. */
#define LOG_FILE_MODE 0644
#define PRIVATE_DIR_MODE 0700
#define EXECUTABLE_MODE 0755

/* Write end of the worker's self-pipe signaled when the shell child exits. */
static int shellExitNotifyFd = -1;

static int startDaemon(void);
static int setupSuOverlay(void);
static int createServerSocket(void);
static int serveRequests(
    int serverFd
);
static void handleClient(
    int clientFd
);
static void runShell(
    int clientFd,
    const struct SuRequest *request,
    const char *command
);
static int drainShellOutput(
    int clientFd,
    int outputFd,
    uint8_t frameType,
    int *isOutputClosed
);
static void flushPendingInput(
    int *stdinWriteFd,
    const char *inputBuffer,
    size_t *inputOffset,
    size_t *inputLength,
    int *isStdinClosed
);
static int setNonBlocking(
    int fileDescriptor
);
static int waitForShell(
    pid_t shellPid
);
static void handleChildExitSignal(
    int signalNumber
);
static int isUidAllowed(
    uid_t requestedUid
);
static int isPackageRegistered(
    uid_t requestedUid,
    const char *packageName
);
static int sendFrame(
    int clientFd,
    uint8_t frameType,
    const void *payload,
    size_t byteCount
);
static int sendExitStatus(
    int clientFd,
    int exitStatus
);
static int normalizeExitStatus(
    int waitStatus
);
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
static void clearLog(void);
static void logLine(
    const char *message
);
static void logFailure(
    const char *operation
);

/**
 * Refuse to run unless invoked with uid 0 by the bootstrap binary.
 *
 * Returns:
 *     int: Startup status code (0 on success, 1 on failure).
 */
int main(void) {
    if (getuid() != 0) {
        dprintf(STDERR_FILENO, "rootd must be started by the root bootstrap\n");
        return 1;
    }

    return startDaemon();
}

/**
 * Fork the background broker, report readiness through a pipe, and accept clients.
 *
 * Returns:
 *     int: 0 when the broker is ready, 1 when startup failed.
 */
static int startDaemon(void) {
    int statusPipe[2];
    if (pipe2(statusPipe, O_CLOEXEC) != 0) {
        return 1;
    }

    pid_t daemonPid = fork();
    if (daemonPid < 0) {
        close(statusPipe[0]);
        close(statusPipe[1]);
        return 1;
    }

    if (daemonPid > 0) {
        close(statusPipe[1]);
        int startupStatus = 1;
        if (readAll(statusPipe[0], &startupStatus, sizeof(startupStatus)) != 0) {
            startupStatus = 1;
        }
        close(statusPipe[0]);
        return startupStatus;
    }

    close(statusPipe[0]);
    setsid();
    prctl(PR_SET_NAME, "dirtyfragd", 0, 0, 0);
    signal(SIGPIPE, SIG_IGN);

    int nullFd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (nullFd >= 0) {
        dup2(nullFd, STDIN_FILENO);
        dup2(nullFd, STDOUT_FILENO);
        dup2(nullFd, STDERR_FILENO);
        if (nullFd > STDERR_FILENO) {
            close(nullFd);
        }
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
            if (serveRequests(serverFd) != 0) {
                logFailure("accept su connection");
            }
            close(serverFd);
            _exit(1);
        }
    }
    writeAll(statusPipe[1], &startupStatus, sizeof(startupStatus));
    close(statusPipe[1]);
    _exit(1);
}

/**
 * Build the private overlay containing /system/bin plus su and bind it over /system/bin.
 *
 * Returns:
 *     int: 0 on success, -1 on failure.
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
 * Bind and listen on the abstract Unix domain socket for su clients.
 *
 * Returns:
 *     int: Listening socket descriptor, or -1 on failure.
 */
static int createServerSocket(void) {
    int serverFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (serverFd < 0) {
        return -1;
    }

    struct sockaddr_un socketAddress;
    socklen_t addressLength = createSuSocketAddress(&socketAddress);
    if (bind(serverFd, (struct sockaddr *)&socketAddress, addressLength) != 0 ||
        listen(serverFd, LISTEN_BACKLOG) != 0) {
        close(serverFd);
        return -1;
    }

    return serverFd;
}

/**
 * Accept connections forever and fork one short-lived worker per client.
 *
 * Parameters:
 *     Mandatory:
 *         - serverFd (int): Listening broker socket.
 * Returns:
 *     int: -1 only on a fatal accept error.
 */
static int serveRequests(
    int serverFd
) {
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int clientFd = accept4(serverFd, NULL, NULL, SOCK_CLOEXEC);
        if (clientFd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) {
                continue;
            }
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
 * Authenticate the peer via SO_PEERCRED, validate the request, and run the shell.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected client socket descriptor.
 */
static void handleClient(
    int clientFd
) {
    struct ucred peerCredentials;
    socklen_t credentialSize = sizeof(peerCredentials);
    if (getsockopt(clientFd, SOL_SOCKET, SO_PEERCRED,
                   &peerCredentials, &credentialSize) != 0) {
        logFailure("read peer credentials");
        close(clientFd);
        return;
    }

    uint8_t authResponse = SU_AUTH_ALLOWED;
    if (!isUidAllowed(peerCredentials.uid)) {
        authResponse = SU_AUTH_DENIED;
    }
    if (writeAll(clientFd, &authResponse, sizeof(authResponse)) != 0 ||
        authResponse == SU_AUTH_DENIED) {
        close(clientFd);
        return;
    }

    struct SuRequest request;
    if (readAll(clientFd, &request, sizeof(request)) != 0) {
        goto rejectRequest;
    }
    if (request.magic != SU_REQUEST_MAGIC ||
        request.commandLength > SU_MAX_COMMAND_SIZE ||
        (request.flags & ~SU_FLAG_INTERACTIVE) != 0) {
        goto rejectRequest;
    }
    if ((request.flags & SU_FLAG_INTERACTIVE) != 0 && request.commandLength != 0) {
        goto rejectRequest;
    }

    char command[SU_MAX_COMMAND_SIZE + 1];
    command[0] = '\0';
    if (request.commandLength > 0 &&
        readAll(clientFd, command, request.commandLength) != 0) {
        goto rejectRequest;
    }
    command[request.commandLength] = '\0';
    if (memchr(command, '\0', request.commandLength) != NULL) {
        goto rejectRequest;
    }

    runShell(clientFd, &request, command);
    close(clientFd);
    return;

rejectRequest:
    sendExitStatus(clientFd, 1);
    close(clientFd);
}

/**
 * Fork the root shell with separate stdin, stdout, and stderr pipes, then relay
 * typed output frames until the child exits and send the exit code.
 * Uses a SIGCHLD self-pipe so background children holding pipes cannot hang su.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated client socket.
 *         - request (const struct SuRequest *): Validated request header.
 *         - command (const char *): Command string for non-interactive mode.
 */
static void runShell(
    int clientFd,
    const struct SuRequest *request,
    const char *command
) {
    int stdinPipe[2] = { -1, -1 };
    int stdoutPipe[2] = { -1, -1 };
    int stderrPipe[2] = { -1, -1 };
    int exitPipe[2] = { -1, -1 };
    int isSignalInstalled = 0;

    if (pipe2(stdinPipe, O_CLOEXEC) != 0) {
        logFailure("create shell stdin pipe");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (pipe2(stdoutPipe, O_CLOEXEC) != 0) {
        logFailure("create shell stdout pipe");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (pipe2(stderrPipe, O_CLOEXEC) != 0) {
        logFailure("create shell stderr pipe");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (pipe2(exitPipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        logFailure("create shell exit pipe");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }

    if (setNonBlocking(stdinPipe[1]) != 0 ||
        setNonBlocking(stdoutPipe[0]) != 0 ||
        setNonBlocking(stderrPipe[0]) != 0) {
        logFailure("configure shell pipes");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }

    shellExitNotifyFd = exitPipe[1];
    if (signal(SIGCHLD, handleChildExitSignal) == SIG_ERR) {
        logFailure("install SIGCHLD handler");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }
    isSignalInstalled = 1;

    pid_t shellPid = fork();
    if (shellPid < 0) {
        logFailure("fork root shell");
        sendExitStatus(clientFd, 1);
        goto cleanup;
    }

    if (shellPid == 0) {
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        close(stdinPipe[1]);
        close(stdoutPipe[0]);
        close(stderrPipe[0]);
        close(exitPipe[0]);
        close(exitPipe[1]);
        close(clientFd);
        if (dup2(stdinPipe[0], STDIN_FILENO) < 0 ||
            dup2(stdoutPipe[1], STDOUT_FILENO) < 0 ||
            dup2(stderrPipe[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        if (stdinPipe[0] > STDERR_FILENO) {
            close(stdinPipe[0]);
        }
        if (stdoutPipe[1] > STDERR_FILENO) {
            close(stdoutPipe[1]);
        }
        if (stderrPipe[1] > STDERR_FILENO) {
            close(stderrPipe[1]);
        }

        setenv("HOME", "/root", 1);
        setenv("USER", "root", 1);
        setenv("LOGNAME", "root", 1);
        setenv(
            "PATH",
            "/system/bin:/system/xbin:/vendor/bin:/product/bin:/system_ext/bin:"
            "/apex/com.android.runtime/bin:/apex/com.android.art/bin",
            1
        );
        if ((request->flags & SU_FLAG_INTERACTIVE) != 0) {
            execl("/system/bin/sh", "sh", (char *)NULL);
        } else {
            execl("/system/bin/sh", "sh", "-c", command, (char *)NULL);
        }
        dprintf(STDERR_FILENO, "su: cannot start shell: %s\n", strerror(errno));
        _exit(127);
    }

    close(stdinPipe[0]);
    stdinPipe[0] = -1;
    close(stdoutPipe[1]);
    stdoutPipe[1] = -1;
    close(stderrPipe[1]);
    stderrPipe[1] = -1;

    char stdinBuffer[SU_MAX_FRAME_SIZE];
    size_t stdinOffset = 0;
    size_t stdinLength = 0;
    int isStdinClosed = 0;
    int isStdoutClosed = 0;
    int isStderrClosed = 0;
    int isOutputFailed = 0;
    int isChildExited = 0;

    while (!isChildExited) {
        struct pollfd pollDescriptors[5];
        nfds_t descriptorCount = 0;
        int stdoutIndex = -1;
        int stderrIndex = -1;
        int clientReadIndex = -1;
        int stdinWriteIndex = -1;

        if (!isStdoutClosed) {
            stdoutIndex = (int)descriptorCount;
            pollDescriptors[descriptorCount].fd = stdoutPipe[0];
            pollDescriptors[descriptorCount].events = POLLIN;
            pollDescriptors[descriptorCount].revents = 0;
            descriptorCount++;
        }
        if (!isStderrClosed) {
            stderrIndex = (int)descriptorCount;
            pollDescriptors[descriptorCount].fd = stderrPipe[0];
            pollDescriptors[descriptorCount].events = POLLIN;
            pollDescriptors[descriptorCount].revents = 0;
            descriptorCount++;
        }
        if (!isStdinClosed && stdinLength == 0) {
            clientReadIndex = (int)descriptorCount;
            pollDescriptors[descriptorCount].fd = clientFd;
            pollDescriptors[descriptorCount].events = POLLIN;
            pollDescriptors[descriptorCount].revents = 0;
            descriptorCount++;
        }
        if (!isStdinClosed && stdinLength > 0) {
            stdinWriteIndex = (int)descriptorCount;
            pollDescriptors[descriptorCount].fd = stdinPipe[1];
            pollDescriptors[descriptorCount].events = POLLOUT;
            pollDescriptors[descriptorCount].revents = 0;
            descriptorCount++;
        }
        int exitIndex = (int)descriptorCount;
        pollDescriptors[descriptorCount].fd = exitPipe[0];
        pollDescriptors[descriptorCount].events = POLLIN;
        pollDescriptors[descriptorCount].revents = 0;
        descriptorCount++;

        int pollResult = poll(pollDescriptors, descriptorCount, -1);
        if (pollResult < 0 && errno == EINTR) {
            continue;
        }
        if (pollResult < 0) {
            logFailure("poll shell pipes");
            isOutputFailed = 1;
            break;
        }

        if (stdoutIndex >= 0 &&
            (pollDescriptors[stdoutIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (drainShellOutput(
                    clientFd,
                    stdoutPipe[0],
                    SU_FRAME_STDOUT,
                    &isStdoutClosed
                ) != 0) {
                isOutputFailed = 1;
                break;
            }
        }
        if (stderrIndex >= 0 &&
            (pollDescriptors[stderrIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (drainShellOutput(
                    clientFd,
                    stderrPipe[0],
                    SU_FRAME_STDERR,
                    &isStderrClosed
                ) != 0) {
                isOutputFailed = 1;
                break;
            }
        }
        if (clientReadIndex >= 0 &&
            (pollDescriptors[clientReadIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            ssize_t bytesRead = read(clientFd, stdinBuffer, sizeof(stdinBuffer));
            if (bytesRead > 0) {
                stdinOffset = 0;
                stdinLength = (size_t)bytesRead;
                flushPendingInput(
                    &stdinPipe[1],
                    stdinBuffer,
                    &stdinOffset,
                    &stdinLength,
                    &isStdinClosed
                );
            } else if (!(bytesRead < 0 && errno == EINTR)) {
                /* Client half-closed stdin (SHUT_WR) or disconnected its write side. */
                close(stdinPipe[1]);
                stdinPipe[1] = -1;
                isStdinClosed = 1;
            }
        }
        if (stdinWriteIndex >= 0 &&
            (pollDescriptors[stdinWriteIndex].revents & (POLLOUT | POLLHUP | POLLERR)) != 0) {
            flushPendingInput(
                &stdinPipe[1],
                stdinBuffer,
                &stdinOffset,
                &stdinLength,
                &isStdinClosed
            );
        }
        if ((pollDescriptors[exitIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            char markerBuffer[EXIT_MARKER_BYTES];
            while (read(exitPipe[0], markerBuffer, sizeof(markerBuffer)) > 0) {
            }
            isChildExited = 1;
        }
    }

    if (!isOutputFailed && !isStdoutClosed &&
        drainShellOutput(clientFd, stdoutPipe[0], SU_FRAME_STDOUT, &isStdoutClosed) != 0) {
        isOutputFailed = 1;
    }
    if (!isOutputFailed && !isStderrClosed &&
        drainShellOutput(clientFd, stderrPipe[0], SU_FRAME_STDERR, &isStderrClosed) != 0) {
        isOutputFailed = 1;
    }
    if (isOutputFailed) {
        kill(shellPid, SIGKILL);
    }

    int waitStatus = waitForShell(shellPid);
    if (!isOutputFailed) {
        sendExitStatus(clientFd, normalizeExitStatus(waitStatus));
    }

cleanup:
    if (stdinPipe[0] >= 0) {
        close(stdinPipe[0]);
    }
    if (stdinPipe[1] >= 0) {
        close(stdinPipe[1]);
    }
    if (stdoutPipe[0] >= 0) {
        close(stdoutPipe[0]);
    }
    if (stdoutPipe[1] >= 0) {
        close(stdoutPipe[1]);
    }
    if (stderrPipe[0] >= 0) {
        close(stderrPipe[0]);
    }
    if (stderrPipe[1] >= 0) {
        close(stderrPipe[1]);
    }
    if (exitPipe[0] >= 0) {
        close(exitPipe[0]);
    }
    if (exitPipe[1] >= 0) {
        close(exitPipe[1]);
    }
    shellExitNotifyFd = -1;
    if (isSignalInstalled) {
        signal(SIGCHLD, SIG_DFL);
    }
}

/**
 * Drain all currently available bytes from a nonblocking output pipe and send
 * them as typed frames to the client socket.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected client socket.
 *         - outputFd (int): Nonblocking read end of stdout or stderr pipe.
 *         - frameType (uint8_t): SU_FRAME_STDOUT or SU_FRAME_STDERR.
 *         - isOutputClosed (int *): Set to 1 on EOF.
 * Returns:
 *     int: 0 on success, -1 on read or socket failure.
 */
static int drainShellOutput(
    int clientFd,
    int outputFd,
    uint8_t frameType,
    int *isOutputClosed
) {
    char frameBuffer[SU_MAX_FRAME_SIZE];
    for (;;) {
        ssize_t bytesRead = read(outputFd, frameBuffer, sizeof(frameBuffer));
        if (bytesRead < 0 && errno == EINTR) {
            continue;
        }
        if (bytesRead < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0;
        }
        if (bytesRead < 0) {
            return -1;
        }
        if (bytesRead == 0) {
            *isOutputClosed = 1;
            return 0;
        }
        if (sendFrame(clientFd, frameType, frameBuffer, (size_t)bytesRead) != 0) {
            return -1;
        }
    }
}

/**
 * Write buffered client stdin bytes to the nonblocking shell stdin pipe.
 * Closes the stdin pipe on fatal write error (e.g. EPIPE) without aborting
 * stdout or stderr draining.
 *
 * Parameters:
 *     Mandatory:
 *         - stdinWriteFd (int *): Pointer to the write end of the stdin pipe.
 *         - inputBuffer (const char *): Buffered bytes read from clientFd.
 *         - inputOffset (size_t *): Current write offset in inputBuffer.
 *         - inputLength (size_t *): Total valid bytes in inputBuffer.
 *         - isStdinClosed (int *): Set to 1 when the stdin pipe is closed.
 */
static void flushPendingInput(
    int *stdinWriteFd,
    const char *inputBuffer,
    size_t *inputOffset,
    size_t *inputLength,
    int *isStdinClosed
) {
    while (*inputOffset < *inputLength) {
        ssize_t bytesWritten = write(
            *stdinWriteFd,
            inputBuffer + *inputOffset,
            *inputLength - *inputOffset
        );
        if (bytesWritten < 0 && errno == EINTR) {
            continue;
        }
        if (bytesWritten < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        }
        if (bytesWritten <= 0) {
            close(*stdinWriteFd);
            *stdinWriteFd = -1;
            *isStdinClosed = 1;
            *inputOffset = 0;
            *inputLength = 0;
            return;
        }
        *inputOffset += (size_t)bytesWritten;
    }

    *inputOffset = 0;
    *inputLength = 0;
}

/**
 * Add O_NONBLOCK to a file descriptor while preserving existing flags.
 *
 * Parameters:
 *     Mandatory:
 *         - fileDescriptor (int): Descriptor to update.
 * Returns:
 *     int: 0 on success, -1 on fcntl failure.
 */
static int setNonBlocking(
    int fileDescriptor
) {
    int currentFlags = fcntl(fileDescriptor, F_GETFL);
    if (currentFlags < 0) {
        return -1;
    }

    return fcntl(fileDescriptor, F_SETFL, currentFlags | O_NONBLOCK);
}

/**
 * Wait for the forked shell process to exit, retrying interrupted waits.
 *
 * Parameters:
 *     Mandatory:
 *         - shellPid (pid_t): Shell child process ID.
 * Returns:
 *     int: Raw waitpid status, or 1 if waitpid fails.
 */
static int waitForShell(
    pid_t shellPid
) {
    int waitStatus = 0;
    for (;;) {
        pid_t waitResult = waitpid(shellPid, &waitStatus, 0);
        if (waitResult == shellPid) {
            return waitStatus;
        }
        if (waitResult < 0 && errno == EINTR) {
            continue;
        }
        return 1;
    }
}

/**
 * SIGCHLD handler waking the poll loop via the self-pipe.
 *
 * Parameters:
 *     Mandatory:
 *         - signalNumber (int): Received signal number.
 */
static void handleChildExitSignal(
    int signalNumber
) {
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
 * Verify whether a peer UID is allowed by the current allowlist file.
 * Re-reads the file per connection so UI grant changes take effect immediately.
 *
 * Parameters:
 *     Mandatory:
 *         - requestedUid (uid_t): Peer UID from SO_PEERCRED.
 * Returns:
 *     int: 1 if allowed, 0 otherwise.
 */
static int isUidAllowed(
    uid_t requestedUid
) {
    FILE *allowlistFile = fopen(ALLOWLIST_PATH, "r");
    if (allowlistFile == NULL) {
        logFailure("open root allowlist");
        return 0;
    }

    char line[ALLOWLIST_LINE_SIZE];
    char allowedPackage[PACKAGE_NAME_SIZE];
    unsigned long allowedUid = 0;
    int isAllowed = 0;
    while (fgets(line, sizeof(line), allowlistFile) != NULL) {
        if (sscanf(line, "%lu %255s", &allowedUid, allowedPackage) != 2) {
            continue;
        }
        if (allowedUid != (unsigned long)requestedUid) {
            continue;
        }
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
 * Confirm that packages.list still maps packageName to requestedUid.
 *
 * Parameters:
 *     Mandatory:
 *         - requestedUid (uid_t): Peer UID from SO_PEERCRED.
 *         - packageName (const char *): Package listed in the allowlist.
 * Returns:
 *     int: 1 when the UID/package pair is active, 0 otherwise.
 */
static int isPackageRegistered(
    uid_t requestedUid,
    const char *packageName
) {
    FILE *packagesFile = fopen(PACKAGES_LIST_PATH, "r");
    if (packagesFile == NULL) {
        return 0;
    }

    char line[PACKAGES_LINE_SIZE];
    char registeredPackage[PACKAGE_NAME_SIZE];
    unsigned long registeredUid = 0;
    int isRegistered = 0;
    while (fgets(line, sizeof(line), packagesFile) != NULL) {
        if (sscanf(line, "%255s %lu", registeredPackage, &registeredUid) != 2) {
            continue;
        }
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
 * Send one typed frame with a fixed 8-byte header to the client socket.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected client socket.
 *         - frameType (uint8_t): SU_FRAME_EXIT, SU_FRAME_STDOUT, or SU_FRAME_STDERR.
 *         - payload (const void *): Frame payload bytes.
 *         - byteCount (size_t): Byte length of payload.
 * Returns:
 *     int: 0 on success, -1 on write error.
 */
static int sendFrame(
    int clientFd,
    uint8_t frameType,
    const void *payload,
    size_t byteCount
) {
    struct SuFrameHeader header;
    memset(&header, 0, sizeof(header));
    header.type = frameType;
    header.length = (uint32_t)byteCount;
    if (writeAll(clientFd, &header, sizeof(header)) != 0) {
        return -1;
    }
    if (byteCount > 0 && writeAll(clientFd, payload, byteCount) != 0) {
        return -1;
    }

    return 0;
}

/**
 * Send the terminal SU_FRAME_EXIT frame carrying the 32-bit exit status.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected client socket.
 *         - exitStatus (int): Normalized exit status.
 * Returns:
 *     int: 0 on success, -1 on write error.
 */
static int sendExitStatus(
    int clientFd,
    int exitStatus
) {
    int32_t statusValue = (int32_t)exitStatus;

    return sendFrame(clientFd, SU_FRAME_EXIT, &statusValue, sizeof(statusValue));
}

/**
 * Translate a waitpid status into a shell-compatible exit code.
 *
 * Parameters:
 *     Mandatory:
 *         - waitStatus (int): Status from waitpid().
 * Returns:
 *     int: Exit code, 128 + signal when signaled, or 1 otherwise.
 */
static int normalizeExitStatus(
    int waitStatus
) {
    if (WIFEXITED(waitStatus)) {
        return WEXITSTATUS(waitStatus);
    }
    if (WIFSIGNALED(waitStatus)) {
        return SIGNAL_EXIT_OFFSET + WTERMSIG(waitStatus);
    }

    return 1;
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

/**
 * Truncate the daemon log file on startup so it reflects the current boot only.
 */
static void clearLog(void) {
    int logFd = open(LOG_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, LOG_FILE_MODE);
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
static void logLine(
    const char *message
) {
    int logFd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, LOG_FILE_MODE);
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
static void logFailure(
    const char *operation
) {
    int failureErrno = errno;
    char message[LOG_MESSAGE_SIZE];
    snprintf(message, sizeof(message), "%s: %s", operation, strerror(failureErrno));
    logLine(message);
}
