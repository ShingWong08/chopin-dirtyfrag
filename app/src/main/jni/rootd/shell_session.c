/*
 * Authenticated client handler and nonblocking root shell I/O relay for rootd.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include "rootd/shell_session.h"
#include "common/su_protocol.h"
#include "rootd/auth.h"
#include "rootd/daemon_log.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* Size of the drain buffer used when clearing the SIGCHLD self-pipe. */
#define EXIT_MARKER_BYTES 16
/* POSIX shell convention for exit code when terminated by a signal. */
#define SIGNAL_EXIT_OFFSET 128

/* Default PATH exported inside root shells launched by the broker. */
static const char ROOT_SHELL_PATH[] =
    "/system/bin:/system/xbin:/vendor/bin:/product/bin:/system_ext/bin:"
    "/apex/com.android.runtime/bin:/apex/com.android.art/bin";

/* Write end of the worker's self-pipe signaled when the shell child exits. */
static volatile sig_atomic_t shellExitNotifyFd = -1;

static void runShell(
    int clientFd,
    const struct SuRequest *request,
    const char *command
);
static pid_t spawnRootShell(
    int clientFd,
    int stdinPipe[2],
    int stdoutPipe[2],
    int stderrPipe[2],
    int exitPipe[2],
    const struct SuRequest *request,
    const char *command
);
static int relayShellIo(
    int clientFd,
    int *stdinWriteFd,
    int stdoutReadFd,
    int stderrReadFd,
    int exitReadFd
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
static int addPollFd(
    struct pollfd pollDescriptors[],
    nfds_t *descriptorCount,
    int fileDescriptor,
    short events
);
static void closePipePair(
    int pipeFds[2]
);
static int setNonBlocking(
    int fileDescriptor
);
static int waitForShell(
    pid_t shellPid
);
static int normalizeExitStatus(
    int waitStatus
);
static void handleChildExitSignal(
    int signalNumber
);

/**
 * Authenticate the peer via SO_PEERCRED, validate the request, and run the shell.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected client socket descriptor.
 */
void handleClient(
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
    sendSuExitStatus(clientFd, 1);
    close(clientFd);
}

/**
 * Set up shell pipes and SIGCHLD self-pipe, spawn the root shell, and relay output.
 * Using a SIGCHLD self-pipe ensures background children holding pipes cannot hang su.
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
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (pipe2(stdoutPipe, O_CLOEXEC) != 0) {
        logFailure("create shell stdout pipe");
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (pipe2(stderrPipe, O_CLOEXEC) != 0) {
        logFailure("create shell stderr pipe");
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (pipe2(exitPipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        logFailure("create shell exit pipe");
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }
    if (setNonBlocking(stdinPipe[1]) != 0 ||
        setNonBlocking(stdoutPipe[0]) != 0 ||
        setNonBlocking(stderrPipe[0]) != 0) {
        logFailure("configure shell pipes");
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }

    shellExitNotifyFd = exitPipe[1];
    if (signal(SIGCHLD, handleChildExitSignal) == SIG_ERR) {
        logFailure("install SIGCHLD handler");
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }
    isSignalInstalled = 1;

    pid_t shellPid = spawnRootShell(
        clientFd,
        stdinPipe,
        stdoutPipe,
        stderrPipe,
        exitPipe,
        request,
        command
    );
    if (shellPid < 0) {
        logFailure("fork root shell");
        sendSuExitStatus(clientFd, 1);
        goto cleanup;
    }

    close(stdinPipe[0]);
    stdinPipe[0] = -1;
    close(stdoutPipe[1]);
    stdoutPipe[1] = -1;
    close(stderrPipe[1]);
    stderrPipe[1] = -1;

    int isOutputFailed = relayShellIo(
        clientFd,
        &stdinPipe[1],
        stdoutPipe[0],
        stderrPipe[0],
        exitPipe[0]
    );
    if (isOutputFailed) {
        kill(shellPid, SIGKILL);
    }

    int waitStatus = waitForShell(shellPid);
    if (!isOutputFailed) {
        sendSuExitStatus(clientFd, normalizeExitStatus(waitStatus));
    }

cleanup:
    closePipePair(stdinPipe);
    closePipePair(stdoutPipe);
    closePipePair(stderrPipe);
    closePipePair(exitPipe);
    shellExitNotifyFd = -1;
    if (isSignalInstalled) {
        signal(SIGCHLD, SIG_DFL);
    }
}

/**
 * Fork and exec /system/bin/sh wired to the supplied stdio pipes.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Client socket closed in the child process.
 *         - stdinPipe (int[2]): Pipe pair for shell stdin.
 *         - stdoutPipe (int[2]): Pipe pair for shell stdout.
 *         - stderrPipe (int[2]): Pipe pair for shell stderr.
 *         - exitPipe (int[2]): Self-pipe closed in the child process.
 *         - request (const struct SuRequest *): Validated request header.
 *         - command (const char *): Command string for non-interactive mode.
 * Returns:
 *     pid_t: Forked shell PID in the parent, or -1 on fork failure.
 */
static pid_t spawnRootShell(
    int clientFd,
    int stdinPipe[2],
    int stdoutPipe[2],
    int stderrPipe[2],
    int exitPipe[2],
    const struct SuRequest *request,
    const char *command
) {
    pid_t shellPid = fork();
    if (shellPid < 0) {
        return -1;
    }
    if (shellPid > 0) {
        return shellPid;
    }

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
    setenv("PATH", ROOT_SHELL_PATH, 1);
    unsetenv("ANDROID_SOCKET_zygote");
    unsetenv("ANDROID_SOCKET_usap_pool_primary");

    if ((request->flags & SU_FLAG_INTERACTIVE) != 0) {
        execl("/system/bin/sh", "sh", (char *)NULL);
    } else {
        execl("/system/bin/sh", "sh", "-c", command, (char *)NULL);
    }
    dprintf(STDERR_FILENO, "su: cannot start shell: %s\n", strerror(errno));
    _exit(127);
}

/**
 * Multiplex stdin, stdout, stderr, and child-exit events until the shell exits.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Connected client socket.
 *         - stdinWriteFd (int *): Nonblocking write end of shell stdin pipe.
 *         - stdoutReadFd (int): Nonblocking read end of shell stdout pipe.
 *         - stderrReadFd (int): Nonblocking read end of shell stderr pipe.
 *         - exitReadFd (int): Nonblocking read end of SIGCHLD self-pipe.
 * Returns:
 *     int: 0 when relay completed cleanly, 1 on fatal socket or pipe error.
 */
static int relayShellIo(
    int clientFd,
    int *stdinWriteFd,
    int stdoutReadFd,
    int stderrReadFd,
    int exitReadFd
) {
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
            stdoutIndex = addPollFd(pollDescriptors, &descriptorCount, stdoutReadFd, POLLIN);
        }
        if (!isStderrClosed) {
            stderrIndex = addPollFd(pollDescriptors, &descriptorCount, stderrReadFd, POLLIN);
        }
        if (!isStdinClosed && stdinLength == 0) {
            clientReadIndex = addPollFd(pollDescriptors, &descriptorCount, clientFd, POLLIN);
        }
        if (!isStdinClosed && stdinLength > 0) {
            stdinWriteIndex = addPollFd(
                pollDescriptors, &descriptorCount, *stdinWriteFd, POLLOUT
            );
        }
        int exitIndex = addPollFd(pollDescriptors, &descriptorCount, exitReadFd, POLLIN);

        int pollResult = poll(pollDescriptors, descriptorCount, -1);
        if (pollResult < 0 && errno == EINTR) {
            continue;
        }
        if (pollResult < 0) {
            logFailure("poll shell pipes");
            return 1;
        }

        if (stdoutIndex >= 0 &&
            (pollDescriptors[stdoutIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (drainShellOutput(
                    clientFd, stdoutReadFd, SU_FRAME_STDOUT, &isStdoutClosed
                ) != 0) {
                isOutputFailed = 1;
                break;
            }
        }
        if (stderrIndex >= 0 &&
            (pollDescriptors[stderrIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (drainShellOutput(
                    clientFd, stderrReadFd, SU_FRAME_STDERR, &isStderrClosed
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
                    stdinWriteFd, stdinBuffer, &stdinOffset, &stdinLength, &isStdinClosed
                );
            } else if (!(bytesRead < 0 && errno == EINTR)) {
                /* Client half-closed stdin (SHUT_WR) or disconnected its write side. */
                close(*stdinWriteFd);
                *stdinWriteFd = -1;
                isStdinClosed = 1;
            }
        }
        if (stdinWriteIndex >= 0 &&
            (pollDescriptors[stdinWriteIndex].revents & (POLLOUT | POLLHUP | POLLERR)) != 0) {
            flushPendingInput(
                stdinWriteFd, stdinBuffer, &stdinOffset, &stdinLength, &isStdinClosed
            );
        }
        if ((pollDescriptors[exitIndex].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            char markerBuffer[EXIT_MARKER_BYTES];
            while (read(exitReadFd, markerBuffer, sizeof(markerBuffer)) > 0) {
            }
            isChildExited = 1;
        }
    }

    if (!isOutputFailed && !isStdoutClosed &&
        drainShellOutput(clientFd, stdoutReadFd, SU_FRAME_STDOUT, &isStdoutClosed) != 0) {
        isOutputFailed = 1;
    }
    if (!isOutputFailed && !isStderrClosed &&
        drainShellOutput(clientFd, stderrReadFd, SU_FRAME_STDERR, &isStderrClosed) != 0) {
        isOutputFailed = 1;
    }

    return isOutputFailed;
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
        if (sendSuFrame(clientFd, frameType, frameBuffer, (size_t)bytesRead) != 0) {
            return -1;
        }
    }
}

/**
 * Write buffered client stdin bytes to the nonblocking shell stdin pipe.
 * Closes the stdin pipe on fatal write error without aborting stdout/stderr draining.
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
 * Append one descriptor entry to a pollfd array and return its assigned index.
 *
 * Parameters:
 *     Mandatory:
 *         - pollDescriptors (struct pollfd[]): Target descriptor array.
 *         - descriptorCount (nfds_t *): Current entry count, incremented on append.
 *         - fileDescriptor (int): Descriptor to monitor.
 *         - events (short): Requested poll event bitmask.
 * Returns:
 *     int: Index where the descriptor was stored.
 */
static int addPollFd(
    struct pollfd pollDescriptors[],
    nfds_t *descriptorCount,
    int fileDescriptor,
    short events
) {
    int assignedIndex = (int)*descriptorCount;
    pollDescriptors[assignedIndex].fd = fileDescriptor;
    pollDescriptors[assignedIndex].events = events;
    pollDescriptors[assignedIndex].revents = 0;
    (*descriptorCount)++;

    return assignedIndex;
}

/**
 * Close both ends of a pipe pair if still open.
 *
 * Parameters:
 *     Mandatory:
 *         - pipeFds (int[2]): Pipe descriptor pair initialized to -1 or open fds.
 */
static void closePipePair(
    int pipeFds[2]
) {
    if (pipeFds[0] >= 0) {
        close(pipeFds[0]);
        pipeFds[0] = -1;
    }
    if (pipeFds[1] >= 0) {
        close(pipeFds[1]);
        pipeFds[1] = -1;
    }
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
    int notifyFd = shellExitNotifyFd;
    if (notifyFd >= 0) {
        ssize_t ignored = write(notifyFd, &marker, sizeof(marker));
        (void)ignored;
    }
    errno = savedErrno;
}
