/*
 * Minimal su client for the temporary DirtyFrag broker.
 *
 * Enforces no privileges itself: it forwards one request to rootd and relays
 * the framed shell session. Authorization happens in rootd using SO_PEERCRED.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "su_protocol.h"

/**
 * Connect to the broker and stop immediately when this UID is denied.
 *
 * Returns:
 *     int: Authenticated socket, or -1 with errno set (EACCES when denied).
 */
static int connectToBroker(void) {
    int clientFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (clientFd < 0)
        return -1;

    struct sockaddr_un socketAddress;
    socklen_t addressLength = createSuSocketAddress(&socketAddress);
    if (connect(clientFd, (struct sockaddr *)&socketAddress, addressLength) != 0) {
        int savedErrno = errno;
        close(clientFd);
        errno = savedErrno;
        return -1;
    }

    uint8_t authResponse;
    if (readAll(clientFd, &authResponse, sizeof(authResponse)) != 0) {
        close(clientFd);
        errno = ECONNRESET;
        return -1;
    }
    if (authResponse != SU_AUTH_ALLOWED) {
        close(clientFd);
        errno = EACCES;
        return -1;
    }
    return clientFd;
}

/**
 * Read one output frame or the terminal exit-status frame.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 *         - buffer (char *): Receives output bytes for data frames.
 *         - bufferSize (size_t): Capacity of buffer.
 *         - byteCount (size_t *): Receives payload length for data frames.
 *         - exitStatus (int *): Receives shell exit code for terminal frames.
 * Returns:
 *     int: 0 for a data frame, 1 for the terminal frame, -1 on protocol error.
 */
static int readFrame(int clientFd, char *buffer, size_t bufferSize,
                     size_t *byteCount, int *exitStatus) {
    uint32_t frameLength;
    if (readAll(clientFd, &frameLength, sizeof(frameLength)) != 0) {
        dprintf(STDERR_FILENO, "su: root service closed the connection\n");
        return -1;
    }
    if (frameLength == 0) {
        int32_t statusValue;
        if (readAll(clientFd, &statusValue, sizeof(statusValue)) != 0) {
            dprintf(STDERR_FILENO, "su: missing exit status from root service\n");
            return -1;
        }
        *exitStatus = statusValue;
        return 1;
    }
    if (frameLength > bufferSize) {
        dprintf(STDERR_FILENO, "su: invalid response from root service\n");
        return -1;
    }
    if (readAll(clientFd, buffer, frameLength) != 0) {
        dprintf(STDERR_FILENO, "su: incomplete response from root service\n");
        return -1;
    }
    *byteCount = frameLength;
    return 0;
}

/**
 * Write one chunk to stdout, reporting a short write as an error.
 *
 * Parameters:
 *     Mandatory:
 *         - buffer (const char *): Output bytes.
 *         - byteCount (size_t): Number of bytes.
 * Returns:
 *     int: 0 on success, -1 on failure.
 */
static int writeOutput(const char *buffer, size_t byteCount) {
    if (writeAll(STDOUT_FILENO, buffer, byteCount) != 0) {
        dprintf(STDERR_FILENO, "su: cannot write output: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

/**
 * Relay framed output for a non-interactive command and return its exit code.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 * Returns:
 *     int: Shell exit code, or 1 on relay failure.
 */
static int relayCommand(int clientFd) {
    char buffer[SU_MAX_FRAME_SIZE];
    for (;;) {
        size_t byteCount = 0;
        int exitStatus = 1;
        int frameType = readFrame(clientFd, buffer, sizeof(buffer),
                                  &byteCount, &exitStatus);
        if (frameType < 0)
            return 1;
        if (frameType == 1)
            return exitStatus;
        if (writeOutput(buffer, byteCount) != 0)
            return 1;
    }
}

/**
 * Relay stdin to the root shell while printing its framed output.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 * Returns:
 *     int: Shell exit code, or 1 on relay failure.
 */
static int relayInteractive(int clientFd) {
    int isInputOpen = 1;
    char outputBuffer[SU_MAX_FRAME_SIZE];
    char inputBuffer[SU_MAX_FRAME_SIZE];
    for (;;) {
        struct pollfd descriptors[2];
        descriptors[0].fd = clientFd;
        descriptors[0].events = POLLIN;
        descriptors[0].revents = 0;
        nfds_t descriptorCount = 1;
        if (isInputOpen) {
            descriptors[1].fd = STDIN_FILENO;
            descriptors[1].events = POLLIN;
            descriptors[1].revents = 0;
            descriptorCount = 2;
        }

        int pollResult = poll(descriptors, descriptorCount, -1);
        if (pollResult < 0 && errno == EINTR)
            continue;
        if (pollResult < 0) {
            dprintf(STDERR_FILENO, "su: poll failed: %s\n", strerror(errno));
            return 1;
        }

        if ((descriptors[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            size_t byteCount = 0;
            int exitStatus = 1;
            int frameType = readFrame(clientFd, outputBuffer,
                                      sizeof(outputBuffer), &byteCount, &exitStatus);
            if (frameType < 0)
                return 1;
            if (frameType == 1)
                return exitStatus;
            if (writeOutput(outputBuffer, byteCount) != 0)
                return 1;
        }

        if (isInputOpen &&
            (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            ssize_t bytesRead = read(STDIN_FILENO, inputBuffer, sizeof(inputBuffer));
            if (bytesRead < 0 && errno == EINTR)
                continue;
            if (bytesRead < 0) {
                dprintf(STDERR_FILENO, "su: cannot read input: %s\n", strerror(errno));
                return 1;
            }
            if (bytesRead == 0) {
                isInputOpen = 0;
                shutdown(clientFd, SHUT_WR);
            } else if (writeAll(clientFd, inputBuffer, (size_t)bytesRead) != 0) {
                dprintf(STDERR_FILENO, "su: cannot send input: %s\n", strerror(errno));
                return 1;
            }
        }
    }
}

/**
 * Print the supported command-line syntax.
 *
 * Parameters:
 *     Mandatory:
 *         - programName (const char *): argv[0] used in the message.
 * Returns:
 *     int: Usage exit code 2.
 */
static int printUsage(const char *programName) {
    dprintf(STDERR_FILENO, "Usage: %s [-c command]\n", programName);
    return 2;
}

/**
 * Send one su request and relay the authorized shell session.
 *
 * Parameters:
 *     Mandatory:
 *         - argumentCount (int): Number of command-line arguments.
 *         - arguments (char **): Command-line argument vector.
 * Returns:
 *     int: Shell exit code, 1 on transport/auth failure, 2 on bad usage.
 */
int main(int argumentCount, char **arguments) {
    signal(SIGPIPE, SIG_IGN);

    int isInteractive = 1;
    const char *command = NULL;
    if (argumentCount > 1) {
        int isCommandOption = strcmp(arguments[1], "-c") == 0 ||
                              strcmp(arguments[1], "--command") == 0;
        int isHelpOption = strcmp(arguments[1], "-h") == 0 ||
                           strcmp(arguments[1], "--help") == 0;
        if (isHelpOption)
            return printUsage(arguments[0]);
        if (!isCommandOption || argumentCount != 3)
            return printUsage(arguments[0]);
        isInteractive = 0;
        command = arguments[2];
    }

    size_t commandLength = 0;
    if (command != NULL)
        commandLength = strlen(command);
    if (commandLength > SU_MAX_COMMAND_SIZE) {
        dprintf(STDERR_FILENO, "su: command is too long\n");
        return 2;
    }

    int clientFd = connectToBroker();
    if (clientFd < 0) {
        if (errno == EACCES) {
            dprintf(STDERR_FILENO, "su: this app is not allowed root access\n");
        } else {
            dprintf(STDERR_FILENO, "su: root service is unavailable: %s\n",
                    strerror(errno));
        }
        return 1;
    }

    struct SuRequest request;
    request.magic = SU_REQUEST_MAGIC;
    request.flags = 0;
    if (isInteractive)
        request.flags = SU_FLAG_INTERACTIVE;
    request.commandLength = (uint32_t)commandLength;

    int sendFailed = 0;
    if (writeAll(clientFd, &request, sizeof(request)) != 0)
        sendFailed = 1;
    if (!sendFailed && commandLength > 0 &&
        writeAll(clientFd, command, commandLength) != 0)
        sendFailed = 1;
    if (sendFailed) {
        dprintf(STDERR_FILENO, "su: failed to send request\n");
        close(clientFd);
        return 1;
    }
    if (!isInteractive)
        shutdown(clientFd, SHUT_WR);

    int exitCode;
    if (isInteractive)
        exitCode = relayInteractive(clientFd);
    else
        exitCode = relayCommand(clientFd);
    close(clientFd);
    return exitCode;
}
