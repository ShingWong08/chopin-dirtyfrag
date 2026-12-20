/*
 * Minimal su client for the temporary DirtyFrag broker.
 *
 * Grants no privileges itself: connects to rootd over an abstract Unix socket,
 * where peer authorization is enforced using SO_PEERCRED.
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

/* Process exit codes reported by the su client. */
#define EXIT_TRANSPORT_ERROR 1
#define EXIT_BAD_USAGE 2

/* Frame classification returned by readFrame(). */
#define FRAME_DATA 0
#define FRAME_EXIT_STATUS 1
#define FRAME_ERROR (-1)

static int connectToBroker(void);
static int relayInteractive(
    int clientFd
);
static int relayCommand(
    int clientFd
);
static int readFrame(
    int clientFd,
    char *frameBuffer,
    size_t bufferSize,
    size_t *byteCount,
    int *exitStatus
);
static int writeOutput(
    const char *outputBuffer,
    size_t byteCount
);
static int printUsage(
    const char *programName
);

/**
 * Send one su request to rootd and relay output from the authorized root shell.
 *
 * Parameters:
 *     Mandatory:
 *         - argumentCount (int): Number of CLI arguments.
 *         - arguments (char **): CLI argument vector.
 * Returns:
 *     int: Shell exit code, 1 on auth/transport error, 2 on invalid usage.
 */
int main(
    int argumentCount,
    char **arguments
) {
    signal(SIGPIPE, SIG_IGN);

    int isInteractive = 1;
    const char *command = NULL;
    if (argumentCount > 1) {
        int isCommandOption = strcmp(arguments[1], "-c") == 0 ||
                              strcmp(arguments[1], "--command") == 0;
        int isHelpOption = strcmp(arguments[1], "-h") == 0 ||
                           strcmp(arguments[1], "--help") == 0;
        if (isHelpOption) {
            return printUsage(arguments[0]);
        }
        if (!isCommandOption || argumentCount != 3) {
            return printUsage(arguments[0]);
        }
        isInteractive = 0;
        command = arguments[2];
    }

    size_t commandLength = 0;
    if (command != NULL) {
        commandLength = strlen(command);
    }
    if (commandLength > SU_MAX_COMMAND_SIZE) {
        dprintf(STDERR_FILENO, "su: command is too long\n");
        return EXIT_BAD_USAGE;
    }

    int clientFd = connectToBroker();
    if (clientFd < 0) {
        if (errno == EACCES) {
            dprintf(STDERR_FILENO, "su: this app is not allowed root access\n");
        } else {
            dprintf(STDERR_FILENO, "su: root service is unavailable: %s\n",
                    strerror(errno));
        }
        return EXIT_TRANSPORT_ERROR;
    }

    struct SuRequest request;
    request.magic = SU_REQUEST_MAGIC;
    request.flags = 0;
    if (isInteractive) {
        request.flags = SU_FLAG_INTERACTIVE;
    }
    request.commandLength = (uint32_t)commandLength;

    int sendFailed = 0;
    if (writeAll(clientFd, &request, sizeof(request)) != 0) {
        sendFailed = 1;
    }
    if (!sendFailed && commandLength > 0 &&
        writeAll(clientFd, command, commandLength) != 0) {
        sendFailed = 1;
    }
    if (sendFailed) {
        dprintf(STDERR_FILENO, "su: failed to send request\n");
        close(clientFd);
        return EXIT_TRANSPORT_ERROR;
    }
    if (!isInteractive) {
        shutdown(clientFd, SHUT_WR);
    }

    int exitCode = EXIT_TRANSPORT_ERROR;
    if (isInteractive) {
        exitCode = relayInteractive(clientFd);
    } else {
        exitCode = relayCommand(clientFd);
    }
    close(clientFd);

    return exitCode;
}

/**
 * Connect to rootd's abstract socket and verify the one-byte authorization reply.
 *
 * Returns:
 *     int: Connected socket descriptor, or -1 with errno set (EACCES when denied).
 */
static int connectToBroker(void) {
    int clientFd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (clientFd < 0) {
        return -1;
    }

    struct sockaddr_un socketAddress;
    socklen_t addressLength = createSuSocketAddress(&socketAddress);
    if (connect(clientFd, (struct sockaddr *)&socketAddress, addressLength) != 0) {
        int savedErrno = errno;
        close(clientFd);
        errno = savedErrno;
        return -1;
    }

    uint8_t authResponse = SU_AUTH_DENIED;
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
 * Forward stdin to the root shell while streaming framed output to stdout.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 * Returns:
 *     int: Shell exit code, or 1 on relay failure.
 */
static int relayInteractive(
    int clientFd
) {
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
        if (pollResult < 0 && errno == EINTR) {
            continue;
        }
        if (pollResult < 0) {
            dprintf(STDERR_FILENO, "su: poll failed: %s\n", strerror(errno));
            return EXIT_TRANSPORT_ERROR;
        }

        if ((descriptors[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            size_t byteCount = 0;
            int exitStatus = EXIT_TRANSPORT_ERROR;
            int frameType = readFrame(
                clientFd,
                outputBuffer,
                sizeof(outputBuffer),
                &byteCount,
                &exitStatus
            );
            if (frameType == FRAME_ERROR) {
                return EXIT_TRANSPORT_ERROR;
            }
            if (frameType == FRAME_EXIT_STATUS) {
                return exitStatus;
            }
            if (writeOutput(outputBuffer, byteCount) != 0) {
                return EXIT_TRANSPORT_ERROR;
            }
        }

        if (isInputOpen && (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            ssize_t bytesRead = read(STDIN_FILENO, inputBuffer, sizeof(inputBuffer));
            if (bytesRead < 0 && errno == EINTR) {
                continue;
            }
            if (bytesRead < 0) {
                dprintf(STDERR_FILENO, "su: cannot read input: %s\n", strerror(errno));
                return EXIT_TRANSPORT_ERROR;
            }
            if (bytesRead == 0) {
                isInputOpen = 0;
                shutdown(clientFd, SHUT_WR);
            } else if (writeAll(clientFd, inputBuffer, (size_t)bytesRead) != 0) {
                dprintf(STDERR_FILENO, "su: cannot send input: %s\n", strerror(errno));
                return EXIT_TRANSPORT_ERROR;
            }
        }
    }
}

/**
 * Stream framed output from a non-interactive command until its exit status frame.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 * Returns:
 *     int: Shell exit code, or 1 on relay failure.
 */
static int relayCommand(
    int clientFd
) {
    char frameBuffer[SU_MAX_FRAME_SIZE];
    for (;;) {
        size_t byteCount = 0;
        int exitStatus = EXIT_TRANSPORT_ERROR;
        int frameType = readFrame(
            clientFd,
            frameBuffer,
            sizeof(frameBuffer),
            &byteCount,
            &exitStatus
        );
        if (frameType == FRAME_ERROR) {
            return EXIT_TRANSPORT_ERROR;
        }
        if (frameType == FRAME_EXIT_STATUS) {
            return exitStatus;
        }
        if (writeOutput(frameBuffer, byteCount) != 0) {
            return EXIT_TRANSPORT_ERROR;
        }
    }
}

/**
 * Read one data frame or the terminal exit-status frame from the broker.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 *         - frameBuffer (char *): Destination buffer for output frames.
 *         - bufferSize (size_t): Capacity of frameBuffer.
 *         - byteCount (size_t *): Receives payload byte count for data frames.
 *         - exitStatus (int *): Receives shell exit code for terminal frames.
 * Returns:
 *     int: FRAME_DATA (0), FRAME_EXIT_STATUS (1), or FRAME_ERROR (-1).
 */
static int readFrame(
    int clientFd,
    char *frameBuffer,
    size_t bufferSize,
    size_t *byteCount,
    int *exitStatus
) {
    uint32_t frameLength = 0;
    if (readAll(clientFd, &frameLength, sizeof(frameLength)) != 0) {
        dprintf(STDERR_FILENO, "su: root service closed the connection\n");
        return FRAME_ERROR;
    }
    if (frameLength == 0) {
        int32_t statusValue = EXIT_TRANSPORT_ERROR;
        if (readAll(clientFd, &statusValue, sizeof(statusValue)) != 0) {
            dprintf(STDERR_FILENO, "su: missing exit status from root service\n");
            return FRAME_ERROR;
        }
        *exitStatus = statusValue;
        return FRAME_EXIT_STATUS;
    }
    if (frameLength > bufferSize) {
        dprintf(STDERR_FILENO, "su: invalid response from root service\n");
        return FRAME_ERROR;
    }
    if (readAll(clientFd, frameBuffer, frameLength) != 0) {
        dprintf(STDERR_FILENO, "su: incomplete response from root service\n");
        return FRAME_ERROR;
    }
    *byteCount = frameLength;

    return FRAME_DATA;
}

/**
 * Write a framed output chunk to stdout and report short/failed writes to stderr.
 *
 * Parameters:
 *     Mandatory:
 *         - outputBuffer (const char *): Bytes to write.
 *         - byteCount (size_t): Number of bytes.
 * Returns:
 *     int: 0 on success, -1 on write error.
 */
static int writeOutput(
    const char *outputBuffer,
    size_t byteCount
) {
    if (writeAll(STDOUT_FILENO, outputBuffer, byteCount) != 0) {
        dprintf(STDERR_FILENO, "su: cannot write output: %s\n", strerror(errno));
        return -1;
    }

    return 0;
}

/**
 * Print supported command-line usage to stderr.
 *
 * Parameters:
 *     Mandatory:
 *         - programName (const char *): argv[0] executable path.
 * Returns:
 *     int: Usage exit code (2).
 */
static int printUsage(
    const char *programName
) {
    dprintf(STDERR_FILENO, "Usage: %s [-c command]\n", programName);

    return EXIT_BAD_USAGE;
}
