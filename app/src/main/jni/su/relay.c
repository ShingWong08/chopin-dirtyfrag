/*
 * Client-side stdin forwarding and frame demultiplexing for DirtyFrag su.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "su/relay.h"
#include "common/su_protocol.h"
#include "su/cli.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int writeOutput(
    int targetFd,
    const char *outputBuffer,
    size_t byteCount
);
static void reportFrameError(
    enum SuFrameReadError errorCode
);

/**
 * Forward stdin to the root shell while demultiplexing stdout, stderr, and exit
 * status frames from the broker socket.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 * Returns:
 *     int: Shell exit code, or 1 on relay failure.
 */
int relaySession(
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
            uint8_t frameType = SU_FRAME_EXIT;
            size_t byteCount = 0;
            int exitStatus = EXIT_TRANSPORT_ERROR;
            enum SuFrameReadError readError = readSuFrame(
                clientFd,
                outputBuffer,
                sizeof(outputBuffer),
                &frameType,
                &byteCount,
                &exitStatus
            );
            if (readError != SU_READ_OK) {
                reportFrameError(readError);
                return EXIT_TRANSPORT_ERROR;
            }
            if (frameType == SU_FRAME_EXIT) {
                return exitStatus;
            }
            int targetFd = STDOUT_FILENO;
            if (frameType == SU_FRAME_STDERR) {
                targetFd = STDERR_FILENO;
            }
            if (writeOutput(targetFd, outputBuffer, byteCount) != 0) {
                return EXIT_TRANSPORT_ERROR;
            }
        }

        if (isInputOpen &&
            (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            if ((descriptors[1].revents & POLLNVAL) != 0) {
                isInputOpen = 0;
                shutdown(clientFd, SHUT_WR);
                continue;
            }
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
 * Write a framed output chunk to targetFd and report write errors to stderr.
 *
 * Parameters:
 *     Mandatory:
 *         - targetFd (int): STDOUT_FILENO or STDERR_FILENO.
 *         - outputBuffer (const char *): Bytes to write.
 *         - byteCount (size_t): Number of bytes.
 * Returns:
 *     int: 0 on success, -1 on write error.
 */
static int writeOutput(
    int targetFd,
    const char *outputBuffer,
    size_t byteCount
) {
    if (writeAll(targetFd, outputBuffer, byteCount) != 0) {
        dprintf(STDERR_FILENO, "su: cannot write output: %s\n", strerror(errno));
        return -1;
    }

    return 0;
}

/**
 * Print a human-readable stderr message matching a SuFrameReadError value.
 *
 * Parameters:
 *     Mandatory:
 *         - errorCode (enum SuFrameReadError): Protocol error returned by readSuFrame().
 */
static void reportFrameError(
    enum SuFrameReadError errorCode
) {
    switch (errorCode) {
    case SU_READ_CLOSED:
        dprintf(STDERR_FILENO, "su: root service closed the connection\n");
        break;
    case SU_READ_INVALID_EXIT:
        dprintf(STDERR_FILENO, "su: invalid exit frame from root service\n");
        break;
    case SU_READ_MISSING_EXIT:
        dprintf(STDERR_FILENO, "su: missing exit status from root service\n");
        break;
    case SU_READ_UNKNOWN_TYPE:
        dprintf(STDERR_FILENO, "su: unknown frame type from root service\n");
        break;
    case SU_READ_INVALID_LENGTH:
        dprintf(STDERR_FILENO, "su: invalid response from root service\n");
        break;
    case SU_READ_INCOMPLETE:
        dprintf(STDERR_FILENO, "su: incomplete response from root service\n");
        break;
    case SU_READ_OK:
        break;
    }
}
