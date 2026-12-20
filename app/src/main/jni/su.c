/*
 * Minimal su client for the temporary DirtyFrag broker.
 *
 * Grants no privileges itself: connects to rootd over an abstract Unix socket,
 * where peer authorization is enforced using SO_PEERCRED.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include <ctype.h>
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

/* Return codes for parseArguments(). */
#define PARSE_RUN 0
#define PARSE_EXIT 1

/* Version text printed for -v/--version and -V queries. */
#define SU_VERSION_TEXT "dirtyfrag-su\n"
#define SU_VERSION_CODE_TEXT "1\n"

static int parseArguments(
    int argumentCount,
    char **arguments,
    char *commandBuffer,
    size_t commandBufferSize,
    int *isInteractive,
    int *immediateExitCode
);
static int appendCommandTokens(
    char *commandBuffer,
    size_t commandBufferSize,
    char **arguments,
    int startIndex,
    int argumentCount
);
static int isAllDigits(
    const char *text
);
static int connectToBroker(void);
static int relaySession(
    int clientFd
);
static int readFrame(
    int clientFd,
    char *frameBuffer,
    size_t bufferSize,
    uint8_t *frameType,
    size_t *byteCount,
    int *exitStatus
);
static int writeOutput(
    int targetFd,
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

    char commandBuffer[SU_MAX_COMMAND_SIZE + 1];
    commandBuffer[0] = '\0';
    int isInteractive = 1;
    int immediateExitCode = 0;

    if (parseArguments(
            argumentCount,
            arguments,
            commandBuffer,
            sizeof(commandBuffer),
            &isInteractive,
            &immediateExitCode
        ) == PARSE_EXIT) {
        return immediateExitCode;
    }

    size_t commandLength = strlen(commandBuffer);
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
        writeAll(clientFd, commandBuffer, commandLength) != 0) {
        sendFailed = 1;
    }
    if (sendFailed) {
        dprintf(STDERR_FILENO, "su: failed to send request\n");
        close(clientFd);
        return EXIT_TRANSPORT_ERROR;
    }

    int exitCode = relaySession(clientFd);
    close(clientFd);

    return exitCode;
}

/**
 * Parse standard Android su flags and extract an optional command string.
 * Compatibility flags such as --mount-master are accepted as no-ops because
 * rootd already runs in the global mount namespace.
 *
 * Parameters:
 *     Mandatory:
 *         - argumentCount (int): Number of CLI arguments.
 *         - arguments (char **): CLI argument vector.
 *         - commandBuffer (char *): Receives the command for -c / positional modes.
 *         - commandBufferSize (size_t): Capacity of commandBuffer including NUL.
 *         - isInteractive (int *): Set to 1 for interactive shell, 0 for command mode.
 *         - immediateExitCode (int *): Exit code when PARSE_EXIT is returned.
 * Returns:
 *     int: PARSE_RUN to connect to rootd, or PARSE_EXIT to return immediately.
 */
static int parseArguments(
    int argumentCount,
    char **arguments,
    char *commandBuffer,
    size_t commandBufferSize,
    int *isInteractive,
    int *immediateExitCode
) {
    *isInteractive = 1;
    *immediateExitCode = 0;
    commandBuffer[0] = '\0';
    int hasTargetUser = 0;

    for (int argIndex = 1; argIndex < argumentCount; argIndex++) {
        const char *currentArg = arguments[argIndex];

        if (strcmp(currentArg, "-h") == 0 || strcmp(currentArg, "--help") == 0) {
            *immediateExitCode = printUsage(arguments[0]);
            return PARSE_EXIT;
        }
        if (strcmp(currentArg, "-v") == 0 || strcmp(currentArg, "--version") == 0) {
            writeAll(STDOUT_FILENO, SU_VERSION_TEXT, sizeof(SU_VERSION_TEXT) - 1);
            *immediateExitCode = 0;
            return PARSE_EXIT;
        }
        if (strcmp(currentArg, "-V") == 0) {
            writeAll(STDOUT_FILENO, SU_VERSION_CODE_TEXT, sizeof(SU_VERSION_CODE_TEXT) - 1);
            *immediateExitCode = 0;
            return PARSE_EXIT;
        }
        if (strcmp(currentArg, "--mount-master") == 0 ||
            strcmp(currentArg, "-mm") == 0 ||
            strcmp(currentArg, "-M") == 0 ||
            strcmp(currentArg, "-") == 0 ||
            strcmp(currentArg, "-l") == 0 ||
            strcmp(currentArg, "--login") == 0 ||
            strcmp(currentArg, "-m") == 0 ||
            strcmp(currentArg, "-p") == 0 ||
            strcmp(currentArg, "--preserve-environment") == 0) {
            continue;
        }
        if (strcmp(currentArg, "-s") == 0 || strcmp(currentArg, "--shell") == 0) {
            if (argIndex + 1 >= argumentCount) {
                *immediateExitCode = printUsage(arguments[0]);
                return PARSE_EXIT;
            }
            argIndex++;
            continue;
        }
        if (strcmp(currentArg, "-c") == 0 || strcmp(currentArg, "--command") == 0) {
            if (argIndex + 1 >= argumentCount) {
                *immediateExitCode = printUsage(arguments[0]);
                return PARSE_EXIT;
            }
            if (appendCommandTokens(
                    commandBuffer,
                    commandBufferSize,
                    arguments,
                    argIndex + 1,
                    argumentCount
                ) != 0) {
                dprintf(STDERR_FILENO, "su: command is too long\n");
                *immediateExitCode = EXIT_BAD_USAGE;
                return PARSE_EXIT;
            }
            *isInteractive = 0;
            return PARSE_RUN;
        }
        if (strcmp(currentArg, "--") == 0) {
            if (argIndex + 1 < argumentCount) {
                if (appendCommandTokens(
                        commandBuffer,
                        commandBufferSize,
                        arguments,
                        argIndex + 1,
                        argumentCount
                    ) != 0) {
                    dprintf(STDERR_FILENO, "su: command is too long\n");
                    *immediateExitCode = EXIT_BAD_USAGE;
                    return PARSE_EXIT;
                }
                *isInteractive = 0;
            }
            return PARSE_RUN;
        }
        if (currentArg[0] == '-') {
            *immediateExitCode = printUsage(arguments[0]);
            return PARSE_EXIT;
        }

        if (!hasTargetUser) {
            hasTargetUser = 1;
            if (strcmp(currentArg, "0") == 0 || strcmp(currentArg, "root") == 0) {
                continue;
            }
            if (isAllDigits(currentArg)) {
                dprintf(STDERR_FILENO, "su: only uid 0 (root) is supported\n");
                *immediateExitCode = EXIT_BAD_USAGE;
                return PARSE_EXIT;
            }
        }

        if (strcmp(currentArg, "sh") == 0 || strcmp(currentArg, "/system/bin/sh") == 0) {
            if (argIndex + 1 >= argumentCount) {
                return PARSE_RUN;
            }
            if (strcmp(arguments[argIndex + 1], "-c") == 0 &&
                argIndex + 2 < argumentCount) {
                if (appendCommandTokens(
                        commandBuffer,
                        commandBufferSize,
                        arguments,
                        argIndex + 2,
                        argumentCount
                    ) != 0) {
                    dprintf(STDERR_FILENO, "su: command is too long\n");
                    *immediateExitCode = EXIT_BAD_USAGE;
                    return PARSE_EXIT;
                }
                *isInteractive = 0;
                return PARSE_RUN;
            }
        }

        if (appendCommandTokens(
                commandBuffer,
                commandBufferSize,
                arguments,
                argIndex,
                argumentCount
            ) != 0) {
            dprintf(STDERR_FILENO, "su: command is too long\n");
            *immediateExitCode = EXIT_BAD_USAGE;
            return PARSE_EXIT;
        }
        *isInteractive = 0;
        return PARSE_RUN;
    }

    return PARSE_RUN;
}

/**
 * Join remaining argv tokens with single spaces into commandBuffer.
 * A single token is copied verbatim.
 *
 * Parameters:
 *     Mandatory:
 *         - commandBuffer (char *): Destination buffer.
 *         - commandBufferSize (size_t): Capacity including trailing NUL.
 *         - arguments (char **): CLI argument vector.
 *         - startIndex (int): First token index to copy.
 *         - argumentCount (int): Total entries in arguments.
 * Returns:
 *     int: 0 on success, -1 if the joined command exceeds commandBufferSize.
 */
static int appendCommandTokens(
    char *commandBuffer,
    size_t commandBufferSize,
    char **arguments,
    int startIndex,
    int argumentCount
) {
    size_t writeOffset = 0;
    for (int tokenIndex = startIndex; tokenIndex < argumentCount; tokenIndex++) {
        const char *token = arguments[tokenIndex];
        size_t tokenLength = strlen(token);
        size_t needsSpace = 0;
        if (tokenIndex > startIndex) {
            needsSpace = 1;
        }
        if (needsSpace + tokenLength >= commandBufferSize - writeOffset) {
            return -1;
        }
        if (needsSpace) {
            commandBuffer[writeOffset] = ' ';
            writeOffset++;
        }
        memcpy(commandBuffer + writeOffset, token, tokenLength);
        writeOffset += tokenLength;
    }
    commandBuffer[writeOffset] = '\0';

    return 0;
}

/**
 * Check whether a non-empty string consists solely of ASCII decimal digits.
 *
 * Parameters:
 *     Mandatory:
 *         - text (const char *): NUL-terminated string to inspect.
 * Returns:
 *     int: 1 if non-empty and all digits, 0 otherwise.
 */
static int isAllDigits(
    const char *text
) {
    if (text[0] == '\0') {
        return 0;
    }
    for (size_t charIndex = 0; text[charIndex] != '\0'; charIndex++) {
        if (!isdigit((unsigned char)text[charIndex])) {
            return 0;
        }
    }

    return 1;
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
 * Forward stdin to the root shell while demultiplexing stdout, stderr, and exit
 * status frames from the broker socket.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 * Returns:
 *     int: Shell exit code, or 1 on relay failure.
 */
static int relaySession(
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
            if (readFrame(
                    clientFd,
                    outputBuffer,
                    sizeof(outputBuffer),
                    &frameType,
                    &byteCount,
                    &exitStatus
                ) != 0) {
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

        if (isInputOpen && (descriptors[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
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
 * Read one typed frame header and its payload from the broker socket.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 *         - frameBuffer (char *): Destination buffer for stdout/stderr payloads.
 *         - bufferSize (size_t): Capacity of frameBuffer.
 *         - frameType (uint8_t *): Receives SU_FRAME_EXIT, SU_FRAME_STDOUT, or SU_FRAME_STDERR.
 *         - byteCount (size_t *): Receives payload byte count for data frames.
 *         - exitStatus (int *): Receives shell exit code for exit frames.
 * Returns:
 *     int: 0 on success, -1 on protocol or transport error.
 */
static int readFrame(
    int clientFd,
    char *frameBuffer,
    size_t bufferSize,
    uint8_t *frameType,
    size_t *byteCount,
    int *exitStatus
) {
    struct SuFrameHeader header;
    if (readAll(clientFd, &header, sizeof(header)) != 0) {
        dprintf(STDERR_FILENO, "su: root service closed the connection\n");
        return -1;
    }

    if (header.type == SU_FRAME_EXIT) {
        int32_t statusValue = EXIT_TRANSPORT_ERROR;
        if (header.length != sizeof(statusValue)) {
            dprintf(STDERR_FILENO, "su: invalid exit frame from root service\n");
            return -1;
        }
        if (readAll(clientFd, &statusValue, sizeof(statusValue)) != 0) {
            dprintf(STDERR_FILENO, "su: missing exit status from root service\n");
            return -1;
        }
        *frameType = SU_FRAME_EXIT;
        *byteCount = 0;
        *exitStatus = statusValue;
        return 0;
    }

    if (header.type != SU_FRAME_STDOUT && header.type != SU_FRAME_STDERR) {
        dprintf(STDERR_FILENO, "su: unknown frame type from root service\n");
        return -1;
    }
    if (header.length == 0 || header.length > bufferSize) {
        dprintf(STDERR_FILENO, "su: invalid response from root service\n");
        return -1;
    }
    if (readAll(clientFd, frameBuffer, header.length) != 0) {
        dprintf(STDERR_FILENO, "su: incomplete response from root service\n");
        return -1;
    }
    *frameType = header.type;
    *byteCount = header.length;

    return 0;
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
    dprintf(STDERR_FILENO, "Usage: %s [--mount-master] [-c command]\n", programName);

    return EXIT_BAD_USAGE;
}
