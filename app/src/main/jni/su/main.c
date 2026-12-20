/*
 * Minimal su client entry point for the temporary DirtyFrag broker.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define _GNU_SOURCE
#include "common/su_protocol.h"
#include "su/cli.h"
#include "su/relay.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int connectToBroker(void);
static int sendSuRequest(
    int clientFd,
    const struct SuCliOptions *options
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

    struct SuCliOptions options;
    if (parseSuArguments(argumentCount, arguments, &options) == PARSE_EXIT) {
        return options.immediateExitCode;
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

    if (sendSuRequest(clientFd, &options) != 0) {
        dprintf(STDERR_FILENO, "su: failed to send request\n");
        close(clientFd);
        return EXIT_TRANSPORT_ERROR;
    }

    int exitCode = relaySession(clientFd);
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
 * Serialize and send the request header and optional command string to rootd.
 *
 * Parameters:
 *     Mandatory:
 *         - clientFd (int): Authenticated broker socket.
 *         - options (const struct SuCliOptions *): Parsed CLI options.
 * Returns:
 *     int: 0 on success, -1 on write error.
 */
static int sendSuRequest(
    int clientFd,
    const struct SuCliOptions *options
) {
    size_t commandLength = strlen(options->commandBuffer);
    struct SuRequest request;
    request.magic = SU_REQUEST_MAGIC;
    request.flags = 0;
    if (options->isInteractive) {
        request.flags = SU_FLAG_INTERACTIVE;
    }
    request.commandLength = (uint32_t)commandLength;

    if (writeAll(clientFd, &request, sizeof(request)) != 0) {
        return -1;
    }
    if (commandLength > 0 && writeAll(clientFd, options->commandBuffer, commandLength) != 0) {
        return -1;
    }

    return 0;
}
