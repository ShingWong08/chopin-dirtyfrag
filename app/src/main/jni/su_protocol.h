/*
 * Wire protocol shared by the DirtyFrag su broker and su client.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef CHOPINROOT_SU_PROTOCOL_H
#define CHOPINROOT_SU_PROTOCOL_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Abstract socket name where the root daemon accepts su connections. */
#define SU_SOCKET_NAME "dirtyfrag-su"
/* Rejects clients that do not speak this protocol. */
#define SU_REQUEST_MAGIC 0x43525355u
/* Keeps command buffers bounded while allowing typical shell one-liners. */
#define SU_MAX_COMMAND_SIZE 32768u
/* Set for an interactive shell; otherwise commandLength selects sh -c. */
#define SU_FLAG_INTERACTIVE 1u
/* Output chunks never exceed this size; a zero length starts the status frame. */
#define SU_MAX_FRAME_SIZE 8192u
/* Server replies with one byte before reading the su request. */
#define SU_AUTH_ALLOWED 0u
#define SU_AUTH_DENIED 1u

struct SuRequest {
    uint32_t magic;
    uint32_t flags;
    uint32_t commandLength;
};

_Static_assert(sizeof(struct SuRequest) == 12, "SuRequest must stay 12 bytes");

/**
 * Fill an AF_UNIX address for the broker's abstract socket.
 *
 * Parameters:
 *     Mandatory:
 *         - address (struct sockaddr_un *): Receives the abstract socket address.
 * Returns:
 *     socklen_t: Address length to pass to bind() or connect().
 */
static inline socklen_t createSuSocketAddress(struct sockaddr_un *address) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    address->sun_path[0] = '\0';
    memcpy(address->sun_path + 1, SU_SOCKET_NAME, sizeof(SU_SOCKET_NAME) - 1);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + sizeof(SU_SOCKET_NAME));
}

/**
 * Write the complete buffer, retrying interrupted writes.
 *
 * Parameters:
 *     Mandatory:
 *         - fileDescriptor (int): Destination descriptor.
 *         - buffer (const void *): Bytes to write.
 *         - byteCount (size_t): Number of bytes to write.
 * Returns:
 *     int: 0 on success, -1 when the descriptor fails.
 */
static inline int writeAll(int fileDescriptor, const void *buffer, size_t byteCount) {
    const char *nextByte = buffer;
    size_t bytesWritten = 0;

    while (bytesWritten < byteCount) {
        ssize_t result = write(fileDescriptor, nextByte + bytesWritten,
                               byteCount - bytesWritten);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0)
            return -1;
        bytesWritten += (size_t)result;
    }
    return 0;
}

/**
 * Read the complete buffer, retrying interrupted reads.
 *
 * Parameters:
 *     Mandatory:
 *         - fileDescriptor (int): Source descriptor.
 *         - buffer (void *): Receives exactly byteCount bytes.
 *         - byteCount (size_t): Number of bytes to read.
 * Returns:
 *     int: 0 on success, -1 on EOF or error.
 */
static inline int readAll(int fileDescriptor, void *buffer, size_t byteCount) {
    char *nextByte = buffer;
    size_t bytesRead = 0;

    while (bytesRead < byteCount) {
        ssize_t result = read(fileDescriptor, nextByte + bytesRead,
                              byteCount - bytesRead);
        if (result < 0 && errno == EINTR)
            continue;
        if (result <= 0)
            return -1;
        bytesRead += (size_t)result;
    }
    return 0;
}

#endif
