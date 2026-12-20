/*
 * Framing and reliable descriptor I/O for DirtyFrag's su wire protocol.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "common/su_protocol.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

/**
 * Populate an AF_UNIX address for the broker's abstract socket.
 *
 * Parameters:
 *     Mandatory:
 *         - address (struct sockaddr_un *): Receives the abstract socket address.
 * Returns:
 *     socklen_t: Address length to pass to bind() or connect().
 */
socklen_t createSuSocketAddress(
    struct sockaddr_un *address
) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    address->sun_path[0] = '\0';
    memcpy(address->sun_path + 1, SU_SOCKET_NAME, sizeof(SU_SOCKET_NAME) - 1);

    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + sizeof(SU_SOCKET_NAME));
}

/**
 * Write the full buffer to a descriptor, retrying interrupted writes.
 *
 * Parameters:
 *     Mandatory:
 *         - fileDescriptor (int): Destination descriptor.
 *         - buffer (const void *): Bytes to write.
 *         - byteCount (size_t): Number of bytes to write.
 * Returns:
 *     int: 0 on success, -1 when the descriptor fails.
 */
int writeAll(
    int fileDescriptor,
    const void *buffer,
    size_t byteCount
) {
    const char *nextByte = buffer;
    size_t bytesWritten = 0;

    while (bytesWritten < byteCount) {
        ssize_t result = write(
            fileDescriptor,
            nextByte + bytesWritten,
            byteCount - bytesWritten
        );
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result <= 0) {
            return -1;
        }
        bytesWritten += (size_t)result;
    }

    return 0;
}

/**
 * Read exactly byteCount bytes from a descriptor, retrying interrupted reads.
 *
 * Parameters:
 *     Mandatory:
 *         - fileDescriptor (int): Source descriptor.
 *         - buffer (void *): Receives exactly byteCount bytes.
 *         - byteCount (size_t): Number of bytes to read.
 * Returns:
 *     int: 0 on success, -1 on EOF or error.
 */
int readAll(
    int fileDescriptor,
    void *buffer,
    size_t byteCount
) {
    char *nextByte = buffer;
    size_t bytesRead = 0;

    while (bytesRead < byteCount) {
        ssize_t result = read(
            fileDescriptor,
            nextByte + bytesRead,
            byteCount - bytesRead
        );
        if (result < 0 && errno == EINTR) {
            continue;
        }
        if (result <= 0) {
            return -1;
        }
        bytesRead += (size_t)result;
    }

    return 0;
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
int sendSuFrame(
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
int sendSuExitStatus(
    int clientFd,
    int exitStatus
) {
    int32_t statusValue = (int32_t)exitStatus;

    return sendSuFrame(clientFd, SU_FRAME_EXIT, &statusValue, sizeof(statusValue));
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
 *     enum SuFrameReadError: SU_READ_OK on success, or the specific protocol error.
 */
enum SuFrameReadError readSuFrame(
    int clientFd,
    char *frameBuffer,
    size_t bufferSize,
    uint8_t *frameType,
    size_t *byteCount,
    int *exitStatus
) {
    struct SuFrameHeader header;
    if (readAll(clientFd, &header, sizeof(header)) != 0) {
        return SU_READ_CLOSED;
    }

    if (header.type == SU_FRAME_EXIT) {
        int32_t statusValue = 1;
        if (header.length != sizeof(statusValue)) {
            return SU_READ_INVALID_EXIT;
        }
        if (readAll(clientFd, &statusValue, sizeof(statusValue)) != 0) {
            return SU_READ_MISSING_EXIT;
        }
        *frameType = SU_FRAME_EXIT;
        *byteCount = 0;
        *exitStatus = statusValue;
        return SU_READ_OK;
    }

    if (header.type != SU_FRAME_STDOUT && header.type != SU_FRAME_STDERR) {
        return SU_READ_UNKNOWN_TYPE;
    }
    if (header.length == 0 || header.length > bufferSize) {
        return SU_READ_INVALID_LENGTH;
    }
    if (readAll(clientFd, frameBuffer, header.length) != 0) {
        return SU_READ_INCOMPLETE;
    }

    *frameType = header.type;
    *byteCount = header.length;

    return SU_READ_OK;
}
