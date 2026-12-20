/*
 * Wire protocol shared by the DirtyFrag su broker and su client.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_SU_PROTOCOL_H
#define DIRTYFRAG_SU_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/un.h>

/* Abstract Unix socket name where rootd accepts su connections. */
#define SU_SOCKET_NAME "dirtyfrag-su"
/* Protocol magic rejecting peers that do not speak DirtyFrag's su wire format. */
#define SU_REQUEST_MAGIC 0x43525356u
/* Bounds command allocations while accommodating typical shell one-liners. */
#define SU_MAX_COMMAND_SIZE 32768u
/* Requests an interactive shell; otherwise commandLength selects sh -c. */
#define SU_FLAG_INTERACTIVE 1u
/* Largest payload per stdout/stderr frame. */
#define SU_MAX_FRAME_SIZE 8192u
/* Frame types carried in SuFrameHeader.type from broker to client. */
#define SU_FRAME_EXIT 0u
#define SU_FRAME_STDOUT 1u
#define SU_FRAME_STDERR 2u
/* Single-byte authorization reply sent before reading the request header. */
#define SU_AUTH_ALLOWED 0u
#define SU_AUTH_DENIED 1u

struct SuRequest {
    uint32_t magic;
    uint32_t flags;
    uint32_t commandLength;
};

_Static_assert(sizeof(struct SuRequest) == 12, "SuRequest must stay 12 bytes");

struct SuFrameHeader {
    uint8_t type;
    uint8_t reserved[3];
    uint32_t length;
};

_Static_assert(sizeof(struct SuFrameHeader) == 8, "SuFrameHeader must stay 8 bytes");

enum SuFrameReadError {
    SU_READ_OK = 0,
    SU_READ_CLOSED,
    SU_READ_INVALID_EXIT,
    SU_READ_MISSING_EXIT,
    SU_READ_UNKNOWN_TYPE,
    SU_READ_INVALID_LENGTH,
    SU_READ_INCOMPLETE,
};

socklen_t createSuSocketAddress(
    struct sockaddr_un *address
);
int writeAll(
    int fileDescriptor,
    const void *buffer,
    size_t byteCount
);
int readAll(
    int fileDescriptor,
    void *buffer,
    size_t byteCount
);
int sendSuFrame(
    int clientFd,
    uint8_t frameType,
    const void *payload,
    size_t byteCount
);
int sendSuExitStatus(
    int clientFd,
    int exitStatus
);
enum SuFrameReadError readSuFrame(
    int clientFd,
    char *frameBuffer,
    size_t bufferSize,
    uint8_t *frameType,
    size_t *byteCount,
    int *exitStatus
);

#endif
