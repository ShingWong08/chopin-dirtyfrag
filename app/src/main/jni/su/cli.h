/*
 * Command-line parser interface for the DirtyFrag su client.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_SU_CLI_H
#define DIRTYFRAG_SU_CLI_H

#include "common/su_protocol.h"

/* Process exit codes reported by the su client. */
#define EXIT_TRANSPORT_ERROR 1
#define EXIT_BAD_USAGE 2

/* Return codes for parseSuArguments(). */
#define PARSE_RUN 0
#define PARSE_EXIT 1

struct SuCliOptions {
    char commandBuffer[SU_MAX_COMMAND_SIZE + 1];
    int isInteractive;
    int immediateExitCode;
};

int parseSuArguments(
    int argumentCount,
    char **arguments,
    struct SuCliOptions *options
);

#endif
