/*
 * Command-line argument parsing for the DirtyFrag su client.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "su/cli.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Version text printed for -v/--version and -V queries. */
#define SU_VERSION_TEXT "dirtyfrag-su\n"
#define SU_VERSION_CODE_TEXT "1\n"

/* Compatibility flags accepted as no-ops in rootd's global mount namespace. */
static const char *const IGNORED_FLAGS[] = {
    "--mount-master",
    "-mm",
    "-M",
    "-",
    "-l",
    "--login",
    "-m",
    "-p",
    "--preserve-environment",
};

static int finishCommandParse(
    struct SuCliOptions *options,
    char **arguments,
    int startIndex,
    int argumentCount
);
static int appendCommandTokens(
    char *commandBuffer,
    size_t commandBufferSize,
    char **arguments,
    int startIndex,
    int argumentCount
);
static int isFlagInList(
    const char *flag,
    const char *const flagList[],
    size_t flagCount
);
static int isAllDigits(
    const char *text
);
static int printUsage(
    const char *programName
);

/**
 * Parse standard Android su flags and extract an optional command string.
 *
 * Parameters:
 *     Mandatory:
 *         - argumentCount (int): Number of CLI arguments.
 *         - arguments (char **): CLI argument vector.
 *         - options (struct SuCliOptions *): Receives parsed mode, command, or exit code.
 * Returns:
 *     int: PARSE_RUN to connect to rootd, or PARSE_EXIT to return immediately.
 */
int parseSuArguments(
    int argumentCount,
    char **arguments,
    struct SuCliOptions *options
) {
    const size_t ignoredFlagCount = sizeof(IGNORED_FLAGS) / sizeof(IGNORED_FLAGS[0]);
    options->isInteractive = 1;
    options->immediateExitCode = 0;
    options->commandBuffer[0] = '\0';
    int hasTargetUser = 0;

    for (int argIndex = 1; argIndex < argumentCount; argIndex++) {
        const char *currentArg = arguments[argIndex];

        if (strcmp(currentArg, "-h") == 0 || strcmp(currentArg, "--help") == 0) {
            options->immediateExitCode = printUsage(arguments[0]);
            return PARSE_EXIT;
        }
        if (strcmp(currentArg, "-v") == 0 || strcmp(currentArg, "--version") == 0) {
            writeAll(STDOUT_FILENO, SU_VERSION_TEXT, sizeof(SU_VERSION_TEXT) - 1);
            return PARSE_EXIT;
        }
        if (strcmp(currentArg, "-V") == 0) {
            writeAll(STDOUT_FILENO, SU_VERSION_CODE_TEXT, sizeof(SU_VERSION_CODE_TEXT) - 1);
            return PARSE_EXIT;
        }
        if (isFlagInList(currentArg, IGNORED_FLAGS, ignoredFlagCount)) {
            continue;
        }
        if (strcmp(currentArg, "-s") == 0 || strcmp(currentArg, "--shell") == 0) {
            if (argIndex + 1 >= argumentCount) {
                options->immediateExitCode = printUsage(arguments[0]);
                return PARSE_EXIT;
            }
            argIndex++;
            continue;
        }
        if (strcmp(currentArg, "-c") == 0 || strcmp(currentArg, "--command") == 0) {
            if (argIndex + 1 >= argumentCount) {
                options->immediateExitCode = printUsage(arguments[0]);
                return PARSE_EXIT;
            }
            return finishCommandParse(options, arguments, argIndex + 1, argumentCount);
        }
        if (strcmp(currentArg, "--") == 0) {
            if (argIndex + 1 < argumentCount) {
                return finishCommandParse(options, arguments, argIndex + 1, argumentCount);
            }
            return PARSE_RUN;
        }
        if (currentArg[0] == '-') {
            options->immediateExitCode = printUsage(arguments[0]);
            return PARSE_EXIT;
        }

        if (!hasTargetUser) {
            hasTargetUser = 1;
            if (strcmp(currentArg, "0") == 0 || strcmp(currentArg, "root") == 0) {
                continue;
            }
            if (isAllDigits(currentArg)) {
                dprintf(STDERR_FILENO, "su: only uid 0 (root) is supported\n");
                options->immediateExitCode = EXIT_BAD_USAGE;
                return PARSE_EXIT;
            }
        }

        if (strcmp(currentArg, "sh") == 0 || strcmp(currentArg, "/system/bin/sh") == 0) {
            if (argIndex + 1 >= argumentCount) {
                return PARSE_RUN;
            }
            if (strcmp(arguments[argIndex + 1], "-c") == 0 &&
                argIndex + 2 < argumentCount) {
                return finishCommandParse(options, arguments, argIndex + 2, argumentCount);
            }
        }

        return finishCommandParse(options, arguments, argIndex, argumentCount);
    }

    return PARSE_RUN;
}

/**
 * Copy remaining tokens into options->commandBuffer and switch to non-interactive mode.
 *
 * Parameters:
 *     Mandatory:
 *         - options (struct SuCliOptions *): Output options structure.
 *         - arguments (char **): CLI argument vector.
 *         - startIndex (int): First token index to copy.
 *         - argumentCount (int): Total entries in arguments.
 * Returns:
 *     int: PARSE_RUN on success, or PARSE_EXIT with EXIT_BAD_USAGE if too long.
 */
static int finishCommandParse(
    struct SuCliOptions *options,
    char **arguments,
    int startIndex,
    int argumentCount
) {
    if (appendCommandTokens(
            options->commandBuffer,
            sizeof(options->commandBuffer),
            arguments,
            startIndex,
            argumentCount
        ) != 0) {
        dprintf(STDERR_FILENO, "su: command is too long\n");
        options->immediateExitCode = EXIT_BAD_USAGE;
        return PARSE_EXIT;
    }
    options->isInteractive = 0;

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
 * Check whether flag matches any entry in flagList.
 *
 * Parameters:
 *     Mandatory:
 *         - flag (const char *): Argument string to test.
 *         - flagList (const char *const []): Candidate flag strings.
 *         - flagCount (size_t): Number of entries in flagList.
 * Returns:
 *     int: 1 when matched, 0 otherwise.
 */
static int isFlagInList(
    const char *flag,
    const char *const flagList[],
    size_t flagCount
) {
    for (size_t flagIndex = 0; flagIndex < flagCount; flagIndex++) {
        if (strcmp(flag, flagList[flagIndex]) == 0) {
            return 1;
        }
    }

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
