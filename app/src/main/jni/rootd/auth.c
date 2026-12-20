/*
 * Allowlist and Android packages.list verification for rootd.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rootd/auth.h"
#include "common/app_paths.h"
#include "rootd/daemon_log.h"

#include <stdio.h>
#include <string.h>

/* Android package UID registry checked on every non-shell root request. */
#define PACKAGES_LIST_PATH "/data/system/packages.list"

/* Fixed buffer capacities matching packages.list and allowlist line lengths. */
#define PACKAGE_NAME_SIZE 256
#define PACKAGES_LINE_SIZE 2048
#define ALLOWLIST_LINE_SIZE 320

static int isPackageRegistered(
    uid_t requestedUid,
    const char *packageName
);

/**
 * Verify whether a peer UID is allowed by the current allowlist file.
 * Re-reads the file per connection so UI grant changes take effect immediately.
 *
 * Parameters:
 *     Mandatory:
 *         - requestedUid (uid_t): Peer UID from SO_PEERCRED.
 * Returns:
 *     int: 1 if allowed, 0 otherwise.
 */
int isUidAllowed(
    uid_t requestedUid
) {
    FILE *allowlistFile = fopen(ALLOWLIST_PATH, "r");
    if (allowlistFile == NULL) {
        logFailure("open root allowlist");
        return 0;
    }

    char line[ALLOWLIST_LINE_SIZE];
    char allowedPackage[PACKAGE_NAME_SIZE];
    unsigned long allowedUid = 0;
    int isAllowed = 0;
    while (fgets(line, sizeof(line), allowlistFile) != NULL) {
        if (sscanf(line, "%lu %255s", &allowedUid, allowedPackage) != 2) {
            continue;
        }
        if (allowedUid != (unsigned long)requestedUid) {
            continue;
        }
        if (requestedUid == SHELL_UID && strcmp(allowedPackage, SHELL_PACKAGE) == 0) {
            isAllowed = 1;
            break;
        }
        if (isPackageRegistered(requestedUid, allowedPackage)) {
            isAllowed = 1;
            break;
        }
    }
    fclose(allowlistFile);

    return isAllowed;
}

/**
 * Confirm that packages.list still maps packageName to requestedUid.
 *
 * Parameters:
 *     Mandatory:
 *         - requestedUid (uid_t): Peer UID from SO_PEERCRED.
 *         - packageName (const char *): Package listed in the allowlist.
 * Returns:
 *     int: 1 when the UID/package pair is active, 0 otherwise.
 */
static int isPackageRegistered(
    uid_t requestedUid,
    const char *packageName
) {
    FILE *packagesFile = fopen(PACKAGES_LIST_PATH, "r");
    if (packagesFile == NULL) {
        return 0;
    }

    char line[PACKAGES_LINE_SIZE];
    char registeredPackage[PACKAGE_NAME_SIZE];
    unsigned long registeredUid = 0;
    int isRegistered = 0;
    while (fgets(line, sizeof(line), packagesFile) != NULL) {
        if (sscanf(line, "%255s %lu", registeredPackage, &registeredUid) != 2) {
            continue;
        }
        if (registeredUid == (unsigned long)requestedUid &&
            strcmp(registeredPackage, packageName) == 0) {
            isRegistered = 1;
            break;
        }
    }
    fclose(packagesFile);

    return isRegistered;
}
