/*
 * Allowlist and package verification interface for rootd.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_ROOTD_AUTH_H
#define DIRTYFRAG_ROOTD_AUTH_H

#include <sys/types.h>

int isUidAllowed(
    uid_t requestedUid
);

#endif
