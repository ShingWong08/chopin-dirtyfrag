/*
 * Client-side stdin/stdout/stderr relay interface for su.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_SU_RELAY_H
#define DIRTYFRAG_SU_RELAY_H

int relaySession(
    int clientFd
);

#endif
