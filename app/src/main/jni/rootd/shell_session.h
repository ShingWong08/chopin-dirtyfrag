/*
 * Client request handling and root shell relay interface for rootd.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_ROOTD_SHELL_SESSION_H
#define DIRTYFRAG_ROOTD_SHELL_SESSION_H

void handleClient(
    int clientFd
);

#endif
