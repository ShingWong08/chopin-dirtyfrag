/*
 * SharedPreferences XML reader interface for bootstrap.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_BOOTSTRAP_PREFS_H
#define DIRTYFRAG_BOOTSTRAP_PREFS_H

/* Capacity matching Android package name limits. */
#define SU_MANAGER_BUFFER_SIZE 256

struct BootstrapPrefs {
    char suManager[SU_MANAGER_BUFFER_SIZE];
    int softReboot;
    int disableModules;
};

void readBootstrapPrefs(
    struct BootstrapPrefs *prefs
);

#endif
