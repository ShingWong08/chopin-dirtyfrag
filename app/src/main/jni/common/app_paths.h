/*
 * Shared device-protected storage paths and shell identity constants.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_APP_PATHS_H
#define DIRTYFRAG_APP_PATHS_H

/* Device-protected storage directory for the DirtyFrag Android package. */
#define APP_DE_DIR "/data/user_de/0/dev.shingwong08.dirtyfrag.chopin"

/* Staged native executables copied from nativeLibraryDir by BinaryStager.kt. */
#define KSUD_STAGE_PATH APP_DE_DIR "/ksud"
#define ROOTD_STAGE_PATH APP_DE_DIR "/rootd"
#define SU_STAGE_PATH APP_DE_DIR "/su"

/* SharedPreferences XML and root allowlist read by bootstrap and rootd. */
#define PREFS_PATH APP_DE_DIR "/shared_prefs/dirtyfrag.xml"
#define ALLOWLIST_PATH APP_DE_DIR "/files/root-allowlist.txt"

/* Diagnostic log written by rootd and read back on failure by StatusController. */
#define ROOTD_LOG_PATH "/data/local/tmp/dirtyfrag-rootd.log"

/* ADB shell identity matching RootGrantStore.kt. */
#define SHELL_UID 2000
#define SHELL_PACKAGE "@shell"

#endif
