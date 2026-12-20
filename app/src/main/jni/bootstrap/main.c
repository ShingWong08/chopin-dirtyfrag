/*
 * Bootstrap entry point — runs in init context (uid 0) after kernel module load.
 * Prepares partitions and environment, starts DirtyFrag's su broker, and
 * optionally hands off to a staged KernelSU ksud binary.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "bootstrap/prefs.h"
#include "bootstrap/proc_utils.h"
#include "bootstrap/system_prep.h"
#include "common/app_paths.h"

#include <unistd.h>

/* Installed ksud binary path used for optional soft-reboot after late-load. */
#define KSUD_PATH "/data/adb/ksud"

/* Upper bound waiting for ksud late-load before invoking soft-reboot. */
#define LATE_LOAD_TIMEOUT_SECONDS 60

static void launchOptionalKsud(
    const struct BootstrapPrefs *prefs
);

/**
 * Entry point executed in init context. Starts DirtyFrag's su broker and
 * optionally invokes KernelSU late-load when configured.
 *
 * Returns:
 *     int: 0 when startup completes or su failure is marked, 1 if module cleanup fails.
 */
int main(void) {
    touchMarker("/dev/dfm1");

    struct BootstrapPrefs prefs;
    readBootstrapPrefs(&prefs);

    touchMarker("/dev/dfm2");
    if (adoptZygoteEnv() != 0) {
        touchMarker("/dev/dfmw0");
    }

    touchMarker("/dev/dfm3");
    if (setPartitionsReadOnly() != 0) {
        touchMarker("/dev/dfmw1");
    }

    if (prefs.disableModules) {
        touchMarker("/dev/dfm4");
        if (disableAllModules() != 0) {
            touchMarker("/dev/dfme1");
            return 1;
        }
    }

    touchMarker("/dev/dfm5");
    char *rootdArguments[] = { ROOTD_STAGE_PATH, NULL };
    if (runWithContext(NULL, rootdArguments) != 0) {
        touchMarker("/dev/dfroot-su-failed");
        touchMarker("/dev/dfme2");
        return 0;
    }
    touchMarker("/dev/dfroot-su-ready");
    touchMarker("/dev/dfm6");

    launchOptionalKsud(&prefs);

    return 0;
}

/**
 * Launch optional KernelSU late-load and trigger soft-reboot if requested.
 *
 * Parameters:
 *     Mandatory:
 *         - prefs (const struct BootstrapPrefs *): Loaded app preferences.
 */
static void launchOptionalKsud(
    const struct BootstrapPrefs *prefs
) {
    if (prefs->suManager[0] == '\0' || access(KSUD_STAGE_PATH, X_OK) != 0) {
        return;
    }

    char *lateLoadArguments[] = {
        KSUD_STAGE_PATH, "late-load", "--package-name", (char *)prefs->suManager, NULL,
    };
    if (runWithContext(NULL, lateLoadArguments) != 0 || !prefs->softReboot) {
        return;
    }

    for (int waitedSeconds = 0;
         waitedSeconds < LATE_LOAD_TIMEOUT_SECONDS && isLateLoadRunning();
         waitedSeconds++) {
        sleep(1);
    }

    if (!isLateLoadRunning()) {
        char *softRebootArguments[] = { KSUD_PATH, "soft-reboot", NULL };
        runWithContext("u:r:ksu:s0", softRebootArguments);
    }
}
