/*
 * SharedPreferences XML reader for bootstrap.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "bootstrap/prefs.h"
#include "common/app_paths.h"

#include <stdio.h>
#include <string.h>

/* Fixed buffer capacities matching typical Android SharedPreferences XML files. */
#define PREFS_BUFFER_SIZE 65536
#define NEEDLE_BUFFER_SIZE 64

static int isPrefTrue(
    const char *xmlBuffer,
    const char *prefName
);

/**
 * Read optional bootstrap settings from the app SharedPreferences XML file.
 * Missing files leave safe defaults so the su broker still starts.
 *
 * Parameters:
 *     Mandatory:
 *         - prefs (struct BootstrapPrefs *): Output structure populated with settings.
 */
void readBootstrapPrefs(
    struct BootstrapPrefs *prefs
) {
    prefs->suManager[0] = '\0';
    prefs->softReboot = 0;
    prefs->disableModules = 0;

    FILE *prefsFile = fopen(PREFS_PATH, "r");
    if (prefsFile == NULL) {
        return;
    }

    static char xmlBuffer[PREFS_BUFFER_SIZE];
    size_t bytesRead = fread(xmlBuffer, 1, sizeof(xmlBuffer) - 1, prefsFile);
    fclose(prefsFile);
    if (bytesRead == 0) {
        return;
    }
    xmlBuffer[bytesRead] = '\0';

    const char prefix[] = "name=\"su_manager\">";
    char *nameStart = strstr(xmlBuffer, prefix);
    if (nameStart != NULL) {
        nameStart += sizeof(prefix) - 1;
        char *nameEnd = strchr(nameStart, '<');
        if (nameEnd != NULL) {
            size_t nameLength = (size_t)(nameEnd - nameStart);
            if (nameLength < sizeof(prefs->suManager)) {
                memcpy(prefs->suManager, nameStart, nameLength);
                prefs->suManager[nameLength] = '\0';
            }
        }
    }
    prefs->softReboot = isPrefTrue(xmlBuffer, "soft_reboot");
    prefs->disableModules = isPrefTrue(xmlBuffer, "disable_modules");
}

/**
 * Check whether an XML boolean preference entry has value="true".
 *
 * Parameters:
 *     Mandatory:
 *         - xmlBuffer (const char *): Raw SharedPreferences XML text.
 *         - prefName (const char *): Preference attribute name.
 * Returns:
 *     int: 1 when set to true, 0 otherwise.
 */
static int isPrefTrue(
    const char *xmlBuffer,
    const char *prefName
) {
    char needle[NEEDLE_BUFFER_SIZE];
    snprintf(needle, sizeof(needle), "name=\"%s\"", prefName);
    const char *position = strstr(xmlBuffer, needle);
    if (position == NULL) {
        return 0;
    }
    const char *tagEnd = strchr(position, '>');
    const char *valueStr = strstr(position, "value=\"true\"");

    return valueStr != NULL && tagEnd != NULL && valueStr < tagEnd;
}
