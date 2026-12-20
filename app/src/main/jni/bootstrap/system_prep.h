/*
 * System environment, block-device protection, and module recovery helpers.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef DIRTYFRAG_BOOTSTRAP_SYSTEM_PREP_H
#define DIRTYFRAG_BOOTSTRAP_SYSTEM_PREP_H

int adoptZygoteEnv(void);
int setPartitionsReadOnly(void);
int disableAllModules(void);

#endif
