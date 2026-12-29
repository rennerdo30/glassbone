/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The switches of Windows' features (see nt_feature.c).
 */
#ifndef GLASSBONE_NT_FEATURE_H
#define GLASSBONE_NT_FEATURE_H

#include "nt_abi.h"

/* The registry is there: reads the switches and tells programs that there are some */
void gb_feat_boot(void);
void gb_feat_exit(void);

/* SystemFeatureConfigurationInformation, ...SectionInformation and SystemFeatureUsageSubscriptionInformation */
bool gb_feat_has_class(u32 info_class);
/* The arguments of NtQuerySystemInformationEx */
NTSTATUS gb_feat_query_user(const u64 *a);
/* The arguments of NtSetSystemInformation */
NTSTATUS gb_feat_set_user(const u64 *a);

#endif /* GLASSBONE_NT_FEATURE_H */
