/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_PROPERTY_SPOOF_H
#define _KASUMI_PROPERTY_SPOOF_H

#include <linux/types.h>
#include <linux/utsname.h>

/* Property constants - must match kasumi_uapi.h */
#ifndef KSM_PROP_NAME_MAX
#define KSM_PROP_NAME_MAX   128
#endif
#ifndef KSM_PROP_VALUE_MAX
#define KSM_PROP_VALUE_MAX  92
#endif
#ifndef KSM_CMDLINE_MAX
#define KSM_CMDLINE_MAX 2048
#endif
#ifndef KSM_PROP_FLAG_PREFIX
#define KSM_PROP_FLAG_PREFIX 0x02
#endif

struct kasumi_uname_override;

struct kasumi_property_spoof_status {
	int property_rules;
	bool property_enabled;
	bool uname_enabled;
	bool cmdline_enabled;
	bool uname_hook;
};

void kasumi_property_spoof_get_status(struct kasumi_property_spoof_status *status);

/* Property spoofing */
const char *kasumi_prop_get_spoofed(const char *name);
int kasumi_prop_get_prefix_match(const char *name, char *out,
				 size_t outlen);
int kasumi_prop_add_rule(const char *name, const char *value, u32 flags);
int kasumi_prop_del_rule(const char *name);

/* Uname spoofing */
int kasumi_uname_apply_override(struct new_utsname *name);
int kasumi_uname_set_override(struct kasumi_uname_override *arg);
int kasumi_uname_set_enabled(bool enabled);

/* Cmdline spoofing */
const char *kasumi_cmdline_get_override(size_t *len);
int kasumi_cmdline_set_override(const char *value, u32 flags);

/* Lifecycle */
int kasumi_property_spoof_init(void);
void kasumi_property_spoof_exit(void);

#endif /* _KASUMI_PROPERTY_SPOOF_H */
