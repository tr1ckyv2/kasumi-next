// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - Tr1Hook/tr1zygisk hiding defaults
 *
 * The kernel_lkm module retires its own /sys/module records. Kasumi Next
 * owns the central hiding view for Tr1Hook:
 *   - hide the kernel_lkm module from /proc/modules and /proc/kallsyms
 *   - hide the Tr1Hook device, view root and module sysfs paths through the
 *     managed directory-hijack hide rules (also for paths created later)
 *
 * The managed hide rules use flags=0, so they follow the ordinary hide
 * policy: paths are hidden from non-privileged/app readers while Kasumi Next
 * is enabled. Privileged processes (UID 0), the Kasumi control caller and
 * the daemon keep the real entries so the Tr1Hook broker can open
 * /dev/gki_linker and manage the view root. Use KSM_RULE_BYPASS_POLICY when
 * hiding from every observer is required.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>

#include "kasumi_hide_rules.h"
#include "kasumi_tr1hide.h"

static const char *const kasumi_tr1hide_modules[] = {
	"kernel_lkm",
	NULL
};

static const char *const kasumi_tr1hide_paths[] = {
	"/dev/gki_linker",
	"/sys/class/misc/gki_linker",
	"/sys/module/kernel_lkm",
	"/data/adb/gki_linker",
	"/data/adb/gki_linker/views",
	NULL
};

bool kasumi_tr1hide_module_hidden(const char *name)
{
	int i;

	if (!name)
		return false;
	for (i = 0; kasumi_tr1hide_modules[i]; i++) {
		if (!strcmp(name, kasumi_tr1hide_modules[i]))
			return true;
	}
	return false;
}

bool kasumi_tr1hide_kallsyms_line(const char *line, size_t length)
{
	int i;

	if (!line)
		return false;
	for (i = 0; kasumi_tr1hide_modules[i]; i++) {
		size_t name_len = strlen(kasumi_tr1hide_modules[i]);
		size_t expected_len = 2 + name_len + 2; /* "\t[" + name + "]\n" */
		size_t start;

		if (length < expected_len)
			continue;
		start = length - expected_len;
		if (line[start] != '\t' || line[start + 1] != '[' ||
		    line[length - 2] != ']' || line[length - 1] != '\n')
			continue;
		if (!strncmp(line + start + 2, kasumi_tr1hide_modules[i],
			     name_len))
			return true;
	}
	return false;
}

int kasumi_tr1hide_init(void)
{
	int i;
	int ret = 0;

	for (i = 0; kasumi_tr1hide_paths[i]; i++) {
		int err = kasumi_hide_rules_upsert_builtin(
			kasumi_tr1hide_paths[i], 0);

		if (err && err != -EOPNOTSUPP && err != -EBUSY)
			pr_warn("kasumi: tr1hook hide path %s unavailable: %d\n",
				kasumi_tr1hide_paths[i], err);
		if (err == -EOPNOTSUPP)
			ret = err;
	}
	pr_info("Kasumi Next: Tr1Hook hiding active (module=kernel_lkm, paths=%d)\n",
		i);
	return ret;
}

void kasumi_tr1hide_exit(void)
{
	/* Built-in hide rules are cleared by kasumi_hide_rules_stop(). */
	pr_info("Kasumi Next: Tr1Hook hiding exited\n");
}
