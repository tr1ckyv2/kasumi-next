// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
/*
 * Kasumi Next - Tr1Hook/tr1zygisk hiding defaults
 *
 * The kernel_lkm module retires its own /sys/module records. Kasumi Next
 * owns the central hiding view for Tr1Hook only while kernel_lkm is loaded:
 *   - hide the kernel_lkm module from /proc/modules and /proc/kallsyms
 *   - hide the Tr1Hook device, view root and module sysfs paths through the
 *     managed directory-hijack hide rules (also for paths created later)
 *
 * When kernel_lkm is not loaded, every default here stays inactive:
 * no built-in hide rules are created and the proc/process helpers return
 * false. A module notifier enables the defaults on MODULE_STATE_LIVE and
 * tears them down on MODULE_STATE_GOING.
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
#include <linux/mutex.h>
#include <linux/string.h>

#include "kasumi_hide_rules.h"
#include "kasumi_module_guard.h"
#include "kasumi_tr1hide.h"

#define KASUMI_TR1HIDE_MODULE "kernel_lkm"

static const char *const kasumi_tr1hide_modules[] = {
	KASUMI_TR1HIDE_MODULE,
	NULL
};

static const char *const kasumi_tr1hide_processes[] = {
	"gki_linker",
	"tr1hook",
	"tr1hookd",
	KASUMI_TR1HIDE_MODULE,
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

static DEFINE_MUTEX(kasumi_tr1hide_lock);
static bool kasumi_tr1hide_enabled;
#ifdef CONFIG_MODULES
static bool kasumi_tr1hide_notifier_registered;
#endif

bool kasumi_tr1hide_active(void)
{
	return READ_ONCE(kasumi_tr1hide_enabled);
}

static int kasumi_tr1hide_apply_defaults(bool enable)
{
	int i;
	int ret = 0;

	mutex_lock(&kasumi_tr1hide_lock);
	if (READ_ONCE(kasumi_tr1hide_enabled) == enable) {
		mutex_unlock(&kasumi_tr1hide_lock);
		return 0;
	}
	WRITE_ONCE(kasumi_tr1hide_enabled, enable);
	if (enable) {
		for (i = 0; kasumi_tr1hide_paths[i]; i++) {
			int err = kasumi_hide_rules_upsert_builtin(
				kasumi_tr1hide_paths[i], 0);

			if (err && err != -EOPNOTSUPP && err != -EBUSY) {
				pr_warn("kasumi: tr1hook hide path %s unavailable: %d\n",
					kasumi_tr1hide_paths[i], err);
				if (!ret)
					ret = err;
			} else if (err == -EOPNOTSUPP && !ret) {
				ret = err;
			}
		}
	} else {
		for (i = 0; kasumi_tr1hide_paths[i]; i++)
			kasumi_hide_rules_remove_builtin(
				kasumi_tr1hide_paths[i]);
	}
	mutex_unlock(&kasumi_tr1hide_lock);

	if (enable)
		pr_info("Kasumi Next: Tr1Hook hiding active (module=%s, paths=%d)\n",
			KASUMI_TR1HIDE_MODULE, i);
	else
		pr_info("Kasumi Next: Tr1Hook hiding inactive (module=%s not loaded)\n",
			KASUMI_TR1HIDE_MODULE);
	return ret;
}

#ifdef CONFIG_MODULES
static int kasumi_tr1hide_module_notify(struct notifier_block *nb,
					unsigned long action, void *data)
{
	const struct module *mod = data;

	(void)nb;
	if (!mod || strcmp(mod->name, KASUMI_TR1HIDE_MODULE))
		return NOTIFY_DONE;
	if (action == MODULE_STATE_LIVE)
		(void)kasumi_tr1hide_apply_defaults(true);
	else if (action == MODULE_STATE_GOING)
		(void)kasumi_tr1hide_apply_defaults(false);
	return NOTIFY_DONE;
}

static struct notifier_block kasumi_tr1hide_notifier = {
	.notifier_call = kasumi_tr1hide_module_notify,
};
#endif

bool kasumi_tr1hide_module_hidden(const char *name)
{
	int i;

	if (!name || !kasumi_tr1hide_active())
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

	if (!line || !kasumi_tr1hide_active())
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

bool kasumi_tr1hide_process_name(const char *comm)
{
	int i;

	if (!comm || !kasumi_tr1hide_active())
		return false;
	for (i = 0; kasumi_tr1hide_processes[i]; i++) {
		if (strncmp(comm, kasumi_tr1hide_processes[i],
			    TASK_COMM_LEN) == 0)
			return true;
	}
	return false;
}

int kasumi_tr1hide_init(void)
{
#ifdef CONFIG_MODULES
	int ret;
	bool loaded;

	ret = register_module_notifier(&kasumi_tr1hide_notifier);
	if (ret)
		pr_warn("kasumi: tr1hook module notifier unavailable: %d\n",
			ret);
	else
		kasumi_tr1hide_notifier_registered = true;

	loaded = kasumi_module_guard_is_loaded(KASUMI_TR1HIDE_MODULE);
	if (loaded)
		return kasumi_tr1hide_apply_defaults(true);
#endif

	mutex_lock(&kasumi_tr1hide_lock);
	if (!READ_ONCE(kasumi_tr1hide_enabled))
		pr_info("Kasumi Next: Tr1Hook hiding inactive (module=%s not loaded)\n",
			KASUMI_TR1HIDE_MODULE);
	mutex_unlock(&kasumi_tr1hide_lock);
	return 0;
}

void kasumi_tr1hide_exit(void)
{
#ifdef CONFIG_MODULES
	if (kasumi_tr1hide_notifier_registered) {
		unregister_module_notifier(&kasumi_tr1hide_notifier);
		kasumi_tr1hide_notifier_registered = false;
	}
#endif
	(void)kasumi_tr1hide_apply_defaults(false);
	pr_info("Kasumi Next: Tr1Hook hiding exited\n");
}
