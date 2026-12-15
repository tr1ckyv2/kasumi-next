// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal built-in driver for the first boot test on a non-GKI kernel.
 * It only proves that an in-tree driver initcall runs. It does not touch
 * filesystems, Hosts, or KernelSU.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

static int __init kasumi_boot_smoke_init(void)
{
	pr_info("Kasumi Next: built-in boot smoke driver initialized\n");
	return 0;
}

static void __exit kasumi_boot_smoke_exit(void)
{
	pr_info("Kasumi Next: built-in boot smoke driver removed\n");
}

module_init(kasumi_boot_smoke_init);
module_exit(kasumi_boot_smoke_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kasumi Next built-in boot smoke test");
