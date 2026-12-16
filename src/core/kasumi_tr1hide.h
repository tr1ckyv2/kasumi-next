/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_TR1HIDE_H
#define _KASUMI_TR1HIDE_H

#include <linux/types.h>

/* True while kernel_lkm is loaded and the Tr1Hook hiding defaults are enabled. */
bool kasumi_tr1hide_active(void);

/* True when a loaded module is part of the Tr1Hook/tr1zygisk stack. */
bool kasumi_tr1hide_module_hidden(const char *name);

/* True when a /proc/kallsyms line belongs to a hidden Tr1Hook module. */
bool kasumi_tr1hide_kallsyms_line(const char *line, size_t length);

/* True when a process name belongs to the Tr1Hook/tr1zygisk stack. */
bool kasumi_tr1hide_process_name(const char *comm);

int kasumi_tr1hide_init(void);
void kasumi_tr1hide_exit(void);

#endif /* _KASUMI_TR1HIDE_H */
