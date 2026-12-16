/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
#ifndef _KASUMI_PROCESS_CAMO_H
#define _KASUMI_PROCESS_CAMO_H

#include <linux/sched.h>

struct kasumi_camo_rule;

/* Returns masked comm or NULL. Caller must not free. */
const char *kasumi_camo_get_masked_comm(struct task_struct *task);

/* Returns 1 if the task is a kasumi self-process. */
bool kasumi_camo_is_self_process(const char *comm);

/* Filter /proc/<pid>/comm. Returns 1 if buf was replaced. */
int kasumi_camo_filter_comm(struct task_struct *task,
			    char *buf, size_t buflen);

/* Filter /proc/<pid>/status Name: line. Returns 1 if replaced. */
int kasumi_camo_filter_status_name(struct task_struct *task,
				   char *line, size_t linelen);

/* Rule management */
int kasumi_camo_add_rule(struct kasumi_camo_rule *arg);
int kasumi_camo_del_rule(struct kasumi_camo_rule *arg);

/* Runtime status */
int kasumi_process_camo_rule_count(void);
bool kasumi_process_camo_hook_ready(void);

/* Lifecycle */
int kasumi_process_camo_init(void);
void kasumi_process_camo_sync(void);
void kasumi_process_camo_exit(void);

#endif /* _KASUMI_PROCESS_CAMO_H */
