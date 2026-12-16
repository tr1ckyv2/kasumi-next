# Kasumi Next — New Hiding & Evasion Subsystems

This documents the six subsystems ported/inspired by NoMount Suite and
ZeroMount, integrated into kasumi-next.

## Modules

| Module | Source | Purpose |
|--------|--------|---------|
| Process Camouflage | `src/core/kasumi_process_camo.[ch]` | Mask kasumi process comm as a kernel worker |
| statx Override | `src/hooks/kasumi_statx_hook.[ch]` | Clear `STATX_ATTR_MOUNT_ROOT` to defeat reconciliation detection |
| Property Spoofing | `src/core/kasumi_property_spoof.[ch]` | Spoof `ro.debuggable`, uname, `/proc/cmdline` |
| d_path Cleanup | `src/core/kasumi_dpath_clean.[ch]` | Clean `/proc/PID/maps`, fd symlinks, map_files |
| Whiteout | `src/core/kasumi_whiteout.[ch]` | Make selected paths ignore module files |
| Conflict Resolver | `src/core/kasumi_conflict_resolver.[ch]` | Detect and shadow overlapping rules |

## Feature Flags (UAPI)

```c
KSM_FEATURE_PROCESS_CAMO   (1U << 17)
KSM_FEATURE_PROPERTY_SPOOF (1U << 18)
KSM_FEATURE_UNAME_SPOOF    (1U << 19)
KSM_FEATURE_CMDLINE_SPOOF  (1U << 20)
KSM_FEATURE_WHITEOUT       (1U << 21)
KSM_FEATURE_STATX_OVERRIDE (1U << 22)
KSM_FEATURE_DPATH_CLEAN    (1U << 23)
```

## New IOCTLs

| IOCTL | Nr | Description |
|-------|----|-------------|
| `KSM_IOC_SET_CAMO_RULE` | 38 | Add process camouflage rule |
| `KSM_IOC_DEL_CAMO_RULE` | 39 | Delete process camouflage rule |
| `KSM_IOC_SET_UNAME` | 55 | Set uname override |
| `KSM_IOC_SET_CMDLINE` | 56 | Set /proc/cmdline override |
| `KSM_IOC_SET_PROPERTY_RULE` | 57 | Add property spoof rule |
| `KSM_IOC_DEL_PROPERTY_RULE` | 58 | Delete property spoof rule |
| `KSM_IOC_ADD_WHITEOUT` | 59 | Add whiteout path |
| `KSM_IOC_DEL_WHITEOUT` | 60 | Delete whiteout path |
| `KSM_IOC_SET_STATX_POLICY` | 61 | statx bit clear mask |

## UAPI structs (append to src/include/kasumi_uapi.h before #endif)

```c
#define KSM_FEATURE_PROCESS_CAMO   (1U << 17)
#define KSM_FEATURE_PROPERTY_SPOOF (1U << 18)
#define KSM_FEATURE_UNAME_SPOOF    (1U << 19)
#define KSM_FEATURE_CMDLINE_SPOOF  (1U << 20)
#define KSM_FEATURE_WHITEOUT       (1U << 21)
#define KSM_FEATURE_STATX_OVERRIDE (1U << 22)
#define KSM_FEATURE_DPATH_CLEAN    (1U << 23)

#define KSM_CAMO_COMM_MAX 16

struct kasumi_camo_rule {
    __u32 flags;
    __s32 target_uid;
    char original_comm[KSM_CAMO_COMM_MAX];
    char masked_comm[KSM_CAMO_COMM_MAX];
    __u32 reserved[4];
};

#define KSM_PROP_NAME_MAX 128
#define KSM_PROP_VALUE_MAX 92
#define KSM_PROP_FLAG_EXACT  0x01
#define KSM_PROP_FLAG_PREFIX 0x02

struct kasumi_property_rule {
    __u32 flags;
    __u32 reserved;
    char name[KSM_PROP_NAME_MAX];
    char value[KSM_PROP_VALUE_MAX];
};

#define KSM_UTS_FIELD_MAX 65
#define KSM_UTS_SYSNAME  (1U << 0)
#define KSM_UTS_NODENAME (1U << 1)
#define KSM_UTS_RELEASE  (1U << 2)
#define KSM_UTS_VERSION  (1U << 3)
#define KSM_UTS_MACHINE  (1U << 4)

struct kasumi_uname_override {
    __u32 flags;
    __u32 reserved;
    char sysname[KSM_UTS_FIELD_MAX];
    char nodename[KSM_UTS_FIELD_MAX];
    char release[KSM_UTS_FIELD_MAX];
    char version[KSM_UTS_FIELD_MAX];
    char machine[KSM_UTS_FIELD_MAX];
};

#define KSM_CMDLINE_MAX 2048

struct kasumi_cmdline_override {
    __u32 flags;
    __u32 length;
    char value[KSM_CMDLINE_MAX];
};

#define KSM_RULE_TYPE_WHITEOUT 0x10

#define KSM_STATX_CLEAR_MOUNT_ROOT  (1U << 0)
#define KSM_STATX_CLEAR_MOUNT_POINT (1U << 1)

#define KSM_CONFLICT_OVERLAPPING_RULE 4

#define KSM_IOC_SET_CAMO_RULE     _IOW(KSM_IOC_MAGIC, 38, struct kasumi_camo_rule)
#define KSM_IOC_DEL_CAMO_RULE     _IOW(KSM_IOC_MAGIC, 39, struct kasumi_camo_rule)
#define KSM_IOC_SET_UNAME         _IOW(KSM_IOC_MAGIC, 55, struct kasumi_uname_override)
#define KSM_IOC_SET_CMDLINE       _IOW(KSM_IOC_MAGIC, 56, struct kasumi_cmdline_override)
#define KSM_IOC_SET_PROPERTY_RULE _IOW(KSM_IOC_MAGIC, 57, struct kasumi_property_rule)
#define KSM_IOC_DEL_PROPERTY_RULE _IOW(KSM_IOC_MAGIC, 58, struct kasumi_property_rule)
#define KSM_IOC_ADD_WHITEOUT      _IOW(KSM_IOC_MAGIC, 59, struct kasumi_syscall_arg)
#define KSM_IOC_DEL_WHITEOUT      _IOW(KSM_IOC_MAGIC, 60, struct kasumi_syscall_arg)
#define KSM_IOC_SET_STATX_POLICY  _IOW(KSM_IOC_MAGIC, 61, __u32)
```

## Makefile

Add to `src/Makefile`:

```make
kasumi-y += core/kasumi_process_camo.o
kasumi-y += core/kasumi_property_spoof.o
kasumi-y += core/kasumi_dpath_clean.o
kasumi-y += core/kasumi_whiteout.o
kasumi-y += core/kasumi_conflict_resolver.o
kasumi-y += hooks/kasumi_statx_hook.o
```

## Module init order

```
1. kasumi_whiteout_init()
2. kasumi_conflict_resolver_init()
3. kasumi_statx_hook_init()          (non-fatal if unavailable)
4. kasumi_process_camo_init()
5. kasumi_property_spoof_init()
6. kasumi_dpath_clean_init()
```

Exit in reverse order.

## VFS hook integration points

- **Lookup**: call `kasumi_whiteout_should_skip()` before redirect rules.
- **d_path return probe**: call `kasumi_dpath_postprocess()`.
- **/proc/<pid>/comm**: use `kasumi_camo_filter_comm()`.
- **/proc/<pid>/status**: use `kasumi_camo_filter_status_name()`.
- **/proc/cmdline**: use `kasumi_cmdline_get_override()`.
- **/proc/<pid>/maps pathname**: use `kasumi_dpath_filter_maps_pathname()`.
- **Rule add**: use `kasumi_conflict_resolve_and_add()`.
- **Rule del**: call `kasumi_conflict_on_rule_removed()`.

## Detection coverage

| Detection vector | Covered by |
|------------------|-----------|
| `statx(STATX_ATTR_MOUNT_ROOT)` reconciliation | statx Override |
| `/proc/self/comm` scan | Process Camouflage |
| `/proc/self/status` Name field | Process Camouflage |
| `uname -r` release check | Property Spoofing |
| `/proc/cmdline` check | Property Spoofing |
| `ro.debuggable` check | Property Spoofing |
| `/proc/self/maps` pathname leak | d_path Cleanup |
| `/proc/self/fd/N` readlink leak | d_path Cleanup |
| `/proc/self/map_files/` readlink | d_path Cleanup |
| Module mount table entries | Whiteout |
| Overlapping module rules | Conflict Resolver |

## Tr1Hook/tr1zygisk hiding defaults

`kernel_lkm` retires its own `/sys/module/kernel_lkm` tree during module init
through `kernel_lkm/src/module_sysfs.c`. Kasumi Next owns the central hiding view
for the rest of the Tr1Hook stack, but only while `kernel_lkm` is loaded.
`kasumi_tr1hide.c` watches module load/unload events; when `kernel_lkm` is not
loaded, the proc filters, built-in hide rules and process-name defaults are
inactive and register nothing.

- `/proc/modules` and `/proc/kallsyms` entries for `kernel_lkm` are filtered by
  `src/core/kasumi_tr1hide.c` through the native `seq_file` adapter.
- Managed hide rules cover `/dev/gki_linker`, `/sys/class/misc/gki_linker`,
  `/sys/module/kernel_lkm`, `/data/adb/gki_linker` and
  `/data/adb/gki_linker/views`. Rules created before a path exists are bound
  when the path appears and are preserved across user `CLEAR_ALL`; deleting a
  built-in rule returns `-EPERM`.
- Process camouflage also treats `gki_linker`, `tr1hook`, `tr1hookd` and
  `kernel_lkm` process names as self-processes when the process camouflage
  feature is enabled.

All of these defaults require Kasumi Next to be enabled and `kernel_lkm` to be
loaded. Losing `kernel_lkm` removes the built-in hide rules and disables the
proc and process-name filters. The module,
kallsyms and process-name defaults apply to every reader regardless of UID.
The managed hide rules use `flags=0`, so they follow the ordinary hide policy:
paths are hidden from non-privileged/app readers, while UID 0, the Kasumi
control caller and the daemon keep the real entries so the Tr1Hook broker can
open `/dev/gki_linker` and manage the view root. Use a rule with
`KSM_RULE_BYPASS_POLICY` when hiding from every observer, including privileged
processes, is required.
