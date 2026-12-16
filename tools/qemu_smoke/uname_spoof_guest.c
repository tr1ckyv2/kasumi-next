/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Freestanding ARM64 guest init for the uname spoof independence regression.
 * It loads kasumi_next_lkm.ko, obtains the control fd through the reboot
 * magic, and proves that uname spoof toggles while the VFS feature mask stays
 * zero. It uses only raw syscalls and the Kasumi Next UAPI.
 */
#include "kasumi_uapi.h"

#define KSN_UNAME_MARKER "6.12.76-uname-test"

struct kasumi_uname_buf {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5)
{
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = n;

    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static long sys_write(int fd, const void *buf, size_t len)
{
    return sc6(64, fd, (long)buf, (long)len, 0, 0, 0);
}

static long sys_openat(int dfd, const char *path, long flags, long mode)
{
    return sc6(56, dfd, (long)path, flags, mode, 0, 0);
}

static long sys_close(int fd)
{
    return sc6(57, fd, 0, 0, 0, 0, 0);
}

static long sys_ioctl(int fd, unsigned long req, void *arg)
{
    return sc6(29, fd, (long)req, (long)arg, 0, 0, 0);
}

static long sys_finit_module(int fd, const char *params, long flags)
{
    return sc6(273, fd, (long)params, flags, 0, 0, 0);
}

static long sys_reboot(unsigned long a0, unsigned long a1, unsigned long a2, void *a3)
{
    return sc6(142, (long)a0, (long)a1, (long)a2, (long)a3, 0, 0);
}

static long sys_newuname(struct kasumi_uname_buf *buf)
{
    return sc6(160, (long)buf, 0, 0, 0, 0, 0);
}

static long sys_nanosleep(const long *req, long *rem)
{
    return sc6(101, (long)req, (long)rem, 0, 0, 0, 0);
}

void *memset(void *p, int c, size_t n)
{
    unsigned char *b = (unsigned char *)p;

    while (n--)
        *b++ = (unsigned char)c;
    return p;
}

static size_t slen(const char *s)
{
    size_t n = 0;

    while (s[n])
        n++;
    return n;
}

static int has_sub(const char *s, const char *needle)
{
    size_t i;
    size_t j;

    for (i = 0; s[i]; i++) {
        for (j = 0; needle[j] && s[i + j] == needle[j]; j++)
            ;
        if (!needle[j])
            return 1;
    }
    return 0;
}

static void put(const char *s)
{
    sys_write(1, s, slen(s));
}

static void put_num(long v)
{
    char b[32];
    int i = 0;
    unsigned long x;

    if (v < 0) {
        put("-");
        x = (unsigned long)(-v);
    } else {
        x = (unsigned long)v;
    }
    if (!x) {
        put("0");
        return;
    }
    while (x && i < 31) {
        b[i++] = (char)('0' + (x % 10));
        x /= 10;
    }
    while (i--)
        sys_write(1, &b[i], 1);
}

static int checks;
static int failures;

static void check(const char *name, int ok, long detail)
{
    put(ok ? "KSN-UNAME PASS " : "KSN-UNAME FAIL ");
    put(name);
    if (!ok) {
        put(" detail=");
        put_num(detail);
    }
    put("\n");
    checks++;
    if (!ok)
        failures++;
}

static int load_module(const char *path)
{
    long fd = sys_openat(-100, path, 0, 0);
    long ret;

    if (fd < 0)
        return (int)fd;
    ret = sys_finit_module((int)fd, "", 0);
    sys_close((int)fd);
    return (int)ret;
}

static int get_control_fd(void)
{
    int fd = -1;

    sys_reboot(KSM_MAGIC1, KSM_MAGIC2, KSM_CMD_GET_FD, &fd);
    return fd >= 0 ? fd : -1;
}

static char hooks[4096];

static int get_hooks(int fd)
{
    struct kasumi_syscall_list_arg arg;

    memset(hooks, 0, sizeof(hooks));
    arg.buf = hooks;
    arg.size = sizeof(hooks);
    if (sys_ioctl(fd, KSM_IOC_GET_HOOKS, &arg) != 0)
        return -1;
    return arg.size > 0 ? (int)arg.size : -1;
}

static int copy_field(char *dst, size_t dst_len, const char *src)
{
    size_t i = 0;

    while (src[i] && i + 1 < dst_len) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    return (int)i;
}

void _start(void)
{
    struct kasumi_uname_buf name;
    struct kasumi_uname_override override;
    __u32 enable;
    int fd;
    int hooks_size;
    long ret;

    put("KSN-UNAME BEGIN\n");
    ret = load_module("/kasumi_next_lkm.ko");
    check("module-load", ret == 0, ret);

    if (ret == 0) {
        fd = get_control_fd();
        check("control-fd", fd >= 0, fd);
        if (fd >= 0) {
            hooks_size = get_hooks(fd);
            check("vfs-mask-zero-before",
                  hooks_size > 0 && has_sub(hooks, "features: active=0x0 "),
                  hooks_size);

            memset(&name, 0, sizeof(name));
            ret = sys_newuname(&name);
            check("uname-off-before-switch",
                  ret == 0 && !has_sub(name.release, KSN_UNAME_MARKER), ret);

            memset(&override, 0, sizeof(override));
            override.flags = KSM_UTS_RELEASE;
            copy_field(override.release, sizeof(override.release),
                       KSN_UNAME_MARKER);
            ret = sys_ioctl(fd, KSM_IOC_SET_UNAME, &override);
            check("set-override", ret == 0, ret);

            memset(&name, 0, sizeof(name));
            ret = sys_newuname(&name);
            check("override-stored-switch-off",
                  ret == 0 && !has_sub(name.release, KSN_UNAME_MARKER), ret);

            enable = 1;
            ret = sys_ioctl(fd, KSM_IOC_SET_UNAME_ENABLED, &enable);
            check("enable-switch", ret == 0, ret);

            hooks_size = get_hooks(fd);
            check("vfs-mask-still-zero",
                  hooks_size > 0 && has_sub(hooks, "features: active=0x0 "),
                  hooks_size);
            check("hook-status-enabled",
                  hooks_size > 0 &&
                      has_sub(hooks, "uname_spoof: active=1 installed=1 hook=1 enabled=1"),
                  hooks_size);

            memset(&name, 0, sizeof(name));
            ret = sys_newuname(&name);
            check("uname-active-independent",
                  ret == 0 && has_sub(name.release, KSN_UNAME_MARKER), ret);

            enable = 0;
            ret = sys_ioctl(fd, KSM_IOC_SET_UNAME_ENABLED, &enable);
            check("disable-switch", ret == 0, ret);

            hooks_size = get_hooks(fd);
            check("hook-status-disabled",
                  hooks_size > 0 &&
                      has_sub(hooks, "uname_spoof: active=0 installed=1 hook=1 enabled=0"),
                  hooks_size);

            memset(&name, 0, sizeof(name));
            ret = sys_newuname(&name);
            check("uname-off-after-switch",
                  ret == 0 && !has_sub(name.release, KSN_UNAME_MARKER), ret);

            enable = 1;
            ret = sys_ioctl(fd, KSM_IOC_SET_UNAME_ENABLED, &enable);
            check("reenable-switch", ret == 0, ret);

            memset(&name, 0, sizeof(name));
            ret = sys_newuname(&name);
            check("reenable-keeps-override",
                  ret == 0 && has_sub(name.release, KSN_UNAME_MARKER), ret);

            enable = 0;
            sys_ioctl(fd, KSM_IOC_SET_UNAME_ENABLED, &enable);
            sys_close(fd);
        }
    }

    put("KSN-UNAME SUMMARY checks=");
    put_num(checks);
    put(" failures=");
    put_num(failures);
    put("\n");
    put(failures == 0 ? "KSN-UNAME RESULT PASS\n" : "KSN-UNAME RESULT FAIL\n");
    put("KSN-UNAME END\n");
    sys_reboot(0xfee1deadUL, 0x28121969UL, 0x4321fedcUL, 0);
    for (;;) {
        const long delay[2] = {1, 0};

        sys_nanosleep(delay, 0);
    }
}
