#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef KSU_IOCTL_GRANT_ROOT
#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)
#endif
#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE
#define STATUS_PATH "/data/media/0/dfdeploy2_status.txt"

struct deploy_file {
    const char *src;
    const char *dst;
    mode_t mode;
    unsigned char *data;
    size_t len;
    int read_rc;
    int write_rc;
};

static struct deploy_file files[] = {
    { "/data/local/tmp/ksu/ksud",       "/data/adb/ksu/bin/ksud",       0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/su",         "/data/adb/ksu/bin/su",         0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/ksudrain",   "/data/adb/ksu/bin/ksudrain",   0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/ksuev",      "/data/adb/ksu/bin/ksuev",      0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/busybox",    "/data/adb/ksu/bin/busybox",    0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/dfnsenter",  "/data/adb/ksu/bin/dfnsenter",  0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/mrun.sh",    "/data/adb/ksu/mrun.sh",        0755, NULL, 0, -1, -1 },
    { "/data/local/tmp/ksu/ksudshim.sh","/data/adb/ksu/ksudshim.sh",    0755, NULL, 0, -1, -1 },
};
#define NFILES (sizeof(files) / sizeof(files[0]))

static const char *dirs[] = {
    "/data/adb",
    "/data/adb/ksu",
    "/data/adb/ksu/bin",
    "/data/adb/ksu/log",
    "/data/adb/ksu/profile",
    "/data/adb/ksu/profile/selinux",
    "/data/adb/ksu/profile/templates",
    "/data/adb/ksu/module_configs",
    "/data/adb/modules",
    "/data/adb/modules_update",
    "/data/adb/mirror",
};
#define NDIRS (sizeof(dirs) / sizeof(dirs[0]))

static int read_entire(const char *path, unsigned char **out, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    struct stat st;
    if (fstat(fd, &st) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (st.st_size < 0 || st.st_size > (256 * 1024 * 1024)) {
        close(fd);
        return -EFBIG;
    }
    size_t len = (size_t)st.st_size;
    unsigned char *buf = malloc(len ? len : 1);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            free(buf);
            close(fd);
            return -e;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    if (got != len) {
        free(buf);
        return -EIO;
    }
    *out = buf;
    *out_len = len;
    return 0;
}

static int write_entire(const char *path, const unsigned char *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -errno;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (n == 0) {
            close(fd);
            return -EIO;
        }
        done += (size_t)n;
    }
    if (fchmod(fd, mode) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (close(fd) < 0)
        return -errno;
    return 0;
}

static void mkdir_p(const char *path, mode_t mode)
{
    char tmp[512];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp))
        return;
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
    chmod(tmp, mode);
}

static void read_sid(char *buf, size_t cap)
{
    buf[0] = 0;
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0)
        return;
    buf[n] = 0;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\0' ||
                     buf[n - 1] == ' '))
        buf[--n] = 0;
}

struct sbuf {
    char *p;
    size_t len;
    size_t cap;
};

static void sb_printf(struct sbuf *s, const char *fmt, ...)
{
    if (s->len >= s->cap)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(s->p + s->len, s->cap - s->len, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= s->cap - s->len)
        s->len = s->cap - 1;
    else
        s->len += (size_t)n;
}

int main(void)
{
    char sid_before[128], sid_after[128];
    read_sid(sid_before, sizeof(sid_before));

    /* Read every asset BEFORE the domain transition: init has no read access
     * to /data/local/tmp (shell_data_file). */
    for (size_t i = 0; i < NFILES; i++) {
        files[i].read_rc = read_entire(files[i].src, &files[i].data, &files[i].len);
        if (files[i].read_rc != 0) {
            dprintf(1, "dfdeploy2: pre-read failed for %s: %d\n",
                    files[i].src, files[i].read_rc);
            return (int)(20 + i);
        }
        dprintf(1, "dfdeploy2: staged %s (%zu bytes)\n", files[i].src, files[i].len);
    }

    int fd = -1;
    errno = 0;
    long r = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1,
                     (long)KSU_INSTALL_MAGIC2, 0L, &fd);
    int e1 = errno;
    dprintf(1, "dfdeploy2: magic r=%ld errno=%d fd=%d\n", r, e1, fd);
    if (fd < 0)
        return 10;

    errno = 0;
    int rc = ioctl(fd, (unsigned long)KSU_IOCTL_GRANT_ROOT, 0);
    int e2 = errno;
    if (rc != 0) {
        dprintf(1, "dfdeploy2: grant rc=%d errno=%d\n", rc, e2);
        return 11;
    }
    if (getuid() != 0 || geteuid() != 0)
        return 12;
    if (getgid() != 0 || getegid() != 0) {
        setgid(0);
        setegid(0);
    }

    read_sid(sid_after, sizeof(sid_after));

    for (size_t i = 0; i < NDIRS; i++)
        mkdir_p(dirs[i], 0755);

    for (size_t i = 0; i < NFILES; i++) {
        int w = write_entire(files[i].dst, files[i].data, files[i].len, files[i].mode);
        files[i].write_rc = w;
        if (w == 0) {
            chown(files[i].dst, 0, 0);
        }
    }

    unlink("/data/adb/ksud");
    int sym_rc = symlink("/data/adb/ksu/bin/ksud", "/data/adb/ksud");
    int sym_errno = sym_rc == 0 ? 0 : errno;

    /* Build the status blob. */
    char sbuf_mem[4096];
    struct sbuf sb = { sbuf_mem, 0, sizeof(sbuf_mem) };
    sb_printf(&sb, "dfdeploy2 status\n");
    sb_printf(&sb, "sid_before=%s\n", sid_before);
    sb_printf(&sb, "uid=%d euid=%d gid=%d egid=%d\n",
              getuid(), geteuid(), getgid(), getegid());
    sb_printf(&sb, "sid_after=%s\n", sid_after);
    int bad = 0;
    for (size_t i = 0; i < NDIRS; i++) {
        struct stat st;
        int sr = stat(dirs[i], &st);
        sb_printf(&sb, "dir %s rc=%d\n", dirs[i], sr == 0 ? 0 : -errno);
    }
    for (size_t i = 0; i < NFILES; i++) {
        struct stat st;
        int sr = stat(files[i].dst, &st);
        sb_printf(&sb, "file %s read_rc=%d write_rc=%d size=%zu stat_rc=%d stat_size=%lld mode=%o\n",
                  files[i].dst, files[i].read_rc, files[i].write_rc, files[i].len,
                  sr == 0 ? 0 : -errno,
                  sr == 0 ? (long long)st.st_size : -1LL,
                  sr == 0 ? (unsigned)(st.st_mode & 07777) : 0u);
        if (files[i].write_rc != 0 || sr != 0 || (size_t)st.st_size != files[i].len)
            bad++;
    }
    sb_printf(&sb, "symlink /data/adb/ksud rc=%d errno=%d\n", sym_rc, sym_errno);
    if (sym_rc != 0)
        bad++;
    sb_printf(&sb, "DONE bad=%d\n", bad);

    int status_rc = write_entire(STATUS_PATH, (const unsigned char *)sb.p, sb.len, 0644);
    if (status_rc == 0)
        chown(STATUS_PATH, 0, 0);

    if (bad != 0)
        return 13;
    if (status_rc != 0)
        return 14;
    return 0;
}
