#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif

#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE

struct ksu_get_info_cmd {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
    uint32_t uapi_version;
};
struct ksu_get_manager_appid_cmd { uint32_t appid; };
struct ksu_check_safemode_cmd { uint8_t in_safe_mode; };
struct ksu_get_feature_cmd {
    uint32_t feature_id;
    uint64_t value;
    uint8_t supported;
};
_Static_assert(sizeof(struct ksu_get_feature_cmd) == 24, "get_feature size");

#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)
#define KSU_IOCTL_GET_INFO _IOR('K', 2, struct ksu_get_info_cmd)
#define KSU_IOCTL_CHECK_SAFEMODE _IOC(_IOC_READ, 'K', 5, 0)
#define KSU_IOCTL_GET_MANAGER_APPID _IOC(_IOC_READ, 'K', 10, 0)
#define KSU_IOCTL_GET_FEATURE _IOC(_IOC_READ | _IOC_WRITE, 'K', 13, 0)
#define STATUS_PATH "/data/media/0/dfkq2_status.txt"

static int write_entire(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    const unsigned char *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno; close(fd); return -e;
        }
        if (n == 0) { close(fd); return -EIO; }
        done += (size_t)n;
    }
    fchmod(fd, mode);
    close(fd);
    return 0;
}

static int get_sid(char *b, size_t cap)
{
    b[0] = 0;
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, b, cap - 1);
    close(fd);
    if (n < 0) return -errno;
    b[n] = 0;
    while (n > 0 && (b[n-1] == '\n' || b[n-1] == ' ' || b[n-1] == 0)) b[--n] = 0;
    return 0;
}

int main(void)
{
    char status[4096];
    size_t off = 0;
    char sid[128];
    get_sid(sid, sizeof(sid));
    off += snprintf(status + off, sizeof(status) - off, "dfkq sid_before=%s\n", sid);

    int fd = -1;
    errno = 0;
    long r = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1, (long)KSU_INSTALL_MAGIC2, 0L, &fd);
    dprintf(1, "dfkq: magic r=%ld errno=%d fd=%d\n", r, errno, fd);
    if (fd < 0) return 10;
    int rc = ioctl(fd, (unsigned long)KSU_IOCTL_GRANT_ROOT, 0);
    if (rc != 0) { dprintf(1, "dfkq: grant rc=%d errno=%d\n", rc, errno); return 11; }
    if (getuid() != 0 || geteuid() != 0) return 12;
    get_sid(sid, sizeof(sid));
    off += snprintf(status + off, sizeof(status) - off,
                    "uid=%d euid=%d sid_after=%s\n", getuid(), geteuid(), sid);

    /* The first anon fd was created under shell SID; SELinux denies ioctl on
     * it after the SID transition to init. Ask KKO to install a fresh driver
     * fd now, created in the init context. */
    int fd2 = -1;
    errno = 0;
    long r2 = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1, (long)KSU_INSTALL_MAGIC2, 0L, &fd2);
    int e2 = errno;
    off += snprintf(status + off, sizeof(status) - off,
                    "second magic r=%ld errno=%d fd2=%d\n", r2, e2, fd2);
    if (fd2 >= 0) fd = fd2;

    struct ksu_get_info_cmd info = {0};
    errno = 0; int irc = ioctl(fd, (unsigned long)KSU_IOCTL_GET_INFO, &info); int ierr = errno;
    off += snprintf(status + off, sizeof(status) - off,
                    "GET_INFO rc=%d errno=%d version=%u flags=0x%x features=%u uapi=%u\n",
                    irc, ierr, info.version, info.flags, info.features, info.uapi_version);

    struct ksu_get_manager_appid_cmd ma = {0};
    errno = 0; int mrc = ioctl(fd, (unsigned long)KSU_IOCTL_GET_MANAGER_APPID, &ma); int merr = errno;
    off += snprintf(status + off, sizeof(status) - off,
                    "GET_MANAGER_APPID rc=%d errno=%d appid=%u\n", mrc, merr, ma.appid);

    struct ksu_check_safemode_cmd sm = {0};
    errno = 0; int src = ioctl(fd, (unsigned long)KSU_IOCTL_CHECK_SAFEMODE, &sm); int serr = errno;
    off += snprintf(status + off, sizeof(status) - off,
                    "CHECK_SAFEMODE rc=%d errno=%d safe=%u\n", src, serr, sm.in_safe_mode);

    for (uint32_t id = 0; id < 5; id++) {
        struct ksu_get_feature_cmd c;
        memset(&c, 0, sizeof(c));
        c.feature_id = id;
        errno = 0;
        int frc = ioctl(fd, (unsigned long)KSU_IOCTL_GET_FEATURE, &c);
        int ferr = errno;
        off += snprintf(status + off, sizeof(status) - off,
                        "FEATURE id=%u rc=%d errno=%d supported=%u value=%llu\n",
                        id, frc, ferr, c.supported, (unsigned long long)c.value);
        if (off >= sizeof(status) - 256) break;
    }
    off += snprintf(status + off, sizeof(status) - off, "DONE\n");
    int w = write_entire(STATUS_PATH, status, off, 0644);
    if (w != 0) return 13;
    return 0;
}
