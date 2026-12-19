#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef KSU_IOCTL_GRANT_ROOT
#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)
#endif
#ifndef KSU_IOCTL_SET_SEPOLICY
#define KSU_IOCTL_SET_SEPOLICY _IOC(_IOC_READ | _IOC_WRITE, 'K', 4, 0)
#endif
#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE

struct ksu_set_sepolicy_cmd {
    uint64_t data_len;
    uint64_t data;
};

static void read_sid(char *buf, size_t cap)
{
    buf[0] = 0;
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' ||
                     buf[n-1] == ' ' || buf[n-1] == '\0'))
        buf[--n] = 0;
}

static int write_file(const char *path, const unsigned char *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -errno;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return -e;
        }
        if (n == 0) { close(fd); return -EIO; }
        done += (size_t)n;
    }
    fchmod(fd, mode);
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        dprintf(1, "usage: dfpol <payload_path> <tag>\n");
        return 2;
    }
    const char *payload_path = argv[1];
    const char *tag = argv[2];

    char sid_before[128], sid_after[128];
    read_sid(sid_before, sizeof(sid_before));

    /* Must read payload BEFORE grant (shell_data_file readable only as shell). */
    int pfd = open(payload_path, O_RDONLY | O_CLOEXEC);
    if (pfd < 0) {
        dprintf(1, "dfpol: open payload failed errno=%d\n", errno);
        return 3;
    }
    struct stat pst;
    if (fstat(pfd, &pst) < 0) {
        dprintf(1, "dfpol: fstat payload failed errno=%d\n", errno);
        close(pfd);
        return 3;
    }
    size_t plen = (size_t)pst.st_size;
    if (plen == 0 || plen > 8 * 1024 * 1024) {
        dprintf(1, "dfpol: bad payload size %zu\n", plen);
        close(pfd);
        return 3;
    }
    unsigned char *payload = malloc(plen);
    if (!payload) { close(pfd); return 3; }
    if (read(pfd, payload, plen) != (ssize_t)plen) {
        dprintf(1, "dfpol: read payload failed\n");
        close(pfd);
        return 3;
    }
    close(pfd);
    dprintf(1, "dfpol: staged payload %zu bytes from %s\n", plen, payload_path);

    int fd1 = -1;
    errno = 0;
    long r1 = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1,
                      (long)KSU_INSTALL_MAGIC2, 0L, &fd1);
    int e1 = errno;
    dprintf(1, "dfpol: magic1 r=%ld errno=%d fd=%d\n", r1, e1, fd1);
    if (fd1 < 0) return 10;

    errno = 0;
    int grc = ioctl(fd1, (unsigned long)KSU_IOCTL_GRANT_ROOT, 0);
    int ge = errno;
    if (grc != 0) {
        dprintf(1, "dfpol: grant rc=%d errno=%d\n", grc, ge);
        return 11;
    }
    if (getuid() != 0 || geteuid() != 0) return 12;
    read_sid(sid_after, sizeof(sid_after));

    /* Fresh driver fd after transition to init SID. */
    int fd2 = -1;
    errno = 0;
    long r2 = syscall(__NR_reboot, (long)KSU_INSTALL_MAGIC1,
                      (long)KSU_INSTALL_MAGIC2, 0L, &fd2);
    int e2 = errno;

    /* Test whether /sys/fs/selinux/policy is readable in init SID. */
    int policy_fd = open("/sys/fs/selinux/policy", O_RDONLY | O_CLOEXEC);
    int policy_errno = policy_fd < 0 ? errno : 0;
    char policy_hdr[8] = {0};
    ssize_t policy_n = -1;
    if (policy_fd >= 0) {
        policy_n = read(policy_fd, policy_hdr, sizeof(policy_hdr));
        close(policy_fd);
    }

    int ioctl_rc = -999, ioctl_errno = 0;
    if (fd2 >= 0) {
        struct ksu_set_sepolicy_cmd cmd;
        cmd.data_len = plen;
        cmd.data = (uint64_t)(uintptr_t)payload;
        errno = 0;
        ioctl_rc = ioctl(fd2, (unsigned long)KSU_IOCTL_SET_SEPOLICY, &cmd);
        ioctl_errno = errno;
    }

    char status[2048];
    int slen = snprintf(status, sizeof(status),
        "dfpol tag=%s\n"
        "sid_before=%s\n"
        "uid=%d euid=%d gid=%d egid=%d\n"
        "sid_after=%s\n"
        "magic1 r=%ld errno=%d fd=%d\n"
        "magic2 r=%ld errno=%d fd=%d\n"
        "grant rc=%d errno=%d\n"
        "payload=%s len=%zu\n"
        "policy_open_fd=%d errno=%d read_n=%zd hdr=%02x%02x%02x%02x%02x%02x%02x%02x\n"
        "set_sepolicy_ioctl_rc=%d errno=%d\n"
        "DONE\n",
        tag, sid_before, getuid(), geteuid(), getgid(), getegid(), sid_after,
        r1, e1, fd1, r2, e2, fd2, grc, ge,
        payload_path, plen,
        policy_fd, policy_errno, policy_n,
        (unsigned char)policy_hdr[0], (unsigned char)policy_hdr[1],
        (unsigned char)policy_hdr[2], (unsigned char)policy_hdr[3],
        (unsigned char)policy_hdr[4], (unsigned char)policy_hdr[5],
        (unsigned char)policy_hdr[6], (unsigned char)policy_hdr[7],
        ioctl_rc, ioctl_errno);

    char status_path[256];
    snprintf(status_path, sizeof(status_path), "/data/media/0/dfpol_%s.txt", tag);
    int wrc = write_file(status_path, (unsigned char *)status, (size_t)slen, 0644);
    if (wrc == 0) chown(status_path, 0, 0);
    free(payload);
    return wrc == 0 ? 0 : 21;
}
